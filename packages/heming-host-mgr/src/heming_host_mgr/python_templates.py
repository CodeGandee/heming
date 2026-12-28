"""Trusted worker templates, host-only package caching and Pixi project ACLs."""

from __future__ import annotations

import os
import re
import stat
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

from packaging.utils import canonicalize_name
from pydantic import TypeAdapter

from heming.mgr.sockets import operator_acl
from heming.python_env import EnvironmentName, Identifier

from .support_access import SERVICE_UID
from .support_inputs import Object, checked_path, digest, document, require


def cache_directory(space: Path) -> Path:
    """Locate the private package cache used only for preparing worker projects."""
    cache = checked_path(space / ".worker-pixi-cache")
    cache.mkdir(mode=0o700, exist_ok=True)
    info = cache.lstat()
    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and not info.st_mode & 0o077,
        "unsafe worker package cache",
    )
    return cache


def worker_install_env(space: Path) -> dict[str, str]:
    """Select one operator cache without inheriting trusted tool cache overrides."""
    cache = cache_directory(space)
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("PIXI_", "RATTLER_CACHE"))
        and key not in {"UV_CACHE_DIR", "UV_LINK_MODE"}
    }
    env.update(
        PIXI_CACHE_DIR=str(cache),
        PIXI_NO_CONFIG="true",
        UV_CACHE_DIR=str(cache / "uv-cache"),
    )
    return env


def project_permissions(root: Path, layout: str) -> None:
    """Grant access to a fresh Pixi installation without detaching package links."""
    worker = 20002
    operator = os.geteuid()
    require(operator not in (worker, SERVICE_UID), "overlapping project principals")

    def grant(path: Path, writable: bool, *, package: bool = False) -> None:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) and package:
            return
        directory = stat.S_ISDIR(info.st_mode)
        linked = not directory and info.st_nlink > 1
        require(
            info.st_uid == operator
            and (directory or stat.S_ISREG(info.st_mode))
            and (not linked or package),
            "foreign project inode",
        )
        read = 5 if directory or info.st_mode & stat.S_IXUSR else 4
        write = read | 2
        owner = (info.st_mode >> 6) & 7 if linked else write
        access = operator_acl(
            owner,
            {worker: write if writable and not linked else read, SERVICE_UID: read},
        )
        os.setxattr(path, "system.posix_acl_access", access, follow_symlinks=False)
        if writable and directory:
            os.setxattr(
                path,
                "system.posix_acl_default",
                operator_acl(7, {operator: 5, SERVICE_UID: 5, worker: 7}),
                follow_symlinks=False,
            )

    for folder in (root / ".pixi", root / "wheels"):
        writable = folder.name == ".pixi"
        for entry in folder.rglob("*"):
            grant(entry, writable, package=writable)
        grant(folder, writable)
    for filename in ("pixi.toml", "pixi.lock"):
        grant(root / filename, True)
    if layout == "dedicated":
        grant(root, True)


def _trusted(path: Path, *, directory: bool = False) -> None:
    require(path.exists(), "missing worker template input")
    info = checked_path(path).lstat()
    require(
        info.st_uid == os.geteuid()
        and (
            stat.S_ISDIR(info.st_mode)
            if directory
            else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        ),
        "unsafe worker template input",
    )


_FORBIDDEN_DEPENDENCIES = {
    "heming-fleet-mgr",
    "heming-host-mgr",
    "heming-run-mgr",
    "heming-support-mgr",
}


def _local_dependency(dep: object) -> bool:
    if not isinstance(dep, dict):
        return False
    if "path" in dep or dep.get("editable"):
        return True
    return any(
        key in dep and urlsplit(str(dep[key])).scheme in {"", "file", "git+file"}
        for key in ("url", "git")
    )


def validate_worker_manifest(manifest: Object, wheel: str | None = None) -> None:
    """Restrict local worker dependencies to the published relative core wheel.

    Parameters
    ----------
    manifest : Object
        Parsed operator manifest, including feature and target tables.
    wheel : str or None, optional
        Expected relative worker wheel after publication.
    """
    tables = [manifest]
    expected = {"path": wheel}
    while tables:
        for key, section in tables.pop().items():
            if not isinstance(section, dict):
                continue
            if key not in {
                "pypi-dependencies",
                "dependencies",
                "host-dependencies",
                "build-dependencies",
            }:
                tables.append(section)
                continue
            for name, dep in section.items():
                normalized = canonicalize_name(name)
                if wheel and normalized == "heming" and key == "pypi-dependencies":
                    require(dep == expected, "unexpected worker wheel dependency")
                    continue
                require(
                    normalized not in _FORBIDDEN_DEPENDENCIES
                    and not _local_dependency(dep),
                    f"untrusted worker dependency {name}",
                )
    if wheel:
        pypi = manifest.get("pypi-dependencies", {})
        require(
            isinstance(pypi, dict) and pypi.get("heming") == expected,
            "missing relative worker wheel dependency",
        )


def template_inventory(root: Path) -> Object:
    """Validate a published worker recipe and calculate its content identity.

    Parameters
    ----------
    root : Path
        Trusted versioned template directory containing no installed prefix.

    Returns
    -------
    dict of str to Any
        Template identity, available environment names and file digests.
    """
    _trusted(root, directory=True)
    TypeAdapter(Identifier).validate_python(root.name)
    require(
        root.parent.name == "python-templates"
        and {p.name for p in root.iterdir()}
        <= {"pixi.toml", "pixi.lock", "wheels", "template.json"},
        "invalid worker template directory",
    )
    wheels = root / "wheels"
    _trusted(wheels, directory=True)
    files = list(wheels.iterdir())
    require(
        len(files) == 1
        and re.fullmatch(r"heming-[A-Za-z0-9.+_-]+\.whl", files[0].name),
        "unexpected template wheels",
    )
    wheel = files[0]
    manifest, lock = root / "pixi.toml", root / "pixi.lock"
    for path in (manifest, lock, wheel):
        _trusted(path)
    data = tomllib.loads(manifest.read_text())
    rel = f"wheels/{wheel.name}"
    validate_worker_manifest(data, f"./{rel}")
    names = sorted({"default", *data.get("environments", {})})
    TypeAdapter(list[EnvironmentName]).validate_python(names)
    locked = document(lock)
    environments = locked.get("environments")
    packages = locked.get("packages", [])
    require(
        isinstance(environments, dict) and set(environments) == set(names),
        "template lock environments",
    )
    require(isinstance(packages, list), "template lock package list")
    wheel_digest = digest(wheel)
    seen = False
    for item in packages:
        require(
            isinstance(item, dict) and not item.get("editable"),
            "editable template lock",
        )
        source = item.get("pypi", item.get("conda"))
        require(isinstance(source, str), "invalid template lock dependency")
        if source in (rel, f"./{rel}"):
            require(
                canonicalize_name(str(item.get("name", ""))) == "heming"
                and item.get("sha256", wheel_digest) == wheel_digest,
                "worker wheel does not match template lock",
            )
            seen = True
        else:
            require(
                urlsplit(source).scheme
                in {"https", "http", "git+https", "git+ssh", "git", "ssh"},
                "unapproved local template lock dependency",
            )
    require(seen, "template lock missing worker wheel")
    return {
        "version": 1,
        "template": root.name,
        "environments": names,
        "manifest_sha256": digest(manifest),
        "lock_sha256": digest(lock),
        "wheels": {wheel.name: wheel_digest},
    }


def read_template(root: Path) -> Object:
    """Verify the immutable template by comparing its full operator inventory."""
    receipt = root / "template.json"
    _trusted(receipt)
    require(not receipt.stat().st_mode & 0o077, "unsafe worker template receipt")
    record = document(receipt)
    require(record == template_inventory(root), "worker template content changed")
    return record
