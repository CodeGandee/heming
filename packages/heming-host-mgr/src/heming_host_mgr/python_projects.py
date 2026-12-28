"""Verify operator-prepared worker Pixi projects without executing their code."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import time
from pathlib import Path

from heming.accounts import account_digest
from heming.mgr.sockets import operator_acl
from heming.python_env import PythonBindings, PythonPair, PythonProject, observe

from .support_inputs import Object, checked_path, digest, require


def select_accounts(bindings: PythonBindings, plan: Object) -> PythonBindings:
    """Derive separate run-owned installations and immutable shared dependencies."""
    if plan["mode"] == "shared":
        return bindings
    members = plan["members"]
    projects: dict[str, PythonProject] = {}
    choices: dict[str, PythonPair] = {}
    for key, p in bindings.projects.items():
        if p.scope != "per-run":
            projects[key] = p.model_copy(update={"read_only": True})
    for aid in sorted(members):
        pair = bindings.selection(aid)
        p = bindings.projects[pair.project]
        if p.scope == "per-run":
            require(aid not in projects, "ambiguous private project name")
            projects[aid] = PythonProject.model_validate(
                {
                    **p.model_dump(),
                    "manifest": p.root.with_name("pixi-" + aid) / "pixi.toml",
                    "member": aid,
                }
            )
            pair = PythonPair(project=aid, environment=pair.environment)
        choices[aid] = pair
    return PythonBindings(
        fleet_id=bindings.fleet_id,
        projects=projects,
        default=next(iter(choices.values())),
        overrides=choices,
    )


def isolate_dependencies(
    project: PythonProject, uid: int | None, *, prepare: bool = False
) -> None:
    """Detach cache aliases before ACL publication and reject unsafe sharing.

    Parameters
    ----------
    project, uid
        Private installation and principal, or immutable external project and None.
    prepare
        Only a fresh operator installation may grant access or copy linked files.
    """
    root = checked_path(project.root)
    require(
        (uid is not None and project.member) or (project.read_only and not prepare),
        "invalid dependency policy",
    )
    access = "system.posix_acl_access"
    for path in (root, *root.rglob("*")):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            require(path.resolve().is_relative_to(root), "external Pixi link")
            continue
        directory = stat.S_ISDIR(info.st_mode)
        require(directory or stat.S_ISREG(info.st_mode), "unexpected dependency file")
        if prepare and not directory and info.st_nlink > 1:
            require(info.st_uid == os.geteuid(), "foreign dependency alias")
            fresh = path.with_name(".detached-" + path.name)
            with fresh.open("xb") as stream, path.open("rb") as original:
                shutil.copyfileobj(original, stream)
                os.fchmod(stream.fileno(), info.st_mode & 0o755)
            fresh.replace(path)
            info = path.lstat()
        require(directory or info.st_nlink == 1, "unsafe dependency hard link")
        if uid is None:
            require(
                info.st_uid in {0, os.geteuid()} and not info.st_mode & 0o022,
                "writable shared dependency",
            )
            continue
        if info.st_uid == uid and not prepare:
            continue
        require(info.st_uid == os.geteuid(), "foreign dependency owner")
        read = 5 if directory or info.st_mode & 0o100 else 4
        writable = not path.is_relative_to(root / "wheels")
        acl = operator_acl(read | 2, {uid: read | 2 if writable else read, 20001: read})
        if prepare:
            os.setxattr(path, access, acl)
            if directory and writable:
                os.setxattr(
                    path,
                    "system.posix_acl_default",
                    operator_acl(7, {os.geteuid(): 5, 20001: 5, uid: 7}),
                )
        require(
            os.getxattr(path, access) == acl, "changed private dependency permissions"
        )


def verify_account_projects(bindings: PythonBindings, plan: Object) -> None:
    """Recheck account selection and all executable dependency boundaries."""
    for project in bindings.projects.values():
        if project.member:
            require(
                read_receipt(project).get("account_digest") == account_digest(plan),
                "changed worker account plan",
            )
            isolate_dependencies(project, plan["members"][project.member]["uid"])
        elif plan["mode"] == "per-agent":
            require(project.read_only, "writable shared project")
            isolate_dependencies(project, None)


def receipt_path(root: Path) -> Path:
    """Return the operator-owned file outside any writable project mount."""
    return root.with_name(f".{root.name}.heming-project.json")


def identity(root: Path) -> dict[str, list[int]]:
    """Identify directories whose replacement changes the physical project."""
    result = {}
    for name in (".", ".pixi", "wheels"):
        directory = checked_path(root / name)
        require(directory.is_dir(), "missing Pixi project directory")
        info = directory.stat()
        require(
            stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid(),
            "foreign Pixi directory",
        )
        result[name] = [info.st_dev, info.st_ino]
    return result


def check_layout(root: Path, layout: str) -> None:
    """Refuse whole-directory binds of mixed workspaces or administrative data."""
    require(layout in {"mixed", "dedicated"}, "unknown Pixi mount layout")
    require(
        not any((folder / ".git").exists() for folder in (root, *root.parents)),
        "Pixi project in checkout",
    )
    if layout == "dedicated":
        require(
            root.name not in {"workspaces", "fleets", "heming-space", "agents", "runs"}
            and (root.parent.name != "workspaces")
            and {child.name for child in root.iterdir()}
            <= {
                "pixi.toml",
                "pixi.lock",
                ".pixi",
                "wheels",
                ".gitignore",
                ".gitattributes",
            },
            "dedicated Pixi project contains non-project files",
        )


def read_receipt(project: PythonProject) -> Object:
    """Authenticate the host scope and installation against its protected receipt.

    Parameters
    ----------
    project : PythonProject
        Declared physical project and owner.

    Returns
    -------
    dict of str to Any
        Original installation metadata including immutable wheel hashes.
    """
    root = checked_path(project.root)
    require(
        not {".worker-pixi-cache", "python-templates"}.intersection(root.parts),
        "worker project overlaps host cache or templates",
    )
    path = checked_path(receipt_path(root))
    command = (
        "run prepare-python" if project.scope == "per-run" else "--prepare-project"
    )
    require(path.is_file(), f"unprepared Pixi project, use {command}")
    info = path.stat()
    require(
        info.st_uid == os.geteuid() and not info.st_mode & 0o077 and info.st_nlink == 1,
        "unsafe Pixi project receipt",
    )
    record: Object = json.loads(path.read_bytes())
    require(
        record["version"] == 1
        and record["project"] == project.model_dump(mode="json", exclude={"read_only"})
        and record["identity"] == identity(root),
        "substituted Pixi project or foreign scope",
    )
    if project.scope == "per-run":
        require(
            record.get("layout") == "dedicated"
            and re.fullmatch(r"[a-f0-9]{64}", record.get("template_sha256", "")),
            "invalid run-owned Pixi receipt",
        )
    check_layout(root, record["layout"])
    wheels = record["wheels"]
    require(
        len(wheels) == 1
        and all(name.startswith("heming-") for name in wheels)
        and {p.name for p in (root / "wheels").iterdir()} == set(wheels),
        "changed worker wheelhouse",
    )
    for filename, expected in wheels.items():
        require(
            filename.endswith(".whl")
            and (root / "wheels" / filename).lstat().st_nlink == 1
            and digest(root / "wheels" / filename) == expected,
            "changed prepared worker wheel",
        )
    return record


def project_summary(evidence: Object) -> Object:
    """Return stable receipt identities and scopes for operator previews."""
    return {
        key: {
            field: row[field]
            for field in ("scope", "receipt_sha256", "environments", "template_sha256")
            if field in row
        }
        for key, row in evidence.items()
    }


def selected_environments(bindings: PythonBindings, project: str) -> list[str]:
    """Return the sorted initial environment set for one bound project."""
    return sorted(
        {
            pair.environment
            for pair in (bindings.default, *bindings.overrides.values())
            if pair.project == project
        }
    )


def _observation(path: Path) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_size > 64 * 1024**2
            ):
                return None
            data = stream.read(info.st_size + 1)
            current = path.lstat()
            if (
                len(data) != info.st_size
                or not os.path.samestat(info, current)
                or info.st_mtime_ns != current.st_mtime_ns
                or info.st_ctime_ns != current.st_ctime_ns
            ):
                return None
            return hashlib.sha256(data).hexdigest()
    except OSError:
        return None


def snapshot(bindings: PythonBindings, *, initial: bool = False) -> Object:
    """Observe project identities and digest evidence outside the sealed input list.

    Parameters
    ----------
    bindings : PythonBindings
        Operator's resolved resources.
    initial : bool, optional
        Require a working interpreter for each initial selection at staging.

    Returns
    -------
    dict of str to Any
        Per-project receipt identities, worker wheels and current observations.
    """
    result: Object = {}
    for key, project in bindings.projects.items():
        root = project.root
        receipt = read_receipt(project)
        if initial and project.scope == "per-run":
            require(
                receipt["environments"] == selected_environments(bindings, key),
                "conflicting prepared Pixi environments",
            )
        manifest, lock = (
            _observation(project.manifest),
            _observation(root / "pixi.lock"),
        )
        require(
            not initial or (manifest and lock),
            f"unreadable Pixi manifest or lock for {key}",
        )
        result[key] = {
            "scope": project.scope,
            "environments": receipt["environments"],
            **(
                {"template_sha256": receipt["template_sha256"]}
                if project.scope == "per-run"
                else {}
            ),
            "receipt_sha256": digest(receipt_path(root)),
            "identity": receipt["identity"],
            "layout": receipt["layout"],
            "wheels": receipt["wheels"],
            "manifest_sha256": manifest,
            "lock_sha256": lock,
            "observed_at": time.time(),
        }
    if initial:
        for pair in {bindings.default, *bindings.overrides.values()}:
            entry = observe(bindings, pair)
            label = f"{pair.project}/{pair.environment}"
            require(
                entry["available"],
                f"unavailable worker Python {label}: {entry['reason']}",
            )
    return result


def inspection_identity(inspection: Object) -> Object:
    """Compare release evidence without treating fresh Pixi reads as sealed inputs."""
    return {k: v for k, v in inspection.items() if k != "python_observation"}


def project_mounts(
    bindings: PythonBindings, evidence: Object
) -> list[tuple[Path, bool]]:
    """Return the exact worker bind sources and read-only flags."""
    result: list[tuple[Path, bool]] = []
    for key, project in bindings.projects.items():
        root = project.root
        layout = evidence[key]["layout"]
        check_layout(root, layout)
        paths = (
            [root]
            if layout == "dedicated"
            else [root / name for name in ("pixi.toml", "pixi.lock", ".pixi")]
        )
        for path in [*paths, root / "wheels"]:
            checked_path(path)
            require(
                all(
                    not path.is_relative_to(other) and not other.is_relative_to(path)
                    for other, _ in result
                ),
                "overlapping Pixi projects",
            )
        result.extend((path, project.read_only) for path in paths)
        result.append((root / "wheels", True))
    return result


def validate_project_mounts(
    bindings: PythonBindings, evidence: Object, mounts: list[Object]
) -> None:
    """Verify the exact writable paths, nested wheelhouse and unrelated binds."""
    expected = dict(project_mounts(bindings, evidence))
    found: set[Path] = set()
    for mount in mounts:
        source = checked_path(mount["source"])
        target = Path(mount["target"])
        if source in expected:
            require(
                source not in found
                and target == source
                and mount["read_only"] is expected[source],
                "redirected or incorrectly protected Pixi mount",
            )
            found.add(source)
        else:
            require(
                all(
                    not path.is_relative_to(project_path)
                    and not project_path.is_relative_to(path)
                    for path in (source, target)
                    for project_path in expected
                ),
                "unsafe worker mount overlapping Pixi project",
            )
    require(found == set(expected), "incomplete Pixi project mounts")
