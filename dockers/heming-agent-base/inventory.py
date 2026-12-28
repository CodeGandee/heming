"""Build-time checks for trusted run software and effective account boundaries."""

from __future__ import annotations

import base64
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path("/opt/heming")
FLEET = Path("/opt/uv-tools/heming-fleet-mgr")
TOOL = Path("/opt/uv-tools/heming-run-mgr")
ENTRY = Path("/usr/local/bin/heming-run-mgr")


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _release(directory: Path) -> dict[str, str]:
    manifest = json.loads((directory / "release.json").read_bytes())
    files = manifest["wheels"]
    required = ("heming", "heming_run_mgr", "heming_fleet_mgr")
    if (
        manifest["schema_version"] != 1
        or not re.fullmatch(r"\d+\.\d+\.\d+", manifest.get("release", ""))
        or not isinstance(files, dict)
        or set(files) != {p.name for p in directory.glob("*.whl")}
        or any(
            sum(name.startswith(pkg + "-") for name in files) != 1 for pkg in required
        )
    ):
        raise ValueError("Missing or ambiguous run wheels")
    for pkg in required:
        wheel = next(w for w in files if w.startswith(pkg + "-"))
        if not wheel.startswith(f"{pkg}-{manifest['release']}-"):
            raise ValueError(f"{pkg} expected {manifest['release']}, observed {wheel}")
    for name, sha in files.items():
        path = directory / name
        if path.is_symlink() or not path.is_file() or _digest(path) != sha:
            raise ValueError("Release checksum mismatch")
    return {
        name: sha
        for name, sha in files.items()
        if name.startswith(tuple(p + "-" for p in required))
    }


def _verify_install(name: str, module: str, expected: Path) -> str:
    dist = importlib.metadata.distribution(name)
    spec = importlib.util.find_spec(module)
    if (
        Path(sys.prefix) != expected
        or not spec
        or not spec.origin
        or not Path(spec.origin).resolve().is_relative_to(expected)
        or Path(spec.origin) != dist.locate_file(module.replace(".", "/") + ".py")
        or (
            dist.read_text("direct_url.json")
            and json.loads(dist.read_text("direct_url.json") or "{}")
            .get("dir_info", {})
            .get("editable")
        )
    ):
        raise ValueError("Shadowed or editable service installation")
    for file in dist.files or ():
        if (
            (file.suffix == ".py" or "system-skills" in file.parts)
            and file.hash is not None
            and file.hash.mode == "sha256"
        ):
            data = hashlib.sha256(Path(file.locate()).read_bytes()).digest()
            if base64.urlsafe_b64encode(data).decode().rstrip("=") != file.hash.value:
                raise ValueError("Distribution contents changed")
    return dist.version


def _catalog(release: str) -> dict[str, Any]:
    entry = ENTRY.with_name("heming-fleet-mgr")
    if not entry.samefile(FLEET / "bin" / entry.name):
        raise ValueError("Unmatched fleet launcher")
    catalog: dict[str, Any] = json.loads(
        subprocess.check_output(
            [entry, "--json", "system-skills", "list"], text=True, timeout=20
        )
    )
    if catalog.get("release") != release or not any(
        skill.get("name") == "heming-agent-harness" and skill.get("digest")
        for skill in catalog.get("skills", [])
    ):
        raise ValueError("Unmatched fleet catalog")
    return catalog


def _inventory() -> dict[str, Any]:
    if not sys.flags.isolated or "PYTHONPATH" in os.environ:
        raise ValueError("Invalid Python import path")
    version = _verify_install("heming-run-mgr", "heming_run_mgr.cli", TOOL)
    library = _verify_install("heming", "heming.support", TOOL)
    fleet_version, fleet_library = json.loads(
        subprocess.check_output(
            [FLEET / "bin/python", "-I", __file__, "fleet"], text=True
        )
    )
    wheels = json.loads((ROOT / "wheels.json").read_bytes())
    if not (version == library == fleet_version == fleet_library) or any(
        sum(w.startswith(f"{pkg}-{version}-") for w in wheels) != 1
        for pkg in ("heming_run_mgr", "heming", "heming_fleet_mgr")
    ):
        raise ValueError("Unmatched fleet authoring installation")
    return {
        "schema_version": 1,
        "houmao": json.loads((ROOT / "houmao.json").read_bytes()),
        "run_manager_version": version,
        "entrypoint_sha256": _digest(ENTRY),
        "library_version": library,
        "fleet_manager_version": fleet_version,
        "system_skills": _catalog(fleet_version),
        "wheels": wheels,
    }


def _worker_manager() -> dict[str, Any]:
    """Check the deployed manager under the actual worker identity."""
    config = json.loads((ROOT / "config/capabilities.json").read_bytes())
    plan = config.get("worker_accounts", {"mode": "shared"})
    accounts = plan.get("members", {})
    if plan["mode"] == "shared" and not accounts:
        if os.geteuid() != 20002 or os.getegid() != 20002:
            raise ValueError("Wrong worker identity")
    else:
        owner = pwd.getpwuid(os.geteuid())
        if (
            plan["mode"] != "per-agent"
            or sum(
                v["uid"] == os.geteuid()
                and v["gid"] == os.getegid()
                and owner.pw_name == v["name"]
                and owner.pw_dir == os.environ["HOME"] == v["home"]
                and set(os.getgroups()) == set(v["groups"])
                for v in accounts.values()
            )
            != 1
        ):
            raise ValueError("Unbound worker identity")
    if not sys.flags.isolated or "PYTHONPATH" in os.environ:
        raise ValueError("Unverified worker manager import path")
    binary = ENTRY
    if (
        shutil.which(binary.name) != str(binary)
        or os.access(binary, os.W_OK)
        or not binary.samefile(TOOL / "bin" / binary.name)
    ):
        raise ValueError("Shadowed or stale worker manager")
    saved = json.loads((ROOT / "inventory.json").read_bytes())
    wheels = json.loads((ROOT / "wheels.json").read_bytes())
    versions = {
        "run_manager_version": _verify_install(
            "heming-run-mgr", "heming_run_mgr.cli", TOOL
        ),
        "library_version": _verify_install("heming", "heming.mgr.catalog", TOOL),
    }
    catalog = _catalog(versions["library_version"])
    if (
        saved["schema_version"] != 1
        or saved.get("system_skills") != catalog
        or saved.get("fleet_manager_version") != versions["library_version"]
        or versions["run_manager_version"] != versions["library_version"]
        or saved.get("entrypoint_sha256") != _digest(binary)
        or saved["wheels"] != wheels
        or any(saved[k] != v for k, v in versions.items())
        or any(
            sum(name.startswith(f"{prefix}-{version}-") for name in wheels) != 1
            for prefix, version in (
                ("heming_run_mgr", versions["run_manager_version"]),
                ("heming", versions["library_version"]),
                ("heming_fleet_mgr", versions["library_version"]),
            )
        )
    ):
        raise ValueError("Worker manager installation changed")
    return {
        **versions,
        "wheels": wheels,
        "entrypoint_sha256": saved["entrypoint_sha256"],
        "system_skills": catalog,
    }


def _probe(worker: bool) -> None:
    expected = 20002 if worker else 20001
    if os.geteuid() != expected or os.getegid() != expected:
        raise ValueError("Wrong effective account")
    if worker:
        if any(
            os.access(p, os.R_OK)
            for p in (
                Path("/home/heming-service"),
                Path("/run/heming"),
            )
        ):
            raise ValueError("Worker received service access")
    elif 20002 not in os.getgroups():
        raise ValueError("Service cannot set agent socket group")
    for tool in ("uv", "pixi", "houmao-mgr", "heming-run-mgr", "heming-fleet-mgr"):
        path = shutil.which(tool)
        if path != "/usr/local/bin/" + tool or os.access(path, os.W_OK):
            raise ValueError("Shadowed or writable tool")
        subprocess.run([path, "--version"], check=True)
    for name, digest in json.loads((ROOT / "houmao.json").read_bytes())[
        "sha256"
    ].items():
        tool_path = Path("/usr/local/bin") / name
        if (
            shutil.which(name) != str(tool_path)
            or os.access(tool_path, os.W_OK)
            or _digest(tool_path) != digest
        ):
            raise ValueError(f"Untrusted Houmao executable {name}")
    for name in (
        "heming-host-mgr",
        "heming-support-mgr",
    ):
        if shutil.which(name):
            raise ValueError("Unexpected management executable")
    if not worker:
        executable = ENTRY.resolve(strict=True)
        for item in (executable, *executable.parents):
            info = item.stat()
            if info.st_uid not in (0, expected) or info.st_mode & 0o022:
                raise ValueError(f"Untrusted service executable path: {item}")
        if any(os.access(p, os.W_OK) for p in (TOOL, FLEET)):
            raise ValueError("Writable trusted installation")
        saved = json.loads((ROOT / "inventory.json").read_bytes())
        if saved != _inventory():
            raise ValueError("Service installation changed")


if __name__ == "__main__":
    action = sys.argv[1]
    if action == "fleet":
        print(
            json.dumps(
                [
                    _verify_install("heming-fleet-mgr", "heming_fleet_mgr.cli", FLEET),
                    _verify_install("heming", "heming.fleet.common", FLEET),
                ]
            )
        )
    elif action == "release":
        print(json.dumps(_release(Path(sys.argv[2])), sort_keys=True))
    elif action == "worker-manager":
        print(json.dumps(_worker_manager(), sort_keys=True))
    elif action == "inventory":
        print(json.dumps(_inventory(), sort_keys=True))
    elif action in {"worker", "service"}:
        _probe(worker=action == "worker")
    elif action == "accounts":
        for suffix, uid in (("service", 20001), ("worker", 20002)):
            entry = pwd.getpwnam("heming-" + suffix)
            if entry.pw_uid != uid or entry.pw_gid != uid:
                raise ValueError("Invalid image user identity")
        print(
            json.dumps(
                {
                    kind: (Path("/etc") / kind).read_text()
                    for kind in ("passwd", "group")
                }
            )
        )
    else:
        raise ValueError("Unknown inventory operation")
