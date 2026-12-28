"""Verify the release context before installation and the report image afterwards."""

from __future__ import annotations

import hashlib
import json
import platform
import re
import sys
import zipfile
from importlib import metadata
from pathlib import Path
from typing import Any

_PREFIX = Path("/opt/uv-tools/heming-task-report")
_ENTRY = Path("/usr/local/bin/heming-report-service")
_DIST = ("heming", "heming-task-report")


def _checksum(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _check(directory: Path, installed: bool) -> dict[str, Any]:
    target = {"x86_64": "linux-64", "aarch64": "linux-aarch64"}[platform.machine()]
    release = json.loads((directory / "release.json").read_bytes())
    wheels = release["wheels"]
    version = release["release"]
    if (
        release["schema_version"] != 1
        or not re.fullmatch(r"\d+\.\d+\.\d+", version)
        or target not in release["platforms"]
        or "heming-task-report" not in release["plugins"]
        or {
            "distribution": "heming-task-report",
            "version": version,
            "group": "heming.tasks",
            "name": "report",
        }
        not in release["extensions"]
        or set(wheels) != {file.name for file in directory.glob("*.whl")}
    ):
        raise ValueError("incompatible report release")
    for name, expected in wheels.items():
        path = directory / name
        if path.is_symlink() or not path.is_file() or _checksum(path) != expected:
            raise ValueError("release checksum mismatch")
    selected = {}
    for name in _DIST:
        prefix = name.replace("-", "_") + "-"
        (wheel,) = [w for w in wheels if w.startswith(prefix)]
        if not wheel.startswith(f"{prefix}{version}-"):
            raise ValueError("mismatched report wheel")
        selected[wheel] = wheels[wheel]
        if installed:
            dist = metadata.distribution(name)
            if (
                dist.version != version
                or Path(sys.prefix) != _PREFIX
                or json.loads(dist.read_text("direct_url.json") or "{}")
                .get("dir_info", {})
                .get("editable")
            ):
                raise ValueError("mismatched report installation")
            with zipfile.ZipFile(directory / wheel) as archive:
                for member in archive.namelist():
                    if member.endswith(".py"):
                        source = Path(str(dist.locate_file(member)))
                        if not source.resolve().is_relative_to(
                            _PREFIX
                        ) or source.read_bytes() != archive.read(member):
                            raise ValueError("unexpected report module")
    evidence: dict[str, Any] = {
        "release": version,
        "platform": target,
        "wheels": selected,
    }
    if installed:
        extensions = metadata.entry_points(group="heming.tasks", name="report")
        if (
            len(extensions) != 1
            or extensions["report"].value != "heming_task_report.plugin:ReportTask"
            or not _ENTRY.samefile(_PREFIX / "bin" / _ENTRY.name)
            or any(
                (d.name or "").startswith("heming-") and d.name not in _DIST
                for d in metadata.distributions()
            )
        ):
            raise ValueError("unexpected report entry point or manager")
        evidence["entrypoint_sha256"] = _checksum(_ENTRY)
    return evidence


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["release", directory]:
            print("heming-task-report==" + _check(Path(directory), False)["release"])
        case ["installed", directory]:
            print(json.dumps(_check(Path(directory), True), sort_keys=True))
        case _:
            raise SystemExit("usage: inventory.py release|installed DIRECTORY")
