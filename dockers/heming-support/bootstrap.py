"""Verify and install the staged support release before any provider starts."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
import zipfile
from pathlib import Path
from typing import Any

OPT = Path("/opt/heming")
CONFIG = Path("/etc/heming/config")
LOGS = Path("/var/log/heming")
PROJECT = OPT / "admin-env"
type Json = dict[str, Any]


def digest(path: Path) -> str:
    """Hash one non-redirected release file.

    Parameters
    ----------
    path
        Path to a regular release file.

    Returns
    -------
    str
        Lowercase SHA-256 hex digest.
    """
    require(path.resolve() == path and path.is_file(), "release path")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition: object, field: str) -> None:
    """Stop bootstrap at the first failing release check.

    Parameters
    ----------
    condition
        Required predicate.
    field
        Identifier for the failing check.
    """
    if not condition:
        raise ValueError(field)


def _installed_wheels(site: Path) -> dict[str, str]:
    """Match the installed manager and library to the only staged wheels."""
    result: dict[str, str] = {}
    for package in ("heming_support_mgr", "heming"):
        wheels = list((OPT / "wheels").glob(package + "-*.whl"))
        require(len(wheels) == 1, package + "/wheels")
        with zipfile.ZipFile(wheels[0]) as wheel:
            require(package + "/__init__.py" in wheel.namelist(), package + "/missing")
            for entry in wheel.namelist():
                if entry.endswith((".py", "/entry_points.txt", "/METADATA")):
                    target = site / entry
                    require(
                        target.is_relative_to(site)
                        and target.resolve() == target
                        and target.read_bytes() == wheel.read(entry),
                        package + "/stale/" + entry,
                    )
        result[package] = digest(wheels[0])
    return result


def _install(deadline: float) -> Json:
    record = json.loads((CONFIG / "allocation.json").read_bytes())
    for source in (CONFIG, OPT / "wheels"):
        files = record["mounts"][str(source)]["inputs"]
        require(
            {
                str(p.relative_to(source))
                for p in source.rglob("*")
                if p.is_file() and p != CONFIG / "allocation.json"
            }
            == files.keys(),
            "release membership",
        )
        for key, expected in files.items():
            require(digest(source / key) == expected, "input/" + key)
    for key in ("pixi.toml", "pixi.lock"):
        target = PROJECT / key
        if target.exists():
            require(digest(CONFIG / key) == digest(target), key + "/stale")
        else:
            shutil.copyfile(CONFIG / key, target)
    environment = {
        **os.environ,
        "HOME": str(PROJECT),
        "PIXI_CACHE_DIR": str(PROJECT / "cache"),
    }
    with (LOGS / "install.log").open("ab") as log:
        os.fchown(log.fileno(), LOGS.stat().st_uid, LOGS.stat().st_gid)
        installed = subprocess.run(
            ["pixi", "install", "--locked", "--no-config"],
            check=False,
            cwd=PROJECT,
            env=environment,
            stdout=log,
            stderr=log,
            timeout=max(1, deadline - time.monotonic()),
        )
    require(installed.returncode == 0, "pixi/install")
    # Extension processes use the same immutable interpreter as the supervisor.
    subprocess.run(["chmod", "-R", "a+rX", str(PROJECT / ".pixi")], check=True)
    prefix = PROJECT / ".pixi/envs/default"
    binary = prefix / "bin/heming-support-mgr"
    require(
        not any(
            shutil.which(name)
            for name in ("heming-host-mgr", "heming-run-mgr", "heming-fleet-mgr")
        ),
        "unexpected manager on support PATH",
    )
    require(
        shutil.which("heming-support-mgr") == str(binary)
        and binary.resolve() == binary,
        "heming-support-mgr/entrypoint",
    )
    site = prefix / "lib/python3.12/site-packages"
    wheels = _installed_wheels(site)
    require(
        not os.environ.get("PYTHONPATH") and not os.environ.get("PYTHONHOME"),
        "untrusted Python import path",
    )
    require(
        binary.read_text().splitlines()[0]
        in {
            "#!" + str(prefix / "bin" / name)
            for name in ("python", "python3", "python3.12")
        }
        and Path(binary.read_text().splitlines()[0][2:]).resolve()
        == (prefix / "bin/python").resolve()
        and "from heming_support_mgr.cli import main" in binary.read_text(),
        "manager launcher",
    )
    metadata = subprocess.check_output(
        [
            str(prefix / "bin/python"),
            "-I",
            "-c",
            "from importlib.metadata import version;print(version('heming-support-mgr'),version('heming'))",
        ],
        text=True,
    )
    version, core = metadata.split()
    reported = subprocess.check_output(
        [str(binary), "--version"], text=True, timeout=10
    )
    require(
        version == core == reported.split()[-1]
        and all(
            len(list((OPT / "wheels").glob(f"{pkg}-{version}-*.whl"))) == 1
            for pkg in wheels
        ),
        "support manager release mismatch",
    )
    subprocess.run([str(binary), "--help"], check=True, capture_output=True, timeout=10)
    return {
        "version": version,
        "entrypoint": str(binary),
        "wheel": wheels["heming_support_mgr"],
        "core_wheel": wheels["heming"],
        "lock": digest(PROJECT / "pixi.lock"),
    }


if __name__ == "__main__":
    os.umask(0o077)
    try:
        installed = _install(
            time.monotonic() + int(os.environ["HEMING_SETUP_SECONDS"])
        )
        Path("/run/heming-support-installation.json").write_text(json.dumps(installed))
        os.execv(installed["entrypoint"], [installed["entrypoint"], "serve"])
    except (
        OSError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
        zipfile.BadZipFile,
    ) as exc:
        with (LOGS / "startup.log").open("a") as log:
            os.fchown(log.fileno(), LOGS.stat().st_uid, LOGS.stat().st_gid)
            print(
                str(exc) if isinstance(exc, ValueError) else type(exc).__name__,
                file=log,
            )
        raise SystemExit(1) from None
