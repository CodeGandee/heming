"""Read host inventories without starting containers or running project code."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tomllib

from heming.plugins import get_registry

from .doctor_types import Docker, DockerImage, Outcome, Pixi, ResourceBackend


def _inventory(timeout: float, *argv: str) -> str:
    result = subprocess.run(
        argv,
        env={k: v for k, v in os.environ.items() if not k.startswith("DOCKER_")},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
        check=True,
    )
    return result.stdout.decode().strip()


def _docker(check: Docker | DockerImage) -> Outcome:
    docker = ("docker", "--host", "unix:///var/run/docker.sock")
    if isinstance(check, DockerImage):
        image_id = _inventory(
            check.timeout_seconds,
            *docker,
            "image",
            "inspect",
            "--format",
            "{{.Id}}",
            "--",
            check.image,
        )
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
            return Outcome("UNVERIFIED", "Invalid local image identity")
        return Outcome("PASS", "Local image is present")

    runtimes = json.loads(
        _inventory(
            check.timeout_seconds, *docker, "info", "--format", "{{json .Runtimes}}"
        )
    )
    if not isinstance(runtimes, dict):
        return Outcome("UNVERIFIED", "Invalid Docker runtime inventory")
    if any(name not in runtimes for name in check.required_runtimes):
        return Outcome("FAIL", "Required Docker runtime is missing")
    return Outcome("PASS", "Local daemon and requested runtimes are available")


def _resource_backend(check: ResourceBackend) -> Outcome:
    plugin = get_registry().get_resource_backend(check.backend)
    if plugin is None:
        return Outcome("FAIL", "Requested resource backend plugin is not installed")
    units = list(plugin.discover())
    if not units:
        return Outcome("FAIL", "No resource units discovered by backend")
    by_id = {unit.unit_id: unit for unit in units}
    if check.units:
        missing = [uid for uid in check.units if uid not in by_id]
        if missing:
            return Outcome("FAIL", "Requested resource unit is missing")
        selected = [by_id[uid] for uid in check.units]
    else:
        selected = units
    if any(
        bool(unit.fences)
        or unit.status.upper()
        in {"FENCED", "UNHEALTHY", "ERROR", "FAULT", "RED", "MISSING"}
        or unit.metadata.get("healthy") is False
        for unit in selected
    ):
        return Outcome(
            "WARN", "One or more resource units reported fenced or unhealthy"
        )
    return Outcome("PASS", "Requested resource backend units are healthy")


def _pixi(check: Pixi) -> Outcome:
    manifest = check.manifest
    fd = os.open(manifest, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return Outcome("FAIL", "Pixi manifest is not a regular file")
        data = stream.read(2**20 + 1)
    if len(data) > 2**20:
        return Outcome("UNVERIFIED", "Pixi manifest exceeds inspection limit")
    project = tomllib.loads(data.decode())
    if manifest.name == "pyproject.toml":
        project = project["tool"]["pixi"]
    if not isinstance(project, dict):
        return Outcome("FAIL", "Invalid Pixi project")
    environments = project.get("environments", {})
    if not isinstance(
        project.get("workspace", project.get("project")), dict
    ) or not isinstance(environments, dict):
        return Outcome("FAIL", "Invalid Pixi project")
    if check.environment != "default" and check.environment not in environments:
        return Outcome("FAIL", "Pixi environment is not declared")
    prefix = manifest.parent.resolve(strict=True) / ".pixi" / "envs" / check.environment
    python = (prefix / "bin/python").resolve(strict=True)
    if (
        prefix.resolve(strict=True) != prefix
        or not python.is_relative_to(prefix)
        or not python.is_file()
        or not os.access(python, os.X_OK)
    ):
        return Outcome("FAIL", "Invalid Pixi interpreter")
    return Outcome("PASS", "Pixi environment has an executable Python")


def check_local(check: Docker | DockerImage | ResourceBackend | Pixi) -> Outcome:
    """Check a single local resource with no repairs or active workloads.

    Parameters
    ----------
    check
        Validated host inventory, plugin backend, or Pixi project declaration.

    Returns
    -------
    Outcome
        Public result without command output, paths or exception details.
    """
    if isinstance(check, Pixi):
        try:
            return _pixi(check)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError):
            return Outcome("FAIL", "Pixi project or interpreter is unavailable")
    if isinstance(check, ResourceBackend):
        try:
            return _resource_backend(check)
        except (OSError, ValueError, RuntimeError):
            return Outcome("FAIL", "Resource backend discovery failed")
    try:
        return _docker(check)
    except subprocess.TimeoutExpired:
        return Outcome("UNVERIFIED", "Host inventory timed out")
    except (OSError, subprocess.CalledProcessError):
        return Outcome("FAIL", "Host inventory command failed")
    except ValueError:
        return Outcome("UNVERIFIED", "Invalid host inventory response")
