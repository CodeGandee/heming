"""Owned Linux cgroups and immutable Docker target identities."""

from __future__ import annotations

import ctypes
import errno
import json
import os
import re
import shutil
import signal
import stat
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from .ledger import JsonObject, WatchdogError

CGROUP_MOUNT = Path("/sys/fs/cgroup")
CONTAINER_ID = re.compile(r"[a-f0-9]{64}")
_PERMANENT_DIR_ERRNOS = frozenset(
    {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EACCES, errno.EPERM}
)


class PermanentTargetError(OSError):
    """Signal an unrecoverable target identity or path mismatch."""


def _pidfd_syscall(number: int, *args: int) -> int:
    # The locked Linux Python build does not expose pidfd calls. Both
    # supported architectures use these Linux syscall numbers.
    if os.uname().machine not in {"x86_64", "aarch64"}:
        raise OSError(errno.ENOSYS, "PID file descriptors are unavailable")
    libc = ctypes.CDLL(None, use_errno=True)
    result = int(libc.syscall(number, *args))
    if result == -1:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


def pidfd_open(pid: int) -> int:
    """Pin a Linux process identity in the locked runtime.

    Parameters
    ----------
    pid
        Process ID in the caller's namespace.

    Returns
    -------
    int
        Process file descriptor. The caller must close it.
    """
    return _pidfd_syscall(434, pid, 0)


def pidfd_signal(pidfd: int, sig: int) -> None:
    """Send a signal to a pinned process without resolving the PID again.

    Parameters
    ----------
    pidfd
        Open process file descriptor.
    sig
        Signal number or zero to check liveness.
    """
    _pidfd_syscall(424, pidfd, sig, 0, 0)


def process_state(pid: int) -> tuple[int, str, int]:
    """Read process identity, state and kernel wait status from procfs."""
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[19]), fields[0], int(fields[49])


def _process_cgroup(pid: int) -> str:
    return next(
        entry[3:]
        for entry in Path(f"/proc/{pid}/cgroup").read_text().splitlines()
        if entry.startswith("0::")
    )


def _docker_binary() -> str:
    return shutil.which("docker") or "/usr/bin/docker"


def _docker(target: JsonObject, *args: str) -> str:
    return subprocess.check_output(
        [_docker_binary(), "--host", target["docker_socket"], *args],
        text=True,
        stderr=subprocess.PIPE,
        timeout=2,
    )


def _docker_state(target: JsonObject) -> JsonObject:
    raw = _docker(target, "inspect", "--type", "container", target["container_id"])
    info: JsonObject = json.loads(raw)[0]
    labels = info["Config"]["Labels"] or {}
    if labels.get("heming.role") == "run":
        raise OSError("A managed run cannot be a standalone Watchdog target")
    if info["Id"] != target["container_id"] or any(
        labels.get(key) != value for key, value in target["labels"].items()
    ):
        raise OSError("Docker target identity changed")
    state: JsonObject = info["State"]
    if (
        target.get("started_at") is not None
        and target["started_at"] != state["StartedAt"]
    ):
        raise OSError("Docker execution generation changed")
    if info["HostConfig"]["RestartPolicy"]["Name"] not in {"", "no"}:
        raise OSError("Docker target has a runtime restart policy")
    return state


def _docker_target(request: JsonObject, executor: JsonObject) -> JsonObject:
    container_id = request.get("container_id")
    labels = request.get("labels")
    started_at = request.get("started_at")
    if (
        not isinstance(container_id, str)
        or not CONTAINER_ID.fullmatch(container_id)
        or not isinstance(labels, dict)
        or not labels
        or any(
            not isinstance(k, str) or not isinstance(v, str) for k, v in labels.items()
        )
        or started_at is not None
        and not isinstance(started_at, str)
    ):
        raise WatchdogError(
            "invalid", "Docker target needs its full ID and ownership labels"
        )
    target = {
        "kind": "docker",
        "container_id": container_id,
        "labels": labels,
        "docker_socket": "unix://"
        + (executor.get("docker_socket") or "/var/run/docker.sock"),
        "started_at": started_at,
    }
    state = _docker_state(target)
    if started_at is None and state["Status"] != "created":
        raise OSError(
            "Previously started Docker targets need an exact execution generation"
        )
    return target


def prepare_target(request: JsonObject, executor: JsonObject) -> JsonObject:
    """Allocate or verify an owned target without allowing it to run."""
    kind = request.get("kind")
    if kind == "docker":
        if executor["kind"] != "docker":
            raise WatchdogError(
                "invalid", "This executor does not support Docker targets"
            )
        return _docker_target(request, executor)
    if kind != "cgroup":
        raise WatchdogError("invalid", "Unknown target kind")
    pid, start_ticks = request.get("pid"), request.get("start_ticks")
    if type(pid) is not int or pid <= 1 or type(start_ticks) is not int:
        raise WatchdogError("invalid", "A host PID and its start ticks are required")
    root = executor.get("cgroup_root")
    if parent := request.get("parent_container"):
        if not isinstance(parent, dict):
            raise WatchdogError("invalid", "Malformed parent container identity")
        parent_target = _docker_target(parent, executor)
        parent_pid = _docker_state(parent_target)["Pid"]
        if parent_pid <= 1:
            raise OSError("Parent container is not running")
        group = _process_cgroup(parent_pid)
        process_group = _process_cgroup(pid)
        if group == "/" or not Path(process_group).is_relative_to(group):
            raise OSError("Gated child is outside its authenticated parent container")
        root = CGROUP_MOUNT / process_group.lstrip("/")
    if not root:
        raise WatchdogError("setup_failed", "No delegated cgroup v2 root configured")
    directory = Path(root).resolve() / f"job-{uuid4().hex}"
    if (
        not directory.is_relative_to(CGROUP_MOUNT)
        or not (directory.parent / "cgroup.controllers").is_file()
    ):
        raise WatchdogError(
            "setup_failed", "Configured cgroup v2 delegation is unavailable"
        )
    if process_state(pid)[0] != start_ticks:
        raise OSError("Process identity changed before scope setup")
    directory.mkdir()
    try:
        for name in ("cgroup.procs", "cgroup.kill"):
            fd = os.open(directory / name, os.O_WRONLY)
            os.close(fd)
        info = directory.stat()
        return {
            "kind": kind,
            "pid": pid,
            "start_ticks": start_ticks,
            "path": str(directory),
            "device": info.st_dev,
            "inode": info.st_ino,
        }
    except BaseException:
        directory.rmdir()
        raise


def prepare_http_target(
    request: JsonObject, *, docker_socket: str | None = None
) -> JsonObject:
    """Validate and bind an HTTP ``/v1/scopes`` supervision target.

    Parameters
    ----------
    request : JsonObject
        Target payload containing ``kind`` (``"cgroup"``, ``"container"``, or
        ``"process"``) plus optional ``cgroup_path``, ``container_id``, ``pid``,
        and ``start_ticks``.
    docker_socket : str or None, optional
        Optional Docker daemon Unix socket path for ``container`` targets.

    Returns
    -------
    JsonObject
        Normalized durable target descriptor stored in the ledger.
    """
    kind = request.get("kind")
    if kind not in {"cgroup", "container", "process"}:
        raise WatchdogError(
            "invalid", "target.kind must be 'cgroup', 'container', or 'process'"
        )
    cgroup_path = request.get("cgroup_path")
    container_id = request.get("container_id")
    pid = request.get("pid")
    start_ticks = request.get("start_ticks")

    if cgroup_path is not None and (
        not isinstance(cgroup_path, str)
        or not cgroup_path
        or "\0" in cgroup_path
        or not Path(cgroup_path).is_absolute()
    ):
        raise WatchdogError("invalid", "target.cgroup_path must be an absolute path")
    if container_id is not None and (
        not isinstance(container_id, str)
        or not container_id
        or "\0" in container_id
        or any(ch.isspace() for ch in container_id)
    ):
        raise WatchdogError(
            "invalid", "target.container_id must be a non-empty identifier"
        )
    if pid is not None and (type(pid) is not int or pid <= 1):
        raise WatchdogError("invalid", "target.pid must be an integer > 1")
    if start_ticks is not None and (type(start_ticks) is not int or start_ticks <= 0):
        raise WatchdogError("invalid", "target.start_ticks must be a positive integer")

    if kind == "process":
        if pid is None:
            return {"kind": "logical", "requested_kind": "process"}
        resolved_ticks = start_ticks
        if resolved_ticks is None:
            try:
                resolved_ticks = process_state(pid)[0]
            except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
                raise WatchdogError(
                    "invalid", "Cannot inspect target process in /proc"
                ) from None
        return {
            "kind": "process",
            "pid": pid,
            "start_ticks": resolved_ticks,
        }

    if kind == "container":
        if "labels" in request or "started_at" in request:
            if not request.get("started_at"):
                raise WatchdogError("invalid", "Missing execution generation")
            return _docker_target(request, {"docker_socket": docker_socket})
        if container_id is None:
            return {"kind": "logical", "requested_kind": "container"}
        return {
            "kind": "container",
            "container_id": container_id,
            "docker_socket": "unix://" + (docker_socket or "/var/run/docker.sock"),
        }

    # kind == "cgroup"
    if cgroup_path is None:
        if pid is not None:
            resolved_ticks = start_ticks
            if resolved_ticks is None:
                try:
                    resolved_ticks = process_state(pid)[0]
                except (
                    FileNotFoundError,
                    ProcessLookupError,
                    PermissionError,
                    OSError,
                ):
                    raise WatchdogError(
                        "invalid", "Cannot inspect target process in /proc"
                    ) from None
            return {
                "kind": "process",
                "pid": pid,
                "start_ticks": resolved_ticks,
            }
        return {"kind": "logical", "requested_kind": "cgroup"}

    try:
        fd = os.open(cgroup_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise WatchdogError(
            "invalid",
            f"target.cgroup_path is not an accessible directory: {exc.strerror}",
        ) from None
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)

    resolved_ticks = start_ticks
    if pid is not None and resolved_ticks is None:
        try:
            resolved_ticks = process_state(pid)[0]
        except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
            raise WatchdogError(
                "invalid", "Cannot inspect target process in /proc"
            ) from None
    return {
        "kind": "cgroup",
        "path": cgroup_path,
        "device": info.st_dev,
        "inode": info.st_ino,
        "owned": False,
        "pid": pid,
        "start_ticks": resolved_ticks,
    }


@contextmanager
def _directory(target: JsonObject) -> Iterator[int]:
    try:
        fd = os.open(target["path"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in _PERMANENT_DIR_ERRNOS:
            raise PermanentTargetError(exc.errno, exc.strerror) from exc
        raise
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != (target["device"], target["inode"]):
            raise PermanentTargetError(errno.ESTALE, "Cgroup identity changed")
        yield fd
    finally:
        os.close(fd)


def _write(fd: int, name: str, data: str) -> None:
    control = os.open(name, os.O_WRONLY, dir_fd=fd)
    try:
        os.write(control, data.encode())
    finally:
        os.close(control)


def _read(fd: int, name: str) -> str:
    with os.fdopen(os.open(name, os.O_RDONLY, dir_fd=fd)) as source:
        return source.read()


def attach(target: JsonObject) -> None:
    """Move a still-gated process into the recorded delegated cgroup."""
    if target["kind"] == "docker":
        _docker_state(target)
        return
    pid = target["pid"]
    pidfd = pidfd_open(pid)
    try:
        with _directory(target) as fd:
            if process_state(pid)[0] != target["start_ticks"]:
                raise OSError("Process identity changed before placement")
            _write(fd, "cgroup.procs", str(pid))
            pidfd_signal(pidfd, 0)
            if process_state(pid)[0] != target["start_ticks"] or _process_cgroup(
                pid
            ) != _relative(target):
                raise OSError("Cannot verify placement of the gated process")
    finally:
        os.close(pidfd)


def _relative(target: JsonObject) -> str:
    return "/" + str(Path(target["path"]).relative_to(CGROUP_MOUNT))


def start_docker(target: JsonObject) -> None:
    """Start a verified, stopped container using its immutable ID."""
    original = _docker_state(target)
    if original["Status"] != "created":
        raise OSError("Docker launch target is not newly created")
    try:
        _docker(target, "start", target["container_id"])
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
        # The engine can launch the container before the CLI acknowledges it.
        # Inspect the same labeled ID without issuing another start.
        observed = _docker_state(target)
        if (
            observed["Status"] not in {"running", "exited"}
            or not observed["StartedAt"]
            or observed["StartedAt"] == original["StartedAt"]
            or observed.get("Error")
        ):
            raise


def _container_state(target: JsonObject) -> JsonObject | None:
    try:
        raw = _docker(target, "inspect", "--type", "container", target["container_id"])
    except subprocess.CalledProcessError as error:
        stderr = (error.stderr or "").lower()
        if "no such container" in stderr or "no such object" in stderr:
            return None
        raise
    info: JsonObject = json.loads(raw)[0]
    if (info.get("Config", {}).get("Labels") or {}).get("heming.role") == "run":
        raise OSError("A managed run cannot be a standalone Watchdog target")
    state: JsonObject = info["State"]
    return state


def _signal_verified_process(pid: int, start_ticks: int, *, force: bool) -> None:
    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        pidfd = pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return
    try:
        try:
            current_ticks, state, _ = process_state(pid)
        except (FileNotFoundError, ProcessLookupError):
            return
        if current_ticks != start_ticks or state == "Z":
            return
        try:
            pgid = os.getpgid(pid)
        except (ProcessLookupError, PermissionError, OSError):
            pgid = -1
        if pgid == pid and pid != os.getpgrp():
            try:
                os.killpg(pid, sig)
            except (ProcessLookupError, PermissionError, OSError):
                pass
        try:
            pidfd_signal(pidfd, sig)
        except (ProcessLookupError, FileNotFoundError):
            pass
    finally:
        os.close(pidfd)


def exited(target: JsonObject) -> bool:
    """Verify an owned scope is empty or its container has stopped."""
    kind = target["kind"]
    if kind == "logical":
        return True
    if kind == "process":
        try:
            start_ticks, state, _ = process_state(target["pid"])
        except (FileNotFoundError, ProcessLookupError):
            return True
        return start_ticks != target["start_ticks"] or state == "Z"
    if kind == "container":
        container_state = _container_state(target)
        return container_state is None or container_state["Status"] in {
            "exited",
            "dead",
        }
    if kind == "docker":
        return _docker_state(target)["Status"] in {"exited", "dead"}
    with _directory(target) as fd:
        try:
            events = _read(fd, "cgroup.events")
        except FileNotFoundError:
            try:
                procs = _read(fd, "cgroup.procs")
            except FileNotFoundError as exc:
                raise PermanentTargetError(
                    errno.ENOENT, "Cgroup control files are missing"
                ) from exc
            return not procs.strip()
        return "populated 0" in events.splitlines()


def observed_exit_code(target: JsonObject) -> int | None:
    """Read a kernel or runtime exit status for the retained identity."""
    kind = target["kind"]
    if kind == "logical":
        return None
    if kind == "container":
        state = _container_state(target)
        if state is not None and state["Status"] == "exited":
            return int(state["ExitCode"])
        return None
    if kind == "docker":
        state = _docker_state(target)
        if state["Status"] == "exited":
            return int(state["ExitCode"])
        return None
    pid = target.get("pid")
    if type(pid) is not int:
        return None
    try:
        start_ticks, process_status, status = process_state(pid)
        if start_ticks != target["start_ticks"] or process_status != "Z":
            return None
        # Linux redacts the wait status in /proc/PID/stat to zero without
        # ptrace read access. The user namespace link uses the same check
        # and remains available for a zombie with visible credentials.
        if not os.readlink(f"/proc/{pid}/ns/user").startswith("user:["):
            return None
        if process_state(pid) == (start_ticks, process_status, status):
            return os.waitstatus_to_exitcode(status)
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        pass
    return None


def _signal_members(
    fd: int, relative: str, sig: signal.Signals = signal.SIGTERM
) -> None:
    for entry in _read(fd, "cgroup.procs").split():
        pid = int(entry)
        try:
            pidfd = pidfd_open(pid)
            try:
                if _process_cgroup(pid) == relative:
                    pidfd_signal(pidfd, sig)
            finally:
                os.close(pidfd)
        except (ProcessLookupError, FileNotFoundError):
            continue
    for name in os.listdir(fd):
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child = os.open(
                name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
            )
            try:
                _signal_members(child, f"{relative}/{name}", sig)
            finally:
                os.close(child)


def stop(target: JsonObject, *, force: bool) -> bool:
    """Signal the verified target, returning whether an unopened Docker gate was removed."""
    kind = target["kind"]
    if kind == "logical":
        return False
    if kind == "process":
        _signal_verified_process(target["pid"], target["start_ticks"], force=force)
        return False
    if kind == "container":
        state = _container_state(target)
        if state is None:
            return False
        status = state["Status"]
        if status not in {"created", "exited", "dead"}:
            try:
                _docker(
                    target,
                    "kill",
                    "--signal",
                    "KILL" if force else "TERM",
                    target["container_id"],
                )
            except subprocess.CalledProcessError as error:
                stderr = (error.stderr or "").lower()
                if "is not running" not in stderr and "no such container" not in stderr:
                    raise
        return False
    if kind == "docker":
        status = _docker_state(target)["Status"]
        if status == "created":
            # Removing the immutable ID fences a delayed docker start. A
            # simultaneous start makes the nonforced removal fail safely.
            try:
                _docker(target, "rm", target["container_id"])
                return True
            except subprocess.CalledProcessError:
                status = _docker_state(target)["Status"]
        if status not in {"created", "exited", "dead"}:
            _docker(
                target,
                "kill",
                "--signal",
                "KILL" if force else "TERM",
                target["container_id"],
            )
        return False
    with _directory(target) as fd:
        in_cgroupfs = Path(target["path"]).is_relative_to(CGROUP_MOUNT)
        if force:
            try:
                _write(fd, "cgroup.kill", "1")
            except FileNotFoundError:
                if in_cgroupfs:
                    _signal_members(fd, _relative(target), signal.SIGKILL)
            if (
                not in_cgroupfs
                and type(target.get("pid")) is int
                and type(target.get("start_ticks")) is int
            ):
                _signal_verified_process(
                    target["pid"], target["start_ticks"], force=True
                )
        else:
            if in_cgroupfs:
                _signal_members(fd, _relative(target), signal.SIGTERM)
            elif (
                type(target.get("pid")) is int
                and type(target.get("start_ticks")) is int
            ):
                _signal_verified_process(
                    target["pid"], target["start_ticks"], force=False
                )
    return False


def remove_empty(target: JsonObject) -> None:
    """Remove an owned cgroup after durable verification of its exit."""
    if target["kind"] == "cgroup" and target.get("owned", True):
        with _directory(target):
            Path(target["path"]).rmdir()
