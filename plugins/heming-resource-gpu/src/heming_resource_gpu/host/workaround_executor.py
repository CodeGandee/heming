"""Launch and reconcile a single host-authorized workaround attempt."""

from __future__ import annotations

import json
import math
import os
import re
import select
import signal
import struct
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from ..watchdog.ledger import GPU_UUID, boot_id, boot_ns
from ..watchdog.targets import CONTAINER_ID, pidfd_open, pidfd_signal, process_state
from .contracts import Document, fingerprint
from .docker import _docker, _gpu_runtime
from .workaround_policy import (
    WorkaroundAccess,
    WorkaroundDescriptor,
    WorkaroundSettings,
)

type RecordTarget = Callable[[Document], None]
type CheckTarget = Callable[[Document], bool]
type Outcome = Literal["completed", "failed", "timeout", "contended", "interrupted"]

_CHILD = Path(__file__).with_name("_workaround_child.py").resolve()
_POLL_S = 0.1
_CLEANUP_S = 2.0


@dataclass(frozen=True)
class ExecutionResult:
    """Report one action without drawing any inference about GPU eligibility.

    Attributes
    ----------
    outcome, reason
        Action disposition and a safe diagnostic independent of postconditions.
    cleanup
        True only when there is no outstanding execution or removal obligation.
    target
        Private journal identity, suitable for exact-target reconciliation.
    """

    outcome: Outcome
    reason: str
    cleanup: bool
    target: Document


class _Stop(Exception):
    def __init__(self, reason: str, outcome: Outcome = "failed"):
        self.reason = reason
        self.outcome = outcome


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise _Stop(reason)


def _deadline(token: str, gpu_uuid: str, timeout_s: float) -> float:
    _require(
        isinstance(token, str)
        and re.fullmatch(r"[a-f0-9]{32}", token)
        and isinstance(gpu_uuid, str)
        and GPU_UUID.fullmatch(gpu_uuid)
        and type(timeout_s) in (int, float)
        and 0 < timeout_s <= 2**31 - 1,
        "invalid_attempt",
    )
    return boot_ns() / 1e9 + timeout_s


def _remaining(deadline: float) -> float:
    left = deadline - boot_ns() / 1e9
    if left <= 0:
        raise _Stop("execution_deadline", "timeout")
    return left


def _check(check: CheckTarget, target: Document, deadline: float) -> None:
    _remaining(deadline)
    try:
        valid = check(dict(target))
    except Exception:  # noqa: BLE001 -- callbacks fail closed without exposing diagnostic text.
        raise _Stop("monitor_unavailable", "contended") from None
    if valid is not True:
        raise _Stop("authority_or_activity_changed", "contended")
    _remaining(deadline)


def _record(record: RecordTarget, target: Document) -> None:
    try:
        record(dict(target))
    except Exception:  # noqa: BLE001 -- callbacks fail closed without exposing diagnostic text.
        raise _Stop("identity_not_committed") from None


def _arguments(target: Document) -> list[str]:
    return [
        sys.executable,
        "-I",
        "-S",
        "-B",
        str(_CHILD),
        target["token"],
        target["gpu_uuid"],
        str(target["parent"]),
    ]


def _matches(target: Document) -> bool:
    pid = target["pid"]
    ticks, state, _ = process_state(pid)
    return (
        target["boot_id"] == boot_id()
        and ticks == target["start_ticks"]
        and state not in ("Z", "X")
        and Path(f"/proc/{pid}/cmdline").read_bytes()
        == b"".join(os.fsencode(item) + b"\0" for item in _arguments(target))
    )


def _event(fd: int, timeout: float) -> bool:
    events = select.poll()
    events.register(fd, select.POLLIN)
    found = events.poll(min(2**31 - 1, math.ceil(timeout * 1000)))
    return bool(found and found[0][1] & (select.POLLIN | select.POLLHUP))


def _cancel_process(target: Document, deadline: float) -> bool:
    pid = target["pid"]
    _require(
        type(pid) is int
        and pid > 1
        and pid != os.getpid()
        and type(target["start_ticks"]) is int
        and target["start_ticks"] > 0
        and type(target["parent"]) is int
        and target["parent"] > 0,
        "invalid_process_identity",
    )
    try:
        fd = pidfd_open(pid)
    except ProcessLookupError:
        return True
    try:
        # A PID file descriptor pins the process through all subsequent checks.
        if not _matches(target):
            return False
        try:
            pidfd_signal(fd, signal.SIGKILL)
        except ProcessLookupError:
            pass
        return _event(fd, _remaining(deadline))
    finally:
        os.close(fd)


def _launch(target: Document) -> subprocess.Popen[bytes]:
    root = os.geteuid() == 0
    return subprocess.Popen(
        _arguments(target),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"CUDA_VISIBLE_DEVICES": target["gpu_uuid"], "LC_ALL": "C.UTF-8"},
        cwd="/",
        close_fds=True,
        start_new_session=True,
        umask=0o077,
        user=65534 if root else None,
        group=65534 if root else None,
        extra_groups=[] if root else None,
    )


def execute(
    token: str,
    gpu_uuid: str,
    timeout_s: float,
    record: RecordTarget,
    check: CheckTarget,
    *,
    allocation_mib: int = 1,
) -> ExecutionResult:
    """Run the unprivileged context refresh after a durable dispatch intent.

    Parameters
    ----------
    token, gpu_uuid, timeout_s
        Journaled random attempt nonce, full physical UUID and action budget.
    record
        Commit the gated process identity. An exception prevents release.
    check
        Revalidate the hold, policy and process inventory for the prepared
        target and repeatedly while it runs.
    allocation_mib
        Whole MiB to allocate and free once on the selected device.

    Returns
    -------
    ExecutionResult
        Action status and verified exit, never an assertion of GPU health.
    """
    proc: subprocess.Popen[bytes] | None = None
    target: Document = {}
    result: Outcome = "failed"
    reason = "helper_unavailable"
    try:
        deadline = _deadline(token, gpu_uuid, timeout_s)
        _require(
            type(allocation_mib) is int and 1 <= allocation_mib <= 16,
            "invalid_allocation_mib",
        )
        target = {
            "backend": "subprocess",
            "token": token,
            "gpu_uuid": gpu_uuid,
            "boot_id": boot_id(),
            "parent": os.getpid(),
            "allocation_mib": allocation_mib,
            "phase": "prepared",
        }
        proc = _launch(target)
        assert proc.stdout is not None and proc.stdin is not None
        reader = proc.stdout.fileno()
        if not _event(reader, _remaining(deadline)):
            raise _Stop("execution_deadline", "timeout")
        _require(os.read(reader, 1) == b"R", "helper_isolation_unavailable")
        target.update(pid=proc.pid, start_ticks=process_state(proc.pid)[0])
        _require(_matches(target), "unverified_process")
        _record(record, target)
        _check(check, target, deadline)
        _require(_matches(target), "unverified_process")
        _remaining(deadline)
        os.write(
            proc.stdin.fileno(), b"G" + struct.pack("!dB", deadline, allocation_mib)
        )
        proc.stdin.close()
        target["phase"] = "running"
        while proc.poll() is None:
            _check(check, target, deadline)
            try:
                proc.wait(timeout=min(_POLL_S, _remaining(deadline)))
            except subprocess.TimeoutExpired:
                pass
        _remaining(deadline)
        if proc.returncode == 0:
            result, reason = "completed", "allocation_released"
        else:
            os.set_blocking(reader, False)
            reply = os.read(reader, 128)
            reason = (
                reply.decode("ascii")
                if re.fullmatch(rb"(?:cuda_|driver_)[a-z0-9_]{1,80}", reply)
                else "helper_crashed"
            )
    except _Stop as stop:
        result, reason = stop.outcome, stop.reason
    except (OSError, ValueError, subprocess.SubprocessError):
        reason = "helper_unavailable"
    finally:
        if proc is not None:
            # A direct, unreaped child cannot have its PID recycled. Recovery
            # after a daemon restart instead requires a verified pidfd.
            if proc.stdin:
                proc.stdin.close()
            if proc.stdout:
                proc.stdout.close()
            try:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=_CLEANUP_S)
            except (OSError, subprocess.TimeoutExpired):
                pass
    return ExecutionResult(
        result, reason, proc is None or proc.poll() is not None, target
    )


def _name(target: Document) -> str:
    return "heming-workaround-" + str(target["token"])


def _labels(target: Document) -> dict[str, str]:
    return {
        "heming.workaround": target["token"],
        "heming.gpu": target["gpu_uuid"],
        "heming.action": target["declaration"],
    }


def _files(access: WorkaroundAccess) -> list[tuple[int, int, int]]:
    identities = []
    for mount in access.mounts:
        source = Path(mount.split(":")[0])
        _require(
            source.resolve(strict=True) == source and source.is_file(), "unsafe_mount"
        )
        info = source.stat()
        identities.append((info.st_dev, info.st_ino, info.st_ctime_ns))
    return identities


def _create(target: Document, descriptor: WorkaroundDescriptor) -> list[str]:
    access = descriptor.access
    assert access
    gpu = target["gpu_uuid"]
    args = [
        "create",
        "--pull=never",
        "--name",
        _name(target),
        "--network=none",
        "--read-only",
        "--no-healthcheck",
        "--restart=no",
        "--ipc=none",
        "--user=0:0",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=128m",
        "--pids-limit=32",
        "--log-driver=none",
        f"--runtime={_gpu_runtime()}" if access.devices else "--runtime=runc",
        "--env",
        "NVIDIA_VISIBLE_DEVICES=" + (gpu if access.devices else "void"),
        "--env",
        "CUDA_VISIBLE_DEVICES=" + (gpu if access.devices else ""),
    ]
    if access.devices:
        args.extend(
            [
                "--gpus",
                "driver=nvidia,device=" + gpu,
                "--env",
                "NVIDIA_DRIVER_CAPABILITIES=compute",
            ]
        )
    for k, v in _labels(target).items():
        args.extend(["--label", k + "=" + v])
    for capability in access.capabilities:
        args.append("--cap-add=" + capability)
    for mount in access.mounts:
        src, dst, _ = mount.split(":")
        args.extend(["--mount", f"type=bind,src={src},dst={dst},readonly"])
    return [*args, "--entrypoint", "/bin/" + descriptor.action, access.image]


def _inspect(reference: str, deadline: float) -> Document | None:
    try:
        reply = _docker(
            "inspect", "--type", "container", reference, timeout=_remaining(deadline)
        )
    except subprocess.CalledProcessError as exc:
        if any(
            text in str(exc.stderr)
            for text in ("No such container:", "No such object:")
        ):
            return None
        raise
    [row] = json.loads(reply)
    return dict(row)


def _fingerprint(row: Document) -> str:
    host = dict(row["HostConfig"])
    # Docker 29 reports false at create and null after start when the kernel's
    # default OOM killer stays enabled. Keep an explicit true distinguishable.
    if host.get("OomKillDisable") is None:
        host["OomKillDisable"] = False
    return fingerprint(
        {k: row[k] for k in ("Id", "Name", "Image", "Config", "Mounts")}
        | {"HostConfig": host}
    )


def _identity(row: Document, target: Document) -> None:
    labels = row["Config"]["Labels"] or {}
    _require(
        CONTAINER_ID.fullmatch(row["Id"])
        and row["Name"] == "/" + _name(target)
        and all(labels.get(k) == v for k, v in _labels(target).items())
        and row["RestartCount"] == 0,
        "container_identity",
    )


def _bind(
    target: Document, row: Document, descriptor: WorkaroundDescriptor, image: str
) -> None:
    _identity(row, target)
    access = descriptor.access
    assert access
    config = row["Config"]
    host = row["HostConfig"]
    gpu = target["gpu_uuid"]
    env = config["Env"] or []
    requests = host["DeviceRequests"] or []
    if access.devices:
        _require(
            len(requests) == 1
            and requests[0]["Driver"] == "nvidia"
            and requests[0]["Count"] == 0
            and requests[0]["DeviceIDs"] == [gpu]
            and requests[0]["Capabilities"] == [["gpu"]]
            and not requests[0]["Options"]
            and "NVIDIA_DRIVER_CAPABILITIES=compute" in env,
            "container_device",
        )
    else:
        _require(not requests, "container_device")
    for key, value in (
        ("CUDA_VISIBLE_DEVICES", gpu if access.devices else ""),
        ("NVIDIA_VISIBLE_DEVICES", gpu if access.devices else "void"),
    ):
        _require(
            [v for v in env if v.startswith(key + "=")] == [key + "=" + value],
            "container_device",
        )
    mounts = sorted(
        (m["Source"], m["Destination"], m["Type"], m["RW"]) for m in row["Mounts"]
    )
    expected = sorted((*m.split(":")[:2], "bind", False) for m in access.mounts)
    _require(
        config["Image"] == access.image
        and row["Image"] == image
        and config["Entrypoint"] == ["/bin/" + descriptor.action]
        and not config["Cmd"]
        and config["User"] == "0:0"
        and (config.get("Healthcheck") or {}).get("Test") in (None, ["NONE"])
        and not host["Privileged"]
        and host["ReadonlyRootfs"]
        and host["NetworkMode"] == "none"
        and host["PidMode"] in ("", "private")
        and host["IpcMode"] == "none"
        and host["RestartPolicy"]["Name"] in ("", "no")
        and host["Runtime"] == (_gpu_runtime() if access.devices else "runc")
        and host["Memory"] == 128 * 1024**2
        and host["PidsLimit"] == 32
        and not host.get("OomKillDisable")
        and not host["AutoRemove"]
        and not host["Devices"]
        and not any(
            host.get(k)
            for k in (
                "DeviceCgroupRules",
                "Binds",
                "Tmpfs",
                "VolumesFrom",
                "GroupAdd",
                "Links",
            )
        )
        and host["SecurityOpt"] in (["no-new-privileges"], ["no-new-privileges:true"])
        and host["CapDrop"] == ["ALL"]
        and sorted(c.removeprefix("CAP_") for c in host["CapAdd"] or [])
        == sorted(access.capabilities)
        and mounts == expected,
        "container_access",
    )
    _require(row["State"]["Status"] == "created", "container_already_started")
    target.update(container_id=row["Id"], identity=_fingerprint(row), phase="prepared")


def _state(target: Document, deadline: float) -> Document | None:
    cid = target["container_id"]
    _require(
        CONTAINER_ID.fullmatch(cid)
        and re.fullmatch("[a-f0-9]{64}", target["identity"])
        and re.fullmatch("[a-f0-9]{64}", target["declaration"]),
        "invalid_container_id",
    )
    row = _inspect(cid, deadline)
    if not row:
        _require(_inspect(_name(target), deadline) is None, "container_substitution")
        return None
    _identity(row, target)
    state = row["State"]
    _require(
        row["Id"] == cid
        and _fingerprint(row) == target["identity"]
        and ("started_at" not in target or target["started_at"] == state["StartedAt"]),
        "container_substitution",
    )
    return dict(state)


def _remove(target: Document, deadline: float) -> bool:
    state = _state(target, deadline)
    if state is None:
        return True
    if state["Status"] == "running":
        target = {**target, "started_at": state["StartedAt"]}
        try:
            _docker("kill", target["container_id"], timeout=_remaining(deadline))
        except subprocess.CalledProcessError:
            pass  # The process can finish while the kill request is in flight.
        state = _state(target, deadline)
    if not state or state["Status"] not in {"exited", "created"} or state["Running"]:
        return False
    _docker("rm", target["container_id"], timeout=_remaining(deadline))
    return _state(target, deadline) is None


def recover(target: Document, timeout_s: float = _CLEANUP_S) -> ExecutionResult:
    """Reconcile the original target after interruption without replaying it.

    Parameters
    ----------
    target, timeout_s
        Sealed execution identity and independent cleanup budget.

    Returns
    -------
    ExecutionResult
        An interrupted action and whether the original effect is known absent.
    """
    cleanup = False
    try:
        deadline = _deadline(target["token"], target["gpu_uuid"], timeout_s)
        _require(target["boot_id"] == boot_id(), "boot_changed")
        if target["backend"] == "subprocess":
            cleanup = _cancel_process(target, deadline)
        elif target["backend"] == "docker":
            cleanup = _remove(target, deadline)
    except (
        _Stop,
        OSError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        subprocess.SubprocessError,
    ):
        pass
    return ExecutionResult(
        "interrupted",
        "target_removed" if cleanup else "cleanup_unverified",
        cleanup,
        target,
    )


def execute_docker(
    token: str,
    gpu_uuid: str,
    timeout_s: float,
    record: RecordTarget,
    check: CheckTarget,
    *,
    descriptor: WorkaroundDescriptor,
    grant: WorkaroundAccess | None,
) -> ExecutionResult:
    """Run the fixed entry point of a reviewed Docker descriptor with exact approval.

    Parameters
    ----------
    token, gpu_uuid, timeout_s, record, check
        The same journal, gate and supervision contract as the host process.
    descriptor, grant
        Built-in Python declaration and separately validated operator approval.

    Returns
    -------
    ExecutionResult
        Execution and cleanup evidence. A lost reply never authorizes a retry.
    """
    target: Document = {}
    outcome: Outcome = "failed"
    reason = "docker_unavailable"
    attempted = False
    try:
        deadline = _deadline(token, gpu_uuid, timeout_s)
        try:
            descriptor = WorkaroundDescriptor.model_validate(descriptor.model_dump())
            descriptor.authorize(WorkaroundSettings(mode="automatic", grant=grant))
        except ValueError:
            raise _Stop("access_not_approved") from None
        access = descriptor.access
        if descriptor.executor != "docker" or not access:
            raise _Stop("access_not_approved")
        files = _files(access)
        target = {
            "backend": "docker",
            "token": token,
            "gpu_uuid": gpu_uuid,
            "boot_id": boot_id(),
            "declaration": fingerprint(descriptor.model_dump(mode="json")),
            "phase": "creating",
        }
        image = _docker(
            "image",
            "inspect",
            "--format",
            "{{.Id}}",
            access.image,
            timeout=_remaining(deadline),
        )
        _require(
            re.fullmatch("sha256:[a-f0-9]{64}", image)
            and ("@" in access.image or access.image == image),
            "unverified_image",
        )
        _require(_inspect(_name(target), deadline) is None, "container_exists")
        attempted = True
        try:
            cid = _docker(*_create(target, descriptor), timeout=_remaining(deadline))
        except (OSError, subprocess.SubprocessError):
            # A lost create reply can leave a stopped target. Reconcile the
            # exact nonce and full immutable ID, but never start this target.
            row = _inspect(_name(target), boot_ns() / 1e9 + _CLEANUP_S)
            if row:
                _bind(target, row, descriptor, image)
                _record(record, target)
            raise _Stop("create_unconfirmed") from None
        _require(CONTAINER_ID.fullmatch(cid), "invalid_container_id")
        created = _inspect(cid, deadline)
        if not created or created["Id"] != cid:
            raise _Stop("container_substitution")
        _bind(target, created, descriptor, image)
        _record(record, target)
        _check(check, target, deadline)
        state = _state(target, deadline)
        _require(
            state
            and state["Status"] == "created"
            and not state["Running"]
            and _files(access) == files,
            "unsafe_start",
        )
        try:
            _docker("start", cid, timeout=_remaining(deadline))
        except (OSError, subprocess.SubprocessError):
            raise _Stop("start_unconfirmed", "interrupted") from None
        while True:
            state = _state(target, deadline)
            if not state or state["Status"] not in ("running", "exited"):
                raise _Stop("unverified_state")
            if "started_at" not in target:
                _require(
                    state["StartedAt"] and not state["StartedAt"].startswith("0001-"),
                    "unverified_start",
                )
                target.update(phase="running", started_at=state["StartedAt"])
                _record(record, target)
            if state["Status"] == "exited":
                _require(
                    not state["Running"] and state["ExitCode"] == 0, "container_failed"
                )
                outcome, reason = "completed", "action_exited"
                break
            _check(check, target, deadline)
            time.sleep(min(_POLL_S, _remaining(deadline)))
    except _Stop as stop:
        outcome, reason = stop.outcome, stop.reason
    except subprocess.TimeoutExpired:
        outcome, reason = "timeout", "execution_deadline"
    except (
        OSError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        subprocess.SubprocessError,
    ):
        reason = "docker_unavailable"
    cleanup = not attempted or recover(target).cleanup
    return ExecutionResult(outcome, reason, cleanup, target)
