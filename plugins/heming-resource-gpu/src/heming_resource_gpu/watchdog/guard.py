"""Host deadline guard that runs in a unit independent of the control daemon."""

from __future__ import annotations

import contextlib
import errno
import os
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from . import canhazgpu, mgr_client, targets
from .gpu_telemetry import NvidiaTelemetry, ObservationUnavailable
from .holds import DeviceLock, ScopeHold
from .ledger import (
    GPU_UUID,
    NS,
    JobKey,
    JsonObject,
    Ledger,
    WatchdogError,
    boot_ns,
    digest,
    receipt,
)
from .policy import StaleCudaParameters, validate_policy
from .protocol import Server

_POLL_S = 0.05
_START_GRACE_NS = 15 * NS
_VERIFY_S = 3
_FENCE_RETRY_S = 1.0
_COORDINATED_SETTLE_NS = 25 * NS
_INVALID_LOCK_PATH = {errno.ENOENT, errno.ENOTDIR, errno.EISDIR, errno.ELOOP}
_RUNTIME_ERRORS = (OSError, subprocess.SubprocessError, ValueError)
_PERMANENT_FENCE_ERRORS = frozenset(
    {
        "scope_identity_unverified",
        "arbiter_fence_rejected",
        "arbiter_unfence_rejected",
        "invalid_gpu_uuid",
    }
)
_UNFENCE_PENDING_ERRORS = frozenset(
    {"arbiter_unfence_pending", "arbiter_unfence_unavailable"}
)


def _is_mgr_coordinated(job: JsonObject) -> bool:
    return bool(
        job.get("mgr_admin_socket") and (job.get("start") or {}).get("mgr_coordinated")
    )


def _has_active_mgr_maintenance_hold(ledger: Ledger, host: str, gpu_uuid: str) -> bool:
    try:
        with ledger.transaction(write=False) as db:
            row = db.execute(
                "SELECT 1 FROM maintenance_incidents "
                "WHERE host = ? AND gpu_uuid = ? AND boot_id = ? "
                "AND fence_backend = 'heming_mgr' AND hold_token IS NOT NULL "
                "AND (disposition NOT IN ('healthy', 'recovered', 'manually_reconciled') "
                "OR fence_error IN ('arbiter_unfence_pending', 'arbiter_unfence_unavailable')) "
                "LIMIT 1",
                (host, gpu_uuid, ledger.boot_id),
            ).fetchone()
            return row is not None
    except sqlite3.OperationalError:
        return False


def _guard_id(ledger: Ledger, key: JobKey) -> str:
    return "heming-watchdog-guard-" + digest([str(ledger.path), *key])[:40]


def guard_address(ledger: Ledger, key: JobKey) -> str:
    """Return the private abstract socket address for a guard's launch handoff."""
    return "\0" + _guard_id(ledger, key)


class GuardManager:
    """Start independent, restartable per-generation systemd units."""

    def arm(self, ledger: Ledger, key: JobKey, manager: str) -> None:
        """Start a guard and wait for its durable readiness before opening a gate."""
        identifier = _guard_id(ledger, key)
        user_flag = ["--user"] if manager == "user" else []
        uid_flag = [f"--uid={os.geteuid()}"] if manager == "system" else []
        command = [
            "/usr/bin/systemd-run",
            *user_flag,
            *uid_flag,
            "--quiet",
            "--collect",
            f"--unit={identifier}",
            "--property=Type=exec",
            "--property=Restart=on-failure",
            "--property=RestartSec=250ms",
            "--property=UMask=0077",
            *(
                [
                    "--setenv=HEMING_MGR_ADMIN_RUN_DIR="
                    + os.environ["HEMING_MGR_ADMIN_RUN_DIR"]
                ]
                if "HEMING_MGR_ADMIN_RUN_DIR" in os.environ
                else []
            ),
            "--",
            sys.executable,
            "-I",
            "-m",
            "heming_resource_gpu.watchdog.guard",
            str(ledger.path),
            *key,
        ]
        try:
            subprocess.run(
                command,
                check=True,
                timeout=5,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except _RUNTIME_ERRORS:
            if not ledger.job(key)["guard_ready"]:
                raise WatchdogError(
                    "setup_failed", "Cannot start the independent systemd guard"
                ) from None
        stop_at = time.monotonic() + 5
        while time.monotonic() < stop_at:
            if ledger.job(key)["guard_ready"]:
                return
            time.sleep(_POLL_S)
        raise WatchdogError("setup_failed", "The independent guard did not arm")

    def ensure(self, ledger: Ledger, key: JobKey, manager: str) -> None:
        """Recover an absent guard for the original scope without resetting its clock."""
        user_flag = ["--user"] if manager == "user" else []
        try:
            state = subprocess.run(
                [
                    "/usr/bin/systemctl",
                    *user_flag,
                    "is-active",
                    "--quiet",
                    _guard_id(ledger, key),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
                check=False,
            )
        except _RUNTIME_ERRORS:
            raise WatchdogError(
                "setup_failed", "Guard service manager unavailable"
            ) from None
        if state.returncode != 0:
            ledger.guard_ready(key, False)
            self.arm(ledger, key, manager)


def verify_completion(ledger: Ledger, key: JobKey) -> JsonObject:
    """Observe a scoped process exit without trusting participant-supplied status."""
    job = ledger.job(key)
    if job["verdict"] is not None or job["boot_id"] != ledger.boot_id:
        return ledger.decide(key)
    if job["origin_boot_ns"] is None or job["start"].get("manual_completion"):
        raise WatchdogError("conflict", "This job has no observable primary target")
    target = job["targets"][0]
    # A zombie can be held by the diagnostic wrapper until observation.
    code = targets.observed_exit_code(target)
    if not targets.exited(target):
        return job
    return ledger.decide(key, action="complete", exit_code=code)


def _verify_exit(ledger: Ledger, key: JobKey, scope: list[JsonObject]) -> bool:
    try:
        if not all(targets.exited(target) for target in scope):
            return False
    except targets.PermanentTargetError:
        ledger.cleanup(key, "scope_target_unverified")
        raise
    except _RUNTIME_ERRORS:
        return False
    ledger.cleanup(key)
    for target in scope:
        with contextlib.suppress(*_RUNTIME_ERRORS):
            targets.remove_empty(target)
    return True


def _cleanup(ledger: Ledger, key: JobKey, job: JsonObject) -> None:
    scope = [
        target
        for target in job["targets"]
        if target.get("container_id") not in job["retired_targets"]
    ]
    uncertain_placement = not job["attached"] and any(
        target["kind"] == "cgroup" for target in scope
    )
    try:
        if (job["stop_boot_ns"] is None or uncertain_placement) and _verify_exit(
            ledger, key, scope
        ):
            return
    except targets.PermanentTargetError:
        return
    if uncertain_placement:
        ledger.cleanup(key, "target_placement_unverified")
        return
    if job["stop_boot_ns"] is None:
        settle_at = job["terminal_boot_ns"] + 3 * NS
        if (
            job["verdict"] in {"success", "failure"}
            and (
                (job["start"] or {}).get("canhazgpu_grant_digest")
                or _is_mgr_coordinated(job)
            )
            and job["start"].get("manual_completion")
            and not job.get("cleanup_fence_required")
        ):
            # After a clean finish the supervisor still has to release its
            # grant. Allow a bounded restart retry within the original cutoff.
            settle_at = job["terminal_boot_ns"] + _COORDINATED_SETTLE_NS
            if job["deadline_boot_ns"] is not None:
                settle_at = min(settle_at, job["deadline_boot_ns"])
        if boot_ns() < settle_at:
            return
        job = ledger.stop_for_cleanup(key)

    permanent_error = False

    def signal_scope(force: bool) -> None:
        nonlocal permanent_error
        for target in reversed(scope):
            try:
                if targets.stop(target, force=force):
                    ledger.retire_target(key, target["container_id"])
            except targets.PermanentTargetError:
                permanent_error = True
                continue
            except _RUNTIME_ERRORS:
                continue

    graceful_until = job["stop_boot_ns"] + int(job["profile"]["grace_s"] * NS)
    if boot_ns() < graceful_until:
        # A blocked runtime operation cannot extend the grace timer.
        graceful = threading.Thread(target=signal_scope, args=(False,), daemon=True)
        graceful.start()
        while boot_ns() < graceful_until:
            try:
                if _verify_exit(ledger, key, scope):
                    return
            except targets.PermanentTargetError:
                return
            if permanent_error:
                ledger.cleanup(key, "scope_target_unverified")
                return
            time.sleep(min(_POLL_S, max(0, graceful_until - boot_ns()) / NS))
    if (
        any(target["kind"] == "cgroup" for target in scope)
        and (job["start"] or {}).get("canhazgpu_grant_digest")
    ) or (_is_mgr_coordinated(job) and job["admission"].get("gpu_uuid")):
        # Journal the need for fencing before a kill can take out the supervisor.
        ledger.decide(key, cleanup_required=True)
    signal_scope(True)
    if permanent_error:
        ledger.cleanup(key, "scope_target_unverified")
        return
    stop_at = time.monotonic() + _VERIFY_S
    while time.monotonic() < stop_at:
        retired = ledger.job(key)["retired_targets"]
        scope = [
            target for target in scope if target.get("container_id") not in retired
        ]
        try:
            if _verify_exit(ledger, key, scope):
                return
        except targets.PermanentTargetError:
            return
        time.sleep(_POLL_S)
    ledger.cleanup(key, "target_exit_unverified")


def _observe_targets(
    ledger: Ledger, key: JobKey, stop: threading.Event, *, recovering: bool
) -> None:
    while not stop.wait(_POLL_S):
        try:
            job = ledger.job(key)
            if (
                job["origin_boot_ns"] is not None
                and job["verdict"] is None
                and (recovering or job["admission"].get("native") is None)
                and not job["start"].get("manual_completion")
            ):
                verify_completion(ledger, key)
        except _RUNTIME_ERRORS:
            continue


def _settle_lease(
    ledger: Ledger,
    key: JobKey,
    job: JsonObject,
    *,
    idle_checker: Callable[[str], bool] | None = None,
    mgr_admin_socket: str | None = None,
) -> bool:
    if _is_mgr_coordinated(job):
        return _settle_mgr_lease(
            ledger,
            key,
            job,
            mgr_admin_socket or str(job["mgr_admin_socket"]),
            idle_checker=idle_checker,
        )
    pending_unfence = job.get("cleanup_fence_error") in _UNFENCE_PENDING_ERRORS
    if job.get("lease_disposition") != "withheld" and not pending_unfence:
        return True
    gpu_uuid = job["admission"]["gpu_uuid"]
    device = DeviceLock(Path(job["lock_dir"]), gpu_uuid)
    socket_path = job.get("canhazgpu_admin_socket")
    coordinated = bool((job["start"] or {}).get("canhazgpu_grant_digest"))
    try:
        # Coordinated recovery uses the local lock only to serialize marker
        # changes with maintenance. The arbiter owns GPU allocation.
        with device.try_lock() as lock:
            if lock is None:
                return False
            if coordinated and job.get("cleanup_fence_required"):
                if socket_path is None:
                    ledger.cleanup_fence_error(key, "arbiter_fence_unavailable")
                    return False
                if pending_unfence:
                    return _release_scope_fence(ledger, key, job, device, socket_path)
                return _settle_cleanup_fence(ledger, key, job, device, socket_path)
            if device.scope_reserved and not device.remove_scope(
                ScopeHold(job["host"], gpu_uuid, *key, job["boot_id"])
            ):
                ledger.lease_disposition(key, "unresolved")
                return True
            ledger.lease_disposition(key, "released")
            return True
    except OSError as error:
        if coordinated and error.errno in _INVALID_LOCK_PATH:
            _unverified_scope(ledger, key)
            return True
        return False


def _settle_mgr_lease(
    ledger: Ledger,
    key: JobKey,
    job: JsonObject,
    socket_path: str,
    *,
    idle_checker: Callable[[str], bool] | None = None,
) -> bool:
    pending_unfence = job.get("cleanup_fence_error") in _UNFENCE_PENDING_ERRORS
    if job.get("lease_disposition") != "withheld" and not pending_unfence:
        return True
    gpu_uuid = job["admission"].get("gpu_uuid")
    if gpu_uuid is None:
        ledger.lease_disposition(key, "released")
        return True
    if not isinstance(gpu_uuid, str) or not GPU_UUID.fullmatch(gpu_uuid):
        ledger.cleanup_fence_error(key, "invalid_gpu_uuid")
        ledger.lease_disposition(key, "unresolved")
        return True
    if not job.get("cleanup_fence_required") and not pending_unfence:
        ledger.lease_disposition(key, "released")
        return True
    if pending_unfence:
        return _release_mgr_fence(ledger, key, job, gpu_uuid, socket_path)
    try:
        active = mgr_client.fence_gpu(
            socket_path,
            gpu_uuid,
            f"Watchdog cleanup for {key[0]} generation {key[1]}",
        )
    except mgr_client.HemingMgrAdminError as exc:
        if exc.is_permanent:
            ledger.cleanup_fence_error(key, "arbiter_fence_rejected")
            ledger.lease_disposition(key, "unresolved")
            return True
        ledger.cleanup_fence_error(key, "arbiter_fence_unavailable")
        return False
    if active:
        ledger.cleanup_fence_error(key, "arbiter_lease_active")
        return False
    if _has_active_mgr_maintenance_hold(ledger, job["host"], gpu_uuid):
        ledger.cleanup_fence_error(key, "maintenance_hold_present")
        return False
    is_idle = (
        idle_checker(gpu_uuid)
        if idle_checker is not None
        else _gpu_cleanup_idle(ledger, job, gpu_uuid)
    )
    if not is_idle:
        ledger.cleanup_fence_error(key, "return_to_service_unverified")
        return False
    ledger.cleanup_fence_error(key, "arbiter_unfence_pending")
    return _release_mgr_fence(ledger, key, job, gpu_uuid, socket_path)


def _release_mgr_fence(
    ledger: Ledger,
    key: JobKey,
    job: JsonObject,
    gpu_uuid: str,
    socket_path: str,
) -> bool:
    if job.get("lease_disposition") == "withheld":
        ledger.lease_disposition(key, "released")
    if _has_active_mgr_maintenance_hold(ledger, job["host"], gpu_uuid):
        ledger.cleanup_fence_error(key, None)
        return True
    try:
        mgr_client.unfence_gpu(socket_path, gpu_uuid)
    except mgr_client.HemingMgrAdminError as exc:
        if exc.is_permanent:
            ledger.cleanup_fence_error(key, "arbiter_unfence_rejected")
            ledger.lease_disposition(key, "unresolved")
            return True
        ledger.cleanup_fence_error(key, "arbiter_unfence_unavailable")
        return False
    ledger.cleanup_fence_error(key, None)
    return True


def _cleanup_fence_socket(job: JsonObject) -> str | None:
    if job.get("cleanup_fence_required") and (
        job["lease_disposition"] == "withheld"
        or job.get("cleanup_fence_error") in _UNFENCE_PENDING_ERRORS
    ):
        if _is_mgr_coordinated(job) and job["admission"].get("gpu_uuid"):
            return str(job["mgr_admin_socket"])
        if job.get("start") and job["start"].get("canhazgpu_grant_digest"):
            return job.get("canhazgpu_admin_socket")
    return None


def _unverified_scope(ledger: Ledger, key: JobKey) -> None:
    ledger.cleanup_fence_error(key, "scope_identity_unverified")
    ledger.lease_disposition(key, "unresolved")


def _scope_cleanup_fence(
    ledger: Ledger, key: JobKey, job: JsonObject, device: DeviceLock, socket_path: str
) -> bool | None:
    gpu_uuid = job["admission"]["gpu_uuid"]
    if device.read_scope() != ScopeHold(job["host"], gpu_uuid, *key, job["boot_id"]):
        _unverified_scope(ledger, key)
        return None
    try:
        active = canhazgpu.fence_gpu(
            socket_path, gpu_uuid, f"Watchdog cleanup for {key[0]} generation {key[1]}"
        )
    except canhazgpu.CanhazgpuError:
        ledger.cleanup_fence_error(key, "arbiter_fence_unavailable")
        return None
    return active


def _gpu_cleanup_idle(ledger: Ledger, job: JsonObject, gpu_uuid: str) -> bool:
    policy = validate_policy(ledger.active(job["revision"])["settings"])
    clients = set(StaleCudaParameters().management_clients)
    clients.update(
        client
        for handler in policy.maintenance.values()
        for client in handler.parameters.management_clients
    )
    telemetry = NvidiaTelemetry(clients)
    try:
        first = telemetry.sample(gpu_uuid)
        time.sleep(0.25)
        second = telemetry.sample(gpu_uuid)
    except (*_RUNTIME_ERRORS, ObservationUnavailable):
        return False
    return all(
        sample.gpu_uuid.lower() == gpu_uuid.lower()
        and sample.pci == first.pci
        and sample.occupants == frozenset()
        and sample.utilization == 0
        and 0 <= sample.used_mib <= 4
        for sample in (first, second)
    )


def _settle_cleanup_fence(
    ledger: Ledger, key: JobKey, job: JsonObject, device: DeviceLock, socket_path: str
) -> bool:
    active = _scope_cleanup_fence(ledger, key, job, device, socket_path)
    if active is None:
        return ledger.job(key)["lease_disposition"] == "unresolved"
    if active or device.held:
        ledger.cleanup_fence_error(
            key, "arbiter_lease_active" if active else "maintenance_hold_present"
        )
        return False
    gpu_uuid = job["admission"]["gpu_uuid"]
    if not _gpu_cleanup_idle(ledger, job, gpu_uuid):
        ledger.cleanup_fence_error(key, "return_to_service_unverified")
        return False
    ledger.cleanup_fence_error(key, "arbiter_unfence_pending")
    return _release_scope_fence(ledger, key, job, device, socket_path)


def _release_scope_fence(
    ledger: Ledger, key: JobKey, job: JsonObject, device: DeviceLock, socket_path: str
) -> bool:
    gpu_uuid = job["admission"]["gpu_uuid"]
    if job["lease_disposition"] == "withheld":
        if device.scope_reserved and not device.remove_scope(
            ScopeHold(job["host"], gpu_uuid, *key, job["boot_id"])
        ):
            _unverified_scope(ledger, key)
            return True
        ledger.lease_disposition(key, "released")
    # A lost reply can leave a newer scope/maintenance hold on this device.
    # Its owner is now responsible for any Watchdog fence.
    if device.scope_reserved or device.held:
        ledger.cleanup_fence_error(key, None)
        return True
    try:
        canhazgpu.unfence_gpu(socket_path, gpu_uuid)
    except canhazgpu.CanhazgpuError:
        ledger.cleanup_fence_error(key, "arbiter_unfence_unavailable")
        return False
    ledger.cleanup_fence_error(key, None)
    return True


def _retry_unresolved_cleanup_fence(
    ledger: Ledger,
    key: JobKey,
    job: JsonObject,
    *,
    mgr_admin_socket: str | None = None,
) -> bool:
    if _is_mgr_coordinated(job):
        gpu_uuid = job["admission"].get("gpu_uuid")
        configured_socket = _cleanup_fence_socket(job)
        if configured_socket is None or not isinstance(gpu_uuid, str):
            if job.get("lease_disposition") == "withheld":
                ledger.lease_disposition(key, "unresolved")
            return False
        socket_path = mgr_admin_socket or configured_socket
        if not GPU_UUID.fullmatch(gpu_uuid):
            ledger.cleanup_fence_error(key, "invalid_gpu_uuid")
            ledger.lease_disposition(key, "unresolved")
            return False
        try:
            mgr_client.fence_gpu(
                socket_path,
                gpu_uuid,
                f"Watchdog unresolved cleanup for {key[0]} generation {key[1]}",
            )
        except mgr_client.HemingMgrAdminError as exc:
            if exc.is_permanent:
                ledger.cleanup_fence_error(key, "arbiter_fence_rejected")
                ledger.lease_disposition(key, "unresolved")
                return False
            ledger.cleanup_fence_error(key, "arbiter_fence_unavailable")
            return True
        ledger.cleanup_fence_error(key, None)
        ledger.lease_disposition(key, "unresolved")
        return False
    legacy_socket = _cleanup_fence_socket(job)
    if legacy_socket is None:
        return False
    device = DeviceLock(Path(job["lock_dir"]), job["admission"]["gpu_uuid"])
    try:
        with device.try_lock() as lock:
            if lock is None:
                return True
            if _scope_cleanup_fence(ledger, key, job, device, legacy_socket) is None:
                return ledger.job(key)["lease_disposition"] != "unresolved"
    except OSError as error:
        if error.errno in _INVALID_LOCK_PATH:
            _unverified_scope(ledger, key)
            return False
        return True
    ledger.cleanup_fence_error(key, None)
    return False


def _sleep_or_wake(
    delay: float,
    stop_event: threading.Event | None,
    wake_event: threading.Event | None,
) -> bool:
    """Sleep up to ``delay`` seconds, waking early on stop or explicit wake.

    Returns ``True`` if supervision should stop immediately.
    """
    if stop_event is None and wake_event is None:
        time.sleep(delay)
        return False
    if stop_event is not None and stop_event.is_set():
        return True
    if wake_event is not None:
        if wake_event.wait(delay):
            wake_event.clear()
        return stop_event is not None and stop_event.is_set()
    assert stop_event is not None
    return stop_event.wait(delay)


def supervise(
    ledger: Ledger,
    key: JobKey,
    *,
    stop_event: threading.Event | None = None,
    wake_event: threading.Event | None = None,
    idle_checker: Callable[[str], bool] | None = None,
    mgr_admin_socket: str | None = None,
    poll_s: float = _POLL_S,
    fence_retry_s: float = _FENCE_RETRY_S,
) -> None:
    """Enforce the original elapsed deadline independently of daemon uptime."""
    stopped = threading.Event()
    original = ledger.job(key)
    observer = threading.Thread(
        target=_observe_targets,
        args=(ledger, key, stopped),
        kwargs={"recovering": original["origin_boot_ns"] is not None},
        daemon=True,
    )
    observer.start()
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                return
            job = ledger.decide(key)
            if job["boot_id"] != ledger.boot_id:
                return
            if job.get("cleanup_fence_error") in _PERMANENT_FENCE_ERRORS:
                # Permanent scope or device mismatch cannot recover by retrying.
                ledger.lease_disposition(key, "unresolved")
                return
            if (
                job["cleanup"] == "unresolved"
                and job.get("lease_disposition") == "unresolved"
                and job.get("cleanup_fence_error") != "arbiter_fence_unavailable"
            ):
                return
            if job["cleanup"] == "unresolved" and job["verdict"] is not None:
                # Stopping the scope at its deadline must never wait for an
                # allocator RPC. Fence any unresolved cleanup after that work.
                if job.get("cleanup_error") != "scope_target_unverified":
                    _cleanup(ledger, key, job)
                    job = ledger.job(key)
                if job["cleanup"] != "verified":
                    if _retry_unresolved_cleanup_fence(
                        ledger, key, job, mgr_admin_socket=mgr_admin_socket
                    ):
                        if _sleep_or_wake(fence_retry_s, stop_event, wake_event):
                            return
                        continue
                    return
            if job["cleanup"] == "verified":
                if _settle_lease(
                    ledger,
                    key,
                    job,
                    idle_checker=idle_checker,
                    mgr_admin_socket=mgr_admin_socket,
                ):
                    return
                if _cleanup_fence_socket(job) is not None:
                    if _sleep_or_wake(fence_retry_s, stop_event, wake_event):
                        return
                    continue
            elif job["verdict"] is not None:
                if not job["targets"]:
                    if (
                        _is_mgr_coordinated(job)
                        and job.get("lease_disposition") == "withheld"
                    ):
                        ledger.cleanup(key)
                        continue
                    return
                _cleanup(ledger, key, job)
                if ledger.job(key)["cleanup"] != job["cleanup"]:
                    continue
            elif (
                job["origin_boot_ns"] is None
                and boot_ns()
                >= (job.get("staged_boot_ns") or job["admitted_boot_ns"])
                + _START_GRACE_NS
            ):
                ledger.decide(key, action="setup_failed")
            if _sleep_or_wake(poll_s, stop_event, wake_event):
                return
    finally:
        stopped.set()


def _reap(ledger: Ledger, key: JobKey, child: subprocess.Popen[bytes]) -> None:
    code = child.wait()
    ledger.decide(key, action="complete", exit_code=code)


def _native(
    ledger: Ledger,
    key: JobKey,
    uid: int,
    operation: str,
    params: JsonObject,
    fds: tuple[int, ...],
) -> JsonObject:
    if uid != os.geteuid() or operation != "launch" or len(fds) != 3:
        raise WatchdogError(
            "forbidden", "Only the watchdog service can open a native gate"
        )
    job = ledger.job(key)
    if job["admission"].get("native") != digest(params):
        raise WatchdogError("conflict", "Launch differs from the registered command")
    if job["start"] is not None or job["verdict"] is not None:
        return receipt(job)
    fd_in, fd_out = os.pipe2(os.O_CLOEXEC)
    child: subprocess.Popen[bytes] | None = None
    target: JsonObject | None = None
    try:
        child = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-m",
                "heming_resource_gpu.watchdog.gate",
                str(fd_in),
                *params["argv"],
            ],
            stdin=fds[0],
            stdout=fds[1],
            stderr=fds[2],
            pass_fds=(fd_in,),
            env=params["env"],
            cwd=params["cwd"],
            start_new_session=True,
        )
        target = targets.prepare_target(
            {
                "kind": "cgroup",
                "pid": child.pid,
                "start_ticks": targets.process_state(child.pid)[0],
            },
            job["executor"],
        )
        job, first = ledger.stage(key, {"kind": "native"}, target)
        if not first:
            targets.remove_empty(target)
            return receipt(job)
        targets.attach(target)
        ledger.attached(key)
        job = ledger.activate(key)
        if job["verdict"] is None:
            os.write(
                fd_out,
                str(job["deadline_boot_ns"]).encode() + b"\n"
                if job["profile"]["mode"] == "hard_deadline"
                else b"unlimited\n",
            )
        return receipt(job)
    except _RUNTIME_ERRORS + (WatchdogError,) as error:
        ledger.decide(key, action="setup_failed")
        raise WatchdogError(
            "setup_failed", "Cannot establish the delegated native scope"
        ) from error
    finally:
        os.close(fd_in)
        os.close(fd_out)
        if child is not None:
            threading.Thread(
                target=_reap, args=(ledger, key, child), daemon=True
            ).start()


def main() -> None:
    """Run the guard for an existing job generation."""
    database, job_id, generation = sys.argv[1:]
    ledger = Ledger(Path(database))
    key = job_id, generation
    if ledger.job(key)["boot_id"] != ledger.boot_id:
        ledger.decide(key)
        return

    def dispatch(
        uid: int, op: str, params: JsonObject, fds: tuple[int, ...]
    ) -> JsonObject:
        with launch_lock:
            return _native(ledger, key, uid, op, params, fds)

    launch_lock = threading.Lock()
    with Server(guard_address(ledger, key), dispatch) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        ledger.guard_ready(key, True)
        try:
            supervise(ledger, key)
        finally:
            ledger.guard_ready(key, False)
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
