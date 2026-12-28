"""Generic workload supervisor with lease heartbeats, contention policies, and safe teardown."""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from heming.mgr.client import (
    ConflictError,
    HemingMgrClient,
    HemingMgrError,
    UnavailableError,
)
from heming.mgr.config import ContentionPolicy
from heming.mgr.models import Quality, normalize_resource_id
from heming.mgr.proc import (
    LinuxProcReader,
    descendant_pids,
    process_start_ticks,
    read_boot_id,
    terminate_process_tree,
)
from heming.mgr.sockets import utc_now_iso


@dataclass
class RunSpec:
    """Parameters governing a supervised ``heming-run-mgr`` workload execution.

    Attributes
    ----------
    command
        Child command vector executed under the lease.
    resources
        Number of plugin-managed resources to lease (``0`` for slot-only runs).
    resource_ids
        Optional explicit resource identifiers requested.
    eligible_resource_ids
        Optional subset of eligible resource identifiers.
    exclude_resource_ids
        Initial resource identifiers excluded from leasing.
    slots
        Optional countable slots to acquire.
    role
        Lease priority role (defaults to ``"agent"``).
    strict
        Request strict resource admission/handoff.
    wait_s
        Optional maximum acquisition time. Zero makes a single immediate attempt.
    timeout_s
        Optional wall-clock timeout in seconds for each child execution attempt.
    kill_grace_s
        Grace seconds between ``SIGTERM`` and ``SIGKILL`` on timeout or signal.
    heartbeat_interval_s
        Interval in seconds between background heartbeat checks.
    on_contention
        Post-run contention policy (``ignore``, ``wait_idle``, ``wait_and_retry``,
        or ``find_another``).
    max_retries
        Maximum retry attempts for retry-capable contention policies.
    wait_idle_timeout_s
        Maximum seconds to wait for resources to become idle.
    contention_cooldown_s
        Cooldown seconds reported when quarantining contested resources.
    receipt_path
        Optional path where an atomic JSON execution receipt is written.
    note
        Optional free-form note stored on the lease.
    """

    command: list[str]
    resources: int = 0
    resource_ids: list[str] | None = None
    eligible_resource_ids: list[str] | None = None
    exclude_resource_ids: list[str] = field(default_factory=list)
    slots: dict[str, int] | None = None
    role: str = "agent"
    strict: bool = False
    wait_s: float | None = None
    timeout_s: float | None = None
    kill_grace_s: float = 2.0
    heartbeat_interval_s: float = 2.0
    on_contention: ContentionPolicy = "ignore"
    max_retries: int = 1
    wait_idle_timeout_s: float = 30.0
    contention_cooldown_s: float = 30.0
    receipt_path: Path | None = None
    note: str | None = None


@dataclass
class RunResult:
    """Outcome of a supervised workload execution.

    Attributes
    ----------
    exit_code
        Exit status of the winning attempt (``124`` on timeout).
    quality
        Final quality of the winning attempt (``"good"`` or ``"degraded"``).
    timed_out
        Whether execution terminated due to ``timeout_s``.
    receipt
        Complete structured receipt dictionary.
    """

    exit_code: int
    quality: Quality
    timed_out: bool
    receipt: dict[str, Any]


def _is_interactive_tty() -> bool:
    """Safely check whether stdin and stdout are attached to an interactive TTY."""
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except (OSError, ValueError):
        return False


def _write_receipt_atomic(path: Path, receipt: dict[str, Any]) -> None:
    resolved = path.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = (
        resolved.parent / f".{resolved.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    )
    serialized = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    try:
        tmp_path.write_text(serialized, encoding="utf-8")
        os.replace(tmp_path, resolved)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def visible_resources(grant: dict[str, Any]) -> str:
    """Return a deterministic comma-separated list of granted resource IDs."""
    rids = [str(item) for item in grant.get("resource_ids", [])]
    return ",".join(rids)


def _wait_resources_idle(
    client: HemingMgrClient,
    resource_ids: Sequence[str],
    *,
    timeout_s: float,
    strict: bool = False,
    poll_interval_s: float = 0.2,
) -> bool:
    """Wait until all named resources are observed idle and eligible."""
    wanted = {normalize_resource_id(r) for r in resource_ids}
    if not wanted:
        return True
    deadline = time.monotonic() + max(0.0, timeout_s)
    while True:
        try:
            status = client.status()
            resources = status.get("resources", [])
            by_norm = {normalize_resource_id(str(r["resource_id"])): r for r in resources}
            all_idle = True
            for rid in wanted:
                info = by_norm.get(rid)
                if info is None:
                    all_idle = False
                    break
                if "admission" in info:
                    key = "strict_eligible" if strict else "eligible"
                    if info["admission"].get(key) is True:
                        continue
                    all_idle = False
                    break
                if (
                    info.get("status") not in ("IDLE", "STANDBY")
                    or int(info.get("process_count") or 0) > 0
                ):
                    all_idle = False
                    break
            if all_idle:
                return True
        except HemingMgrError:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(min(poll_interval_s, max(0.02, deadline - time.monotonic())))


def _run_single_attempt(
    client: HemingMgrClient,
    spec: RunSpec,
    lease: dict[str, Any],
    *,
    attempt_idx: int,
    attempt_started_iso: str,
    attempt_t0: float,
    self_pid: int,
    self_start_ticks: int | None,
    boot_id: str,
    use_process_group: bool,
    proc_reader: LinuxProcReader,
) -> tuple[dict[str, Any], bool, int | None]:
    """Execute one supervised attempt under an already-acquired lease."""
    acquired = time.monotonic()
    lease_id = str(lease["lease_id"])
    resource_ids = [str(r) for r in lease.get("resource_ids", [])]
    contention_events: list[dict[str, Any]] = []
    attempt_quality: Quality = (
        "degraded" if lease.get("quality") == "degraded" else "good"
    )
    timed_out = False
    cleanup_uncertain = False
    signal_received: int | None = None
    exit_code = 1

    proc: subprocess.Popen[bytes] | None = None
    child_start_ticks: int | None = None
    hb_stop = threading.Event()
    hb_thread: threading.Thread | None = None
    hb_lock = threading.Lock()
    lost = threading.Event()
    authorized_until = lease.get("authorized_until")
    heartbeat_until = lease.get("heartbeat_expires_at")
    revoked = False
    prev_sig_handlers: dict[signal.Signals, Any] = {}
    installed_signals = threading.current_thread() is threading.main_thread()
    child_t0 = acquired
    child_end = acquired

    try:
        hb0 = client.heartbeat(
            lease_id,
            check_contention=True,
            known_pids=[self_pid],
            pid=self_pid,
            start_ticks=self_start_ticks,
            boot_id=boot_id,
        )
        if not hb0.get("alive", False):
            raise HemingMgrError(
                f"Initial heartbeat failed: lease {lease_id} is not alive",
                error_code="lease_not_alive",
            )
        if hb0.get("contended", False):
            attempt_quality = "degraded"
            if spec.strict:
                raise ConflictError("Resource became busy before launch", error_code="busy")
            contention_events.append(
                {
                    "ts": utc_now_iso(),
                    "phase": "initial_heartbeat",
                    "foreign_process_count": int(hb0.get("foreign_process_count") or 0),
                }
            )

        child_env = dict(os.environ)
        child_env["HEMING_MGR_LEASE_ID"] = lease_id
        if resource_ids:
            child_env["HEMING_MGR_RESOURCE_IDS"] = visible_resources(lease)
        # Allow ResourceBackendPlugin leases to supply domain-specific env vars.
        extra_env = lease.get("env")
        if isinstance(extra_env, dict):
            for key, val in extra_env.items():
                if isinstance(key, str) and isinstance(val, str):
                    child_env[key] = val

        if installed_signals:

            def _on_signal(signum: int, frame: object) -> None:
                nonlocal signal_received
                del frame
                signal_received = signum

            for sig in (signal.SIGTERM, signal.SIGINT):
                prev_sig_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, cast(Callable[[int, Any], Any], _on_signal))

        heartbeat_until = hb0.get("heartbeat_expires_at", heartbeat_until)
        now = time.time()
        if (
            (authorized_until is not None and now >= authorized_until)
            or (heartbeat_until is not None and now >= heartbeat_until)
            or signal_received is not None
        ):
            raise ConflictError(
                "Worker grant expired before launch", error_code="authorization_lost"
            )

        proc = subprocess.Popen(
            spec.command,
            env=child_env,
            start_new_session=use_process_group,
        )
        child_t0 = time.monotonic()
        child_start_ticks = process_start_ticks(proc.pid, proc_reader)

        def _heartbeat_loop() -> None:
            nonlocal attempt_quality, heartbeat_until
            interval = max(0.05, spec.heartbeat_interval_s)
            while not hb_stop.wait(timeout=interval):
                known: list[int] = [self_pid]
                if proc is not None and proc.poll() is None:
                    tree = descendant_pids(proc.pid, child_start_ticks, proc_reader)
                    known.extend(tree.keys())
                try:
                    hb = client.heartbeat(
                        lease_id,
                        check_contention=True,
                        known_pids=known,
                    )
                except UnavailableError:
                    continue
                except HemingMgrError:
                    lost.set()
                    return
                if not hb.get("alive"):
                    lost.set()
                    return
                heartbeat_until = hb.get("heartbeat_expires_at", heartbeat_until)
                if hb.get("contended", False) or hb.get("quality") == "degraded":
                    with hb_lock:
                        attempt_quality = "degraded"
                        if hb.get("contended", False):
                            contention_events.append(
                                {
                                    "ts": utc_now_iso(),
                                    "phase": "mid_run_heartbeat",
                                    "foreign_process_count": int(
                                        hb.get("foreign_process_count") or 0
                                    ),
                                }
                            )

        hb_thread = threading.Thread(
            target=_heartbeat_loop,
            name=f"heming-mgr-hb-{lease_id}",
            daemon=True,
        )
        hb_thread.start()

        run_deadline = child_t0 + spec.timeout_s if spec.timeout_s is not None else None

        while True:
            rc = proc.poll()
            if rc is not None:
                exit_code = int(rc)
                break
            if signal_received is not None:
                cleanup_ok = terminate_process_tree(
                    proc.pid,
                    child_start_ticks,
                    use_process_group=use_process_group,
                    grace_s=spec.kill_grace_s,
                    reader=proc_reader,
                )
                cleanup_uncertain = not cleanup_ok
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=2.0)
                exit_code = 128 + signal_received
                break
            now = time.time()
            revoked = (
                lost.is_set()
                or (authorized_until is not None and now >= authorized_until)
                or (heartbeat_until is not None and now >= heartbeat_until)
            )
            if revoked or (
                run_deadline is not None and time.monotonic() >= run_deadline
            ):
                timed_out = not revoked
                cleanup_ok = terminate_process_tree(
                    proc.pid,
                    child_start_ticks,
                    use_process_group=use_process_group,
                    grace_s=spec.kill_grace_s,
                    reader=proc_reader,
                )
                cleanup_uncertain = not cleanup_ok
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=2.0)
                exit_code = 125 if revoked else 124
                break
            sleep_s = 0.05
            if run_deadline is not None:
                sleep_s = min(sleep_s, max(0.01, run_deadline - time.monotonic()))
            time.sleep(sleep_s)

        child_end = time.monotonic()
        if not revoked and not timed_out and signal_received is None:
            with contextlib.suppress(HemingMgrError):
                hb_end = client.heartbeat(
                    lease_id,
                    check_contention=True,
                    known_pids=[self_pid],
                )
                if (
                    hb_end.get("contended", False)
                    or hb_end.get("quality") == "degraded"
                ):
                    with hb_lock:
                        attempt_quality = "degraded"
                        if hb_end.get("contended", False):
                            contention_events.append(
                                {
                                    "ts": utc_now_iso(),
                                    "phase": "post_run_heartbeat",
                                    "foreign_process_count": int(
                                        hb_end.get("foreign_process_count") or 0
                                    ),
                                }
                            )
    finally:
        hb_stop.set()
        if hb_thread is not None and hb_thread.is_alive():
            hb_thread.join(timeout=3.0)

        if proc is not None and proc.poll() is None:
            cleanup_ok = terminate_process_tree(
                proc.pid,
                child_start_ticks,
                use_process_group=use_process_group,
                grace_s=spec.kill_grace_s,
                reader=proc_reader,
            )
            cleanup_uncertain = cleanup_uncertain or (not cleanup_ok)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=2.0)

        if installed_signals:
            for sig, prev in prev_sig_handlers.items():
                signal.signal(sig, prev)

        with hb_lock:
            final_attempt_quality: Quality = (
                "degraded" if revoked or cleanup_uncertain else attempt_quality
            )

        if attempt_quality == "degraded" and resource_ids:
            with contextlib.suppress(HemingMgrError):
                client.report_contention(
                    lease_id,
                    resource_ids=resource_ids,
                    reason="mid_run_contention",
                    cooldown_s=spec.contention_cooldown_s,
                )

        with contextlib.suppress(HemingMgrError):
            release = client.release_lease(
                lease_id,
                quality=final_attempt_quality,
                cleanup_uncertain=cleanup_uncertain,
                reason=(
                    "authorization_lost"
                    if revoked
                    else "timeout"
                    if timed_out
                    else (f"signal_{signal_received}" if signal_received else None)
                ),
            )
            if release.get("quality") == "degraded":
                final_attempt_quality = "degraded"
            if release.get("cleanup_uncertain"):
                cleanup_uncertain = True

    record: dict[str, Any] = {
        "attempt": attempt_idx,
        "status": "authorization_lost"
        if revoked
        else "timed_out"
        if timed_out
        else ("signalled" if signal_received else "completed"),
        "lease_id": lease_id,
        "resource_ids": resource_ids,
        "slots": dict(lease.get("slots", {})),
        "exit_code": exit_code,
        "timed_out": timed_out,
        "cleanup_uncertain": cleanup_uncertain,
        "quality": final_attempt_quality,
        "contention_events": contention_events,
        "started_at": attempt_started_iso,
        "finished_at": utc_now_iso(),
        "duration_s": round(time.monotonic() - attempt_t0, 4),
        "wait_s": round(acquired - attempt_t0, 4),
        "startup_s": round(child_t0 - acquired, 4),
        "execution_s": round(child_end - child_t0, 4),
        "queue_expires_at": lease.get("queue_expires_at"),
        "authorized_until": authorized_until,
        "control_epoch": lease.get("control_epoch"),
    }
    return record, timed_out, signal_received


def run_supervised_workload(
    client: HemingMgrClient,
    spec: RunSpec,
    *,
    interactive_tty: bool | None = None,
) -> RunResult:
    """Execute a command under a supervised ``heming-run-mgr`` slot/resource lease.

    Verifies an initial heartbeat before spawning the child, exports
    ``HEMING_MGR_LEASE_ID``, ``HEMING_MGR_RESOURCE_IDS``, and any backend-supplied
    lease environment variables, sends background heartbeats, cleans up verified
    process trees on timeout or ``SIGTERM``, executes post-run contention
    policies, and optionally writes an atomic JSON receipt.

    Parameters
    ----------
    client
        Configured ``HemingMgrClient`` targeting ``agent.sock`` or ``admin.sock``.
    spec
        Workload supervision configuration.
    interactive_tty
        Optional override for TTY detection.

    Returns
    -------
    RunResult
        Final exit code, quality, timeout indicator, and structured receipt.
    """
    is_tty = _is_interactive_tty() if interactive_tty is None else interactive_tty
    use_process_group = not is_tty
    proc_reader = LinuxProcReader()
    self_pid = os.getpid()
    self_start_ticks = process_start_ticks(self_pid, proc_reader)
    boot_id = read_boot_id()

    excluded: list[str] = list(spec.exclude_resource_ids)
    excluded_norms: set[str] = {normalize_resource_id(item) for item in excluded}

    attempts: list[dict[str, Any]] = []
    winning_attempt: dict[str, Any] | None = None
    post_action_taken: str = spec.on_contention
    wait_idle_settled: bool | None = None

    max_attempts = (
        1 + max(0, spec.max_retries)
        if spec.wait_s != 0
        and spec.on_contention in ("wait_and_retry", "find_another")
        else 1
    )

    for attempt_idx in range(1, max_attempts + 1):
        attempt_started_iso = utc_now_iso()
        attempt_t0 = time.monotonic()
        try:
            lease = client.acquire_lease(
                role=spec.role,
                strict=spec.strict,
                retry_of=winning_attempt["lease_id"] if winning_attempt else None,
                resources=spec.resources,
                resource_ids=spec.resource_ids,
                eligible_resource_ids=spec.eligible_resource_ids,
                exclude_resource_ids=excluded if excluded else None,
                idle_profile="strict" if spec.strict else "normal",
                slots=spec.slots,
                wait_s=spec.wait_s,
                note=spec.note,
                pid=self_pid,
                start_ticks=self_start_ticks,
                boot_id=boot_id,
            )
        except (ConflictError, UnavailableError) as exc:
            if winning_attempt is not None:
                attempts.append(
                    {
                        "attempt": attempt_idx,
                        "status": "retry_acquire_failed",
                        "error": str(exc),
                        "error_code": exc.error_code,
                        "started_at": attempt_started_iso,
                        "finished_at": utc_now_iso(),
                    }
                )
                break
            raise

        attempt_record, timed_out, signal_received = _run_single_attempt(
            client,
            spec,
            lease,
            attempt_idx=attempt_idx,
            attempt_started_iso=attempt_started_iso,
            attempt_t0=attempt_t0,
            self_pid=self_pid,
            self_start_ticks=self_start_ticks,
            boot_id=boot_id,
            use_process_group=use_process_group,
            proc_reader=proc_reader,
        )
        attempts.append(attempt_record)
        winning_attempt = attempt_record

        if (
            timed_out
            or signal_received is not None
            or attempt_record["status"] == "authorization_lost"
        ):
            break

        if attempt_record["quality"] == "good":
            break

        if spec.on_contention == "ignore":
            break

        rids = list(attempt_record["resource_ids"])

        if spec.on_contention == "wait_idle":
            wait_idle_settled = _wait_resources_idle(
                client,
                rids,
                timeout_s=spec.wait_idle_timeout_s,
                strict=spec.strict,
            )
            break

        if attempt_idx >= max_attempts:
            break

        if spec.on_contention == "wait_and_retry":
            wait_idle_settled = _wait_resources_idle(
                client,
                rids,
                timeout_s=spec.wait_idle_timeout_s,
                strict=spec.strict,
            )
            if not wait_idle_settled:
                attempts.append(
                    {
                        "attempt": attempt_idx + 1,
                        "status": "retry_wait_idle_timeout",
                        "started_at": utc_now_iso(),
                        "finished_at": utc_now_iso(),
                    }
                )
                break
            continue

        if spec.on_contention == "find_another":
            for rid in rids:
                norm = normalize_resource_id(rid)
                if norm not in excluded_norms:
                    excluded_norms.add(norm)
                    excluded.append(rid)
            continue

    assert winning_attempt is not None
    final_quality: Quality = cast(Quality, winning_attempt["quality"])
    final_exit_code = int(winning_attempt["exit_code"])
    final_timed_out = bool(winning_attempt["timed_out"])

    receipt: dict[str, Any] = {
        "schema_version": 1,
        "command": list(spec.command),
        "policy": spec.on_contention,
        "post_contention_action": post_action_taken,
        "wait_idle_settled": wait_idle_settled,
        "quality": final_quality,
        "exit_code": final_exit_code,
        "timed_out": final_timed_out,
        "winning_attempt": winning_attempt["attempt"],
        "resource_ids": winning_attempt["resource_ids"],
        "slots": winning_attempt["slots"],
        "attempts": attempts,
    }

    if spec.receipt_path is not None:
        _write_receipt_atomic(spec.receipt_path, receipt)

    return RunResult(
        exit_code=final_exit_code,
        quality=final_quality,
        timed_out=final_timed_out,
        receipt=receipt,
    )
