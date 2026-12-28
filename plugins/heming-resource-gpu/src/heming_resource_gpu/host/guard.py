"""Detached, single-session Host Watchdog for immutable execution targets."""

from __future__ import annotations

import contextlib
import os
import select
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from ..watchdog.ledger import NS, boot_id, boot_ns
from ..watchdog.targets import pidfd_open
from .docker import ClockRejected, DeviceUnavailable, Docker, Hardware
from .exchange import Exchange
from .jobs import TERMINAL, Record, exclusive, read, remaining, write
from .process import Process
from .profiles import ExecutionProfile, check_hold, matches_hardware, runtime_hold

if TYPE_CHECKING:
    from ..telemetry import GpuSnapshot

_ERRORS = (
    OSError,
    subprocess.SubprocessError,
    ValueError,
    RuntimeError,
    IndexError,
    KeyError,
    TypeError,
    OverflowError,
)
type Factory = Callable[[str, ExecutionProfile, Path, str], Docker]


class _Failure(RuntimeError):
    """Represent a sanitized operational failure."""


class _Contention(_Failure):
    """Keep the attribution decision private while preserving the wire verdict."""

    def __init__(
        self,
        reason: Literal[
            "not_idle",
            "unpinned_exit",
            "unconfirmed_exit",
            "unverified_owner",
            "owner_changed",
            "activity_after_exit",
        ],
    ) -> None:
        super().__init__("contention")
        self.reason = reason


def _exited(fd: int) -> bool:
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    return any(events & select.POLLIN for _, events in poll.poll(0))


def _gone(pid: int, fd: int) -> bool:
    if not _exited(fd):
        return False
    try:
        os.stat(f"/proc/{pid}")
    except (FileNotFoundError, ProcessLookupError):
        return True
    return False


def _diagnostic(error: Exception) -> Record:
    # Never persist command lines, message text, tracebacks or environment.
    step = "guard"
    tb = error.__traceback__
    while tb:
        frame = tb.tb_frame
        if (
            frame.f_globals.get("__name__") in (__name__, Docker.__module__)
            and frame.f_code.co_name != "_docker"
        ):
            step = frame.f_code.co_name
        tb = tb.tb_next
    return {
        "operation": step,
        "exception": type(error).__name__,
        "cause": type(error.__cause__).__name__ if error.__cause__ else None,
    }


class Guard:
    """Drive one durable phase transition at a time under its original deadline.

    Parameters
    ----------
    directory
        Host-private session directory selected by the authority.
    hardware, factory
        Host-controlled telemetry and target adapters. Neither is an RPC input.
    """

    def __init__(
        self,
        directory: Path,
        hardware: Hardware | None = None,
        factory: Factory = Docker,
    ):
        self.directory = directory
        self.hardware = hardware or Hardware()
        self.factory = factory
        self._owner_target: tuple[str, str] | None = None
        self._owners: dict[int, int] = {}

    def _save(self, record: Record) -> None:
        write(self.directory / "session.json", record)

    def _sample(self, record: Record, *, require_idle: bool = False) -> GpuSnapshot:
        # The host can release a memory handle or die during a driver query.
        # Never extend a stale credit into recovery of a fenced session.
        proof = (
            record.get("reservation_proof")
            if require_idle and record["status"] not in TERMINAL
            else None
        )
        if proof is not None:
            from ..signaling import verify_proof

            live = verify_proof(proof, record["gpu_uuid"])
        try:
            sample = self.hardware.sample(record["gpu_uuid"])
        except _ERRORS:
            # A single missing sample is not evidence that the card is gone.
            # The host can separately attest to disappearance from inventory.
            record["observation_failed"] = True
            raise
        if sample.uuid != record["gpu_uuid"]:
            raise _Failure("infrastructure")
        expected = record.get("expected_hardware")
        if expected is not None and not matches_hardware(
            sample.name, sample.driver_version, tuple(expected)
        ):
            raise _Failure("infrastructure")
        credit = 0
        if proof is not None and live and verify_proof(proof, sample.uuid):
            credit = proof["vram_bytes"]
        with (self.directory / "telemetry.jsonl").open("a") as output:
            from .profiles import canonical

            evidence = sample.to_dict()
            if require_idle:
                evidence["verified_vram_bytes"] = credit
            output.write(canonical(evidence) + "\n")
        if proof is not None and not credit:
            record["cleanup_uncertain"] = True
            raise _Failure("infrastructure")
        if require_idle and not sample.is_idle(
            max_memory_used_mib=4 + credit // (1 << 20)
        ):
            raise _Contention("not_idle")
        return sample

    @staticmethod
    def _compliant(sample: GpuSnapshot, policy: Record) -> bool:
        if policy["mode"] != "locked":
            return True
        return abs(sample.graphics_mhz - policy["sm_mhz"]) <= policy[
            "tolerance_mhz"
        ] and (
            not policy["lock_dram"]
            or abs(sample.memory_mhz - policy["dram_mhz"]) <= policy["tolerance_mhz"]
        )

    def _clock(self, record: Record) -> None:
        clocks = record["profile"].get("clocks", {"mode": "driver_managed"})
        if record["clock_state"] == "initial":
            self._sample(record, require_idle=True)
            if clocks["mode"] == "locked":
                self._ensure_time(record)
                record["clock_state"] = "locking"
                self._save(record)
                try:
                    self.hardware.lock(record["gpu_uuid"], clocks)
                except ClockRejected:
                    record["device_fault"] = "clock_lock_failed"
                    raise
                except _ERRORS:
                    record["observation_failed"] = True
                    raise
                record["clock_state"] = "stabilizing"
                record["stable_at"] = boot_ns() + int(clocks["stabilize_s"] * NS)
                return
        elif record["clock_state"] == "locking":
            # A crash interrupted an external clock operation. Never assume the
            # partially applied state is compliant.
            raise _Failure("infrastructure")
        elif boot_ns() < record["stable_at"]:
            return
        sample = self._sample(record, require_idle=True)
        if not self._compliant(sample, clocks):
            record["device_fault"] = "clock_verification_failed"
            record["clock_compliant"] = False
            raise _Failure("infrastructure")
        record.update(clock_verified=True, clock_state="ready")

    @staticmethod
    def _ensure_time(record: Record) -> None:
        if remaining(record) <= 0:
            raise _Failure("timeout")

    def _target(self, record: Record) -> tuple[Record, Exchange, Docker | Process]:
        request = record["request"]
        phase = record["active"]
        info = record["phases"][phase]
        profile = ExecutionProfile.from_dict(record["profile"])
        exchange = Exchange(
            Path(record["exchange"]),
            self.directory,
            request["job_id"],
            request["attempt"],
            phase,
            profile,
        )
        factory = (
            Process if record["profile"].get("method") == "process" else self.factory
        )
        return (
            info,
            exchange,
            factory(info["token"], profile, exchange.work, record["gpu_uuid"]),
        )

    def _observe(
        self, record: Record, docker: Docker | Process, target: Record
    ) -> tuple[Record, list[GpuSnapshot]]:
        # A GPU query can observe a process that exits before procfs is read.
        # Pin only previously attributed, still live members of this generation.
        identity = target["id"], target["started_at"]
        previous = self._owners if self._owner_target == identity else {}
        self._owners = {}
        self._owner_target = identity
        pinned: dict[int, int] = {}
        vanished = False
        with contextlib.ExitStack() as stack:
            if target["status"] == "running":
                for pid, ticks in previous.items():
                    try:
                        fd = pidfd_open(pid)
                        stack.callback(os.close, fd)
                        current_ticks = docker.owner_ticks(identity[0], pid)
                        if current_ticks == ticks and not _exited(fd):
                            pinned[pid] = fd
                    except (FileNotFoundError, ProcessLookupError):
                        # An earlier exit gives no permission to reuse the PID.
                        continue
            sample = self._sample(record)
            for pid in sample.pids:
                try:
                    observed = docker.owner_ticks(identity[0], pid)
                except (FileNotFoundError, ProcessLookupError):
                    if pid not in pinned:
                        raise _Contention("unpinned_exit") from None
                    if not _gone(pid, pinned[pid]):
                        raise _Contention("unconfirmed_exit") from None
                    vanished = True
                    continue
                if observed is None:
                    raise _Contention("unverified_owner")
                if pid in previous and (pid not in pinned or previous[pid] != observed):
                    raise _Contention("owner_changed")
                self._owners[pid] = observed
        if not vanished:
            return target, [sample]
        # Multi-phase workloads may run separate child processes. Require a clean
        # handoff after a proven exit, even while the same parent is running.
        # A running target must pass a new inspection and sample on a later tick.
        self._ensure_time(record)
        current = docker.inspect(*identity)
        if (
            current is None
            or (current["id"], current["started_at"]) != identity
            or current["status"] not in ("running", "exited")
        ):
            raise _Failure("infrastructure")
        self._ensure_time(record)
        followup = self._sample(record)
        if followup.pids or followup.redacted_active:
            raise _Contention("activity_after_exit")
        if followup.observed_at <= sample.observed_at:
            raise _Failure("infrastructure")
        self._owners.clear()
        return current, [sample, followup]

    def _advance(self, record: Record) -> None:
        info, exchange, docker = self._target(record)
        state = info["status"]
        p = info["request"]
        if state == "pending":
            exchange.snapshot(p["inputs"], p.get("private_refs", {}))
            self._ensure_time(record)
            info["status"] = "creating"
            self._save(record)
            # Only the transition out of pending can issue create. Recovery of
            # creation intent inspects its random name before binding the ID.
            info["container_id"] = docker.create()
            return
        if state == "publishing":
            exchange.verify(p["inputs"], p.get("private_refs", {}))
            if record["profile"]["version"] == 2 and info["returncode"] != 0:
                raise _Failure("infrastructure")
            info["outputs"] = exchange.publish()
            self._ensure_time(record)
            info["status"] = "exited"
            record.update(active=None, status="open")
            return
        target = docker.inspect(info["container_id"], info["started_at"])
        if state == "removing":
            if target is not None:
                docker.remove(info["container_id"], info["started_at"], force=False)
            info.update(removed=True, status="publishing")
            return
        if target is None:
            record["cleanup_uncertain"] = True
            raise _Failure("infrastructure")
        if state == "creating":
            if target["status"] != "created":
                raise _Failure("infrastructure")
            info.update(status="created", container_id=target["id"])
            return
        if state == "created":
            if target["status"] != "created":
                raise _Failure("infrastructure")
            exchange.verify(p["inputs"], p.get("private_refs", {}))
            check_hold(
                exchange.profile, record["registration"], record["request"]["purpose"]
            )
            if not self._compliant(
                self._sample(record, require_idle=True), record["profile"]["clocks"]
            ):
                record["device_fault"] = "clock_verification_failed"
                record["clock_compliant"] = False
                raise _Failure("infrastructure")
            info["status"] = "starting"
            self._save(record)
            self._ensure_time(record)
            docker.start(info["container_id"], remaining(record))
            return
        if state not in {"starting", "running"} or target["status"] not in {
            "running",
            "exited",
        }:
            raise _Failure("infrastructure")
        info.update(status="running", started_at=target["started_at"])
        # Unleased worker CUDA and unrelated clients have identical status.
        # Never direct a signal at an observed GPU PID.
        target, samples = self._observe(record, docker, target)
        # Retain the first active violation even when it ages out of the
        # bounded trace. Never send observed PIDs to the caller.
        for sample in samples:
            active = bool(sample.pids or sample.redacted_active)
            evidence = {**sample.to_dict(include_pids=False), "active": active}
            if not self._compliant(sample, record["profile"]["clocks"]):
                record["clock_compliant"] = False
                if active:
                    record["device_fault"] = "clock_drift"
                    info.setdefault("first_drift", evidence)
            info["samples"].append(evidence)
        info["samples"] = info["samples"][-256:]
        if "first_drift" in info and info["first_drift"] not in info["samples"]:
            info["samples"][0] = info["first_drift"]
        self._ensure_time(record)
        if target["status"] == "exited":
            info.update(
                status="removing",
                returncode=target["returncode"],
                finished_at=time.time(),
            )
            if (
                target["returncode"] == 78
                and record["profile"].get("method") == "nvidia-strict"
            ):
                hold = runtime_hold(exchange.profile)
                hold.parent.mkdir(mode=0o700, exist_ok=True)
                with exclusive(hold.with_suffix(".lock")):
                    write(
                        hold,
                        {
                            "session_id": record["session_id"],
                            "profile_digest": exchange.profile.digest,
                            "time": time.time(),
                        },
                    )

    def _stop_target(self, record: Record) -> None:
        info, _, docker = self._target(record)
        if info["removed"] or info["status"] == "pending":
            if info["status"] == "pending":
                info["launch_prevented"] = True
            info["status"] = "failed"
            return
        target = docker.inspect(info["container_id"], info["started_at"])
        if target is None:
            if info["status"] == "removing":
                info["removed"] = True
            else:
                record["cleanup_uncertain"] = True
        else:
            info["container_id"] = target["id"]
            force = target["status"] not in ("created", "exited")
            if force:
                record["forced"] = True
            info["started_at"] = target["started_at"]
            info["status"] = "removing"
            self._save(record)
            docker.remove(info["container_id"], info["started_at"], force=force)
            info["removed"] = True
        info["status"] = "failed"

    def _finish(self, record: Record, failure: str | None) -> None:
        record.update(closing=record["closing"] or "failed", failure_kind=failure)
        self._save(record)
        if record["active"]:
            try:
                self._stop_target(record)
            except _ERRORS:
                record["cleanup_uncertain"] = True
                record["phases"][record["active"]]["status"] = "failed"
        clocks = record["profile"]["clocks"]
        if record["clock_state"] != "initial" and clocks["mode"] == "locked":
            try:
                restored = self.hardware.reset(record["gpu_uuid"], clocks)
            except DeviceUnavailable:
                restored = False
                record["device_fault"] = "device_unavailable"
            except _ERRORS:
                restored = False
                record["observation_failed"] = True
            else:
                if not restored:
                    record.setdefault("device_fault", "clock_reset_failed")
            if not restored:
                record.update(clock_reset_failed=True, cleanup_uncertain=True)
        record["clock_restored"] = not record["clock_reset_failed"]
        record["execution_closed"] = all(
            phase["removed"] or phase.get("launch_prevented") is True
            for phase in record["phases"].values()
        )
        if (
            record["cleanup_uncertain"] or record.get("device_fault")
        ) and failure is None:
            failure = "infrastructure"
        record.update(
            status="failed" if failure else "complete",
            failure_kind=failure,
            finished_at=time.time(),
        )

    def reconcile_cleanup(
        self,
        *,
        registration: str,
        gpu_uuid: str,
        lease_id: str,
        allocation_id: str,
        allocation_generation: int,
    ) -> bool:
        """Recheck an ambiguous terminal cleanup without revising its verdict.

        All identity arguments must match the current, exclusively fenced
        allocation. A stale target, competing user, or different boot keeps
        the physical hold in place.
        """
        with exclusive(self.directory / "state.lock"):
            record = read(self.directory)
            identity = {
                "registration": registration,
                "gpu_uuid": gpu_uuid,
                "lease_id": lease_id,
                "allocation_id": allocation_id,
                "allocation_generation": allocation_generation,
                "boot_id": boot_id(),
            }
            if (
                record["status"] != "failed"
                or not record["cleanup_uncertain"]
                or any(record[k] != value for k, value in identity.items())
            ):
                return False
            try:
                if record["active"] and not record.get("execution_closed"):
                    info, _, docker = self._target(record)
                    target = docker.inspect(info["container_id"], info["started_at"])
                    if target is not None:
                        docker.remove(
                            target["id"],
                            target["started_at"],
                            force=target["status"] not in {"exited", "created"},
                        )
                for _ in range(2):
                    self._sample(record, require_idle=True)
                if record["clock_reset_failed"]:
                    if not self.hardware.reset(gpu_uuid, record["profile"]["clocks"]):
                        return False
                    self._sample(record, require_idle=True)
                write(
                    self.directory / "cleanup.json",
                    {**identity, "verified_at": time.time()},
                )
                return True
            except _ERRORS:
                return False

    def tick(self) -> bool:
        """Advance this generation once. Return true after a terminal decision."""
        with exclusive(self.directory / "state.lock"):
            record = read(self.directory)
            if record["status"] in TERMINAL:
                return True
            if boot_id() != record["boot_id"]:
                # No pre-reboot PID, clock handle or in-memory observation
                # authorizes hardware changes on a different boot.
                record.update(
                    status="failed",
                    failure_kind="infrastructure",
                    cleanup_uncertain=True,
                    finished_at=time.time(),
                )
                self._save(record)
                return True
            try:
                self._ensure_time(record)
                if record["closing"]:
                    failure = {
                        "cancel": "cancelled",
                        "complete": None,
                        "failed": record["failure_kind"],
                    }[record["closing"]]
                    self._finish(record, failure)
                elif not record["clock_verified"]:
                    self._clock(record)
                elif record["active"]:
                    self._advance(record)
                else:
                    return False
            except _ERRORS as error:
                failure = (
                    str(error) if isinstance(error, _Failure) else "infrastructure"
                )
                record["guard_failure"] = _diagnostic(error)
                if isinstance(error, DeviceUnavailable):
                    record["device_fault"] = "device_unavailable"
                if isinstance(error, _Contention):
                    record["guard_failure"]["reason"] = error.reason
                self._finish(record, failure)
            self._save(record)
            return bool(record["status"] in TERMINAL)

    def run(self, ready_fd: int | None = None) -> None:
        """Keep enforcing the original deadline after host or caller loss.

        Parameters
        ----------
        ready_fd
            Optional one-use pipe to acknowledge exclusive ownership.
        """
        with contextlib.ExitStack() as stack:
            ready = (
                stack.enter_context(os.fdopen(ready_fd, "wb", buffering=0))
                if ready_fd is not None
                else None
            )
            try:
                stack.enter_context(
                    exclusive(self.directory / "guard.lock", wait=False)
                )
            except BlockingIOError:
                return
            if ready is not None:
                # A lost caller cannot cancel an admitted job's watchdog.
                with contextlib.suppress(BrokenPipeError):
                    ready.write(b"1")
                ready.close()
            while not self.tick():
                time.sleep(0.05)


if __name__ == "__main__":
    Guard(Path(sys.argv[1])).run(int(sys.argv[2]))
