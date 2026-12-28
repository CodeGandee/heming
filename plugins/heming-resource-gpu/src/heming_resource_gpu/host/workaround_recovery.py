"""Reconcile the effects of one authorized host maintenance action."""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from typing import Protocol
from uuid import uuid4

from ..watchdog.gpu_telemetry import GpuSample, NvidiaTelemetry, ObservationUnavailable
from ..watchdog.ledger import NS
from . import workaround_executor as executor
from .contracts import Document
from .scheduler import Pool
from .workaround_gpu import classify, evidence
from .workaround_history import History, Instant, resolved, retry_after
from .workaround_policy import WorkaroundPolicy, WorkaroundSettings


class Observer(Protocol):
    """Independent driver samples and live context identities."""

    def refresh_sample(self, gpu_uuid: str) -> GpuSample: ...
    def running(self, gpu_uuid: str) -> tuple[int, ...]: ...


def observe(
    sensor: Observer,
    uuid: str,
    policy: WorkaroundSettings,
    *,
    remaining_s: float | None = None,
) -> tuple[str, Document]:
    """Convert read failures to an explicit deferral without leaking diagnostics."""
    try:
        if isinstance(sensor, NvidiaTelemetry) and remaining_s is not None:
            reading = sensor.refresh_sample(uuid, timeout_s=remaining_s)
        else:
            reading = sensor.refresh_sample(uuid)
        return classify(uuid, reading, policy), evidence(reading)
    except (ValueError, OSError, ObservationUnavailable, subprocess.SubprocessError):
        return "telemetry_unavailable", {}


def outstanding(row: Document) -> bool:
    """Whether a recorded action still requires exact target reconciliation."""
    if not row["attempts"]:
        return False
    attempt = row["attempts"][-1]
    return bool(not attempt.get("cleanup") or attempt.get("verification") == "pending")


class Recovery:
    """Supervise side effects while the allocation is pinned against transfer.

    Parameters
    ----------
    policy, history, clock
        Live operator settings, durable host journal and boot-relative time source.
    """

    def __init__(
        self, policy: WorkaroundPolicy, history: History, clock: Callable[[], Instant]
    ):
        self.policy, self.history, self.clock = policy, history, clock

    def reconcile(self, row: Document) -> None:
        """Resolve an interrupted dispatch without launching a second helper."""
        attempt = row["attempts"][-1]
        if attempt.get("cleanup"):
            return
        target = attempt.get("target")
        if (
            not target
            or target.get("gpu_uuid") != row["uuid"]
            or target.get("token") != attempt["token"]
        ):
            row.update(disposition="unresolved", reason="target_unverified")
        else:
            result = executor.recover(target)
            settings = (
                WorkaroundSettings.model_validate(attempt["settings"])
                if "settings" in attempt
                else self.policy.settings(row["handler"])
            )
            self._finish(row, result, settings)
        self.history.publish(row, self.clock())

    def _finish(
        self,
        row: Document,
        result: executor.ExecutionResult,
        policy: WorkaroundSettings,
    ) -> None:
        attempt = row["attempts"][-1]
        at = self.clock()
        if result.target:
            attempt["target"] = result.target
        attempt.update(
            outcome=result.outcome, reason=result.reason, cleanup=result.cleanup
        )
        if not result.cleanup:
            row.update(disposition="unresolved", reason="cleanup_unverified")
            return
        attempt.update(ended_at=at.utc, exit_ns=at.elapsed_ns)
        if result.outcome != "completed":
            self._fail(row, policy, result.reason, at)
            return
        # Persist the original monotonic deadline before the first poll.
        # Scheduling is per UUID, so another device can make progress.
        cfg = policy.recovery
        attempt.update(
            verification="pending",
            after=[],
            observations=0,
            deadline_ns=at.elapsed_ns + int(cfg.settling_timeout_s * NS),
            next_poll_ns=at.elapsed_ns,
        )
        row.update(disposition="verifying", reason=result.reason)

    @staticmethod
    def _fail(
        row: Document, policy: WorkaroundSettings, reason: str, at: Instant
    ) -> None:
        attempt = row["attempts"][-1]
        if attempt.get("verification") == "ineffective":
            return
        retry_after(row, policy.backoff, at)
        attempt.update(
            verification="ineffective",
            verification_reason=reason,
            verified_at=at.utc,
            next_eligible_at=row["next_eligible_at"],
            elapsed_s=(at.elapsed_ns - attempt["exit_ns"]) / NS
            if at.boot == attempt["boot_id"]
            else None,
        )
        row.update(disposition="backoff", reason=reason)

    def verify(
        self,
        pool: Pool,
        hold: Document,
        row: Document,
        sensor: Observer,
        authorized: Callable[[], bool],
    ) -> None:
        """Advance one bounded post-exit observation, including after restart.

        Parameters
        ----------
        pool, hold, row
            Pinned scheduler, current hold and original durable attempt.
        sensor, authorized
            Independent sampler and current physical ownership recheck.
        """
        attempt = row["attempts"][-1]
        if attempt.get("verification") != "pending" or not attempt.get("cleanup"):
            return
        settings = WorkaroundSettings.model_validate(attempt["settings"])
        at = self.clock()
        deadline = attempt["deadline_ns"]
        if (
            attempt.get("return_intent")
            and hold["incident_id"] is None
            and hold["device_epoch"] > attempt["device_epoch"]
            and all(
                hold[k] == attempt[k]
                for k in (
                    "membership_generation",
                    "registration",
                    "allocation_id",
                    "allocation_generation",
                )
            )
        ):
            # The scheduler committed the matching unfence before the host
            # journal acknowledged it. Do not clear any subsequent hold.
            attempt["reconciled"] = True
            self._resolved(row, at)
        elif at.boot != attempt["boot_id"]:
            self._fail(row, settings, "boot_changed", at)
        elif at.elapsed_ns >= deadline:
            self._fail(row, settings, "settling_timeout", at)
        elif at.elapsed_ns < attempt["next_poll_ns"]:
            return
        elif (
            any(
                hold.get(key) != attempt[key]
                for key in (
                    "device_epoch",
                    "boot_id",
                    "registration",
                    "membership_generation",
                    "allocation_id",
                    "allocation_generation",
                    "attachment_generation",
                    "last_lease_id",
                )
            )
            or row["incident_id"] != hold["incident_id"]
            or not pool.workaround_valid(hold)
            or not authorized()
        ):
            self._fail(row, settings, "authority_changed", self.clock())
        else:
            self._poll(pool, hold, row, sensor, settings, authorized)
        self.history.publish(row, self.clock())

    @staticmethod
    def _resolved(row: Document, at: Instant) -> None:
        attempt = row["attempts"][-1]
        verified = attempt["return_intent"]
        attempt.update(
            verification="recovered",
            verification_reason="verified_after_exit",
            verified_at=verified["utc"],
            elapsed_s=(verified["boot_ns"] - attempt["exit_ns"]) / NS,
        )
        resolved(row, "verified_after_exit", at)

    def _poll(
        self,
        pool: Pool,
        hold: Document,
        row: Document,
        sensor: Observer,
        settings: WorkaroundSettings,
        authorized: Callable[[], bool],
    ) -> None:
        attempt = row["attempts"][-1]
        start = self.clock()
        deadline = attempt["deadline_ns"]
        remaining = deadline - start.elapsed_ns
        if remaining <= 0:
            self._fail(row, settings, "settling_timeout", start)
            return
        verdict, sample = observe(
            sensor, row["uuid"], settings, remaining_s=remaining / NS
        )
        at = self.clock()
        readings: list[Document] = attempt["after"]
        previous = readings[-1] if readings else {}
        if at.elapsed_ns > deadline:
            verdict = "settling_timeout"
        elif at.boot != attempt["boot_id"] or not pool.workaround_valid(hold):
            verdict = "authority_changed"
        elif sample and sample["pci"] != attempt["gate"]["pci"]:
            verdict = "identity_changed"
        elif verdict in {"idle", "suspect", "utilization_changed"} and (
            not start.elapsed_ns <= sample["boot_ns"] <= at.elapsed_ns
            or sample["boot_ns"] <= max(attempt["exit_ns"], previous.get("boot_ns", 0))
        ):
            verdict = "stale_verification"
        sample.update(
            verdict=verdict,
            completed_ns=at.elapsed_ns,
            pool_generation=hold["pool_generation"],
        )
        attempt["observations"] += 1
        readings.append(sample)
        # Preserve the first result and a bounded tail even with tiny poll periods.
        if len(readings) > 32:
            del readings[1]
        if verdict not in {
            "idle",
            "suspect",
            "utilization_changed",
            "stale_verification",
        }:
            self._fail(row, settings, verdict, at)
            return
        if (
            verdict == previous.get("verdict") == "idle"
            and previous["pool_generation"] == hold["pool_generation"]
        ):

            def in_time() -> bool:
                instant = self.clock()
                return (
                    instant.boot == attempt["boot_id"]
                    and instant.elapsed_ns <= deadline
                )

            def record_return() -> None:
                verified = self.clock()
                attempt["return_intent"] = {
                    "boot_ns": verified.elapsed_ns,
                    "utc": verified.utc,
                }
                self.history.publish(row, verified)

            if authorized() and pool.workaround_release(
                hold,
                vram_threshold_mib=settings.detection.vram_threshold_mib,
                in_time=in_time,
                on_verified=record_return,
            ):
                self._resolved(row, self.clock())
                return
            self._fail(row, settings, "return_unverified", self.clock())
            return
        if at.elapsed_ns >= deadline:
            self._fail(row, settings, "settling_timeout", at)
            return
        period = int(settings.recovery.poll_interval_s * NS)
        elapsed = at.elapsed_ns - attempt["exit_ns"]
        attempt["next_poll_ns"] = min(
            deadline, attempt["exit_ns"] + (elapsed // period + 1) * period
        )
        row.update(reason=verdict)

    def dispatch(
        self,
        pool: Pool,
        hold: Document,
        row: Document,
        sensor: Observer,
        authorized: Callable[[], bool],
    ) -> None:
        """Run exactly one gated action and verify the hardware after exit.

        Parameters
        ----------
        pool, hold, row
            Pinned scheduler, current fencing evidence and durable incident.
        sensor, authorized
            Independent telemetry and a final external reservation recheck.
        """
        uuid, name = row["uuid"], row["handler"]
        with self.policy.lock:
            settings = self.policy.settings(name)
            desc = self.policy.registry[name]
            if (
                self.policy.revision != row["policy_revision"]
                or settings.mode != "automatic"
            ):
                row.update(disposition="deferred", reason="policy_changed")
                self.history.publish(row, self.clock())
                return
            desc.authorize(settings)
        attempt: Document = {
            "token": uuid4().hex,
            "started_at": self.clock().utc,
            "policy_revision": row["policy_revision"],
            "allocation_id": pool.allocation,
            "allocation_generation": pool.generation,
            "registration": hold["registration"],
            "membership_generation": hold["membership_generation"],
            "attachment_generation": row["attachment_generation"],
            "settings": settings.model_dump(mode="json"),
            "allocation_mib": settings.recovery.allocation_mib,
            "boot_id": hold["boot_id"],
            "last_lease_id": hold["last_lease_id"],
            "device_epoch": hold["device_epoch"],
            "before": row["confirmation"],
            "cleanup": False,
        }
        row["attempts"].append(attempt)
        row.update(disposition="dispatching", reason="intent")
        self.history.publish(row, self.clock())

        def record(target: Document) -> None:
            attempt["target"] = dict(target)
            self.history.publish(row, self.clock())

        def check(target: Document) -> bool:
            if not pool.workaround_valid(hold):
                return False
            if target["phase"] == "prepared":
                start = self.clock()
                verdict, sample = observe(sensor, uuid, settings)
                end = self.clock()
                attempt["gate"] = sample
                if (
                    verdict != "suspect"
                    or start.boot != end.boot
                    or end.boot != hold["boot_id"]
                    or not start.elapsed_ns <= sample["boot_ns"] <= end.elapsed_ns
                    or sample["pci"] != attempt["before"][-1]["pci"]
                    or sample["boot_ns"] <= attempt["before"][-1]["boot_ns"]
                    or not authorized()
                ):
                    return False
                self.history.publish(row, self.clock())
                return self.policy.revision == row[
                    "policy_revision"
                ] and pool.workaround_valid(hold)
            # Ignore the exact recorded helper only. Its context consumes VRAM
            # and can immediately change utilization without ending the action.
            return authorized() and set(sensor.running(uuid)) <= {target.get("pid")}

        args = (attempt["token"], uuid, settings.recovery_timeout_s, record, check)
        if desc.executor == "docker":
            result = executor.execute_docker(
                *args, descriptor=desc, grant=settings.grant
            )
        elif desc.action == "cuda_allocation_refresh":
            result = executor.execute(
                *args, allocation_mib=settings.recovery.allocation_mib
            )
        else:
            raise ValueError("unknown action")
        self._finish(row, result, settings)
        self.history.publish(row, self.clock())
        if attempt.get("verification") == "pending":
            self.verify(
                pool,
                {**hold, "attachment_generation": row["attachment_generation"]},
                row,
                sensor,
                authorized,
            )
