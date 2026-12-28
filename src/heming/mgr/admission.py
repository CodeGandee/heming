"""Per-resource telemetry measurements and health classification for admission."""

from __future__ import annotations

import math
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .health import Color, HealthPolicy, ResourceHealth
from .models import ResourceDeviceRecord, ResourceTelemetry

SHAREABLE = frozenset(
    {
        "external_memory",
        "external_utilization",
        "foreign_process",
        "residual_memory",
        "utilization",
        "cooldown",
    }
)


@dataclass(frozen=True)
class AdmissionPolicy:
    """Resolved thresholds and observation windows for a managed resource pool.

    Attributes
    ----------
    threshold_bytes
        Callable mapping total resource bytes to external-memory busy threshold.
    utilization_threshold_pct
        External utilization percentage threshold.
    window_seconds
        Elapsed-time averaging window for usage samples.
    cooldown_seconds
        Default busy cooldown duration.
    fingerprint
        Policy fingerprint string for audit provenance.
    health
        Resource health and recovery policy.
    """

    threshold_bytes: Callable[[int], float] = field(
        default=lambda total: float(total) * 0.25
    )
    utilization_threshold_pct: float = 20.0
    window_seconds: float = 10.0
    cooldown_seconds: float = 30.0
    fingerprint: str = "default"
    health: HealthPolicy = field(default_factory=HealthPolicy)


@dataclass(frozen=True, slots=True)
class Reading:
    """One monotonic observation sample."""

    at: float
    used_bytes: float
    utilization_pct: float


@dataclass
class UsageWindow:
    """Bounded elapsed-time average of resource samples."""

    seconds: float
    samples: deque[Reading] = field(default_factory=deque)

    def append(self, reading: Reading) -> Reading:
        """Integrate the most recent window without weighting duplicate polls."""
        samples = self.samples
        if not samples or reading.at > samples[-1].at:
            samples.append(reading)
        end = samples[-1].at
        start = max(end - self.seconds, samples[0].at)
        while len(samples) > 1 and samples[1].at <= start:
            samples.popleft()
        if end <= start:
            return samples[-1]
        used = util = 0.0
        last = samples[0]
        for current in samples:
            if current.at > start:
                weight = (current.at - max(last.at, start)) / (end - start)
                used += weight * last.used_bytes
                util += weight * last.utilization_pct
            last = current
        return Reading(end, used, util)


@dataclass
class ResourceAdmission:
    """Volatile admission measurements for one managed resource."""

    policy: AdmissionPolicy = field(default_factory=AdmissionPolicy)
    window: UsageWindow = field(init=False)
    average: Reading | None = None
    total_bytes: int = 0
    threshold: float = 0.0
    fault: str | None = None
    busy: str | None = None
    strict_reason: str | None = None
    foreign: bool = False
    health: ResourceHealth = field(default_factory=ResourceHealth)
    observed: float | None = None
    load: str | None = None
    quiet: int = 0
    leased_load: bool = False

    def __post_init__(self) -> None:
        self.window = UsageWindow(self.policy.window_seconds)

    def reset(self) -> None:
        """Clear volatile history when attribution changes."""
        self.window.samples.clear()
        self.average = None
        self.strict_reason = None
        self.foreign = False
        self.leased_load = False

    def observe(
        self,
        resource: ResourceDeviceRecord,
        sample: ResourceTelemetry,
        since: float,
        now: float,
    ) -> bool:
        """Record a validated telemetry observation for the current epoch.

        Parameters
        ----------
        resource
            Target resource record.
        sample
            Telemetry snapshot from the resource backend.
        since
            Monotonic lower bound for sample freshness.
        now
            Current monotonic timestamp.

        Returns
        -------
        bool
            ``True`` when the sample passed validation and updated admission state.
        """
        total = sample.memory_total_bytes
        used = sample.memory_used_bytes
        util = sample.utilization_pct
        if (
            sample.resource_id != resource.resource_id
            or sample.index != resource.index
            or not since <= sample.probed_at <= now
            or now - sample.probed_at > self.policy.health.sample_max_age_seconds
            or not sample.memory_verified
            or (total is not None and (total <= 0 or not 0 <= used <= total))
            or (util is not None and (not math.isfinite(util) or not 0 <= util <= 100))
        ):
            self.reset()
            self.fault = "telemetry_unavailable"
            return False

        if total is not None and self.total_bytes != total:
            self.reset()
            self.total_bytes = total
            self.threshold = self.policy.threshold_bytes(total)
        if self.average and sample.probed_at - self.average.at > self.window.seconds:
            self.reset()

        eff_util = util if util is not None else 0.0
        self.foreign = bool(sample.processes)
        self.average = self.window.append(
            Reading(sample.probed_at, float(used), eff_util)
        )
        self.fault = None
        self.busy = None
        self.strict_reason = None

        if self.total_bytes and (
            self.average.used_bytes >= self.threshold
            or math.isclose(self.average.used_bytes, self.threshold, rel_tol=1e-12)
        ):
            self.busy = "external_memory"
        limit = self.policy.utilization_threshold_pct
        if self.average.utilization_pct >= limit or math.isclose(
            self.average.utilization_pct, limit, rel_tol=1e-12
        ):
            self.busy = "external_utilization"

        health_cfg = self.policy.health
        if self.foreign:
            self.strict_reason = "foreign_process"
        elif used > health_cfg.max_residual_bytes:
            self.strict_reason = "residual_memory"
        elif eff_util > health_cfg.max_unattributed_utilization_pct:
            self.strict_reason = "utilization"

        noise = self.strict_reason
        if noise:
            self.load = noise
            self.quiet = 0
        elif self.load and sample.probed_at != self.observed:
            self.quiet += 1
            if self.quiet >= health_cfg.clean_samples:
                self.load = None
            else:
                self.load = "cooldown"
        self.observed = sample.probed_at
        return True

    def classify(
        self, resource: ResourceDeviceRecord, mono: float
    ) -> tuple[Color, str | None]:
        """Classify resource health independently of lease queue order."""
        if self.health.red:
            return "red", self.health.blocked
        if self.health.blocked or self.fault:
            return "yellow", self.health.blocked or self.fault
        if (
            self.observed is None
            or not 0
            <= mono - self.observed
            <= self.policy.health.sample_max_age_seconds
        ):
            return "yellow", "telemetry_unavailable"
        if resource.lease_id:
            return (
                ("yellow", "foreign_process") if self.leased_load else ("green", None)
            )
        if self.busy or self.load:
            return "yellow", self.busy or self.load
        if resource.external_busy_until is not None or resource.status == "EXTERNAL_BUSY":
            return "yellow", "cooldown"
        return "green", None

    def permits(
        self,
        resource: ResourceDeviceRecord,
        mono: float,
        *,
        allow_yellow: bool,
        strict: bool,
    ) -> bool:
        """Check whether a resource is admissible under the requested strictness."""
        color, reason = self.classify(resource, mono)
        if strict:
            return color == "green" and self.strict_reason is None
        return color == "green" or (
            allow_yellow and color == "yellow" and reason in SHAREABLE
        )

    def status(
        self, resource: ResourceDeviceRecord, wall: float, mono: float
    ) -> dict[str, Any]:
        """Serialize scoped admission observations for status responses."""
        avg = self.average
        remaining = max(0.0, (resource.external_busy_until or 0) - wall)
        color, cause = self.classify(resource, mono)
        reason = (
            None
            if color == "green" or (color == "yellow" and cause in SHAREABLE)
            else cause
        )
        if resource.fences:
            reason = "fenced"
        elif (
            resource.lease_id
            or resource.pending_lease_id
            or resource.partial_holder_lease_id
        ):
            reason = "booked"
        elif not avg:
            reason = reason or "telemetry_unavailable"
        strict = reason or self.strict_reason or cause
        age = max(0.0, mono - self.observed) if self.observed is not None else None
        return {
            "health": color,
            "health_reason": cause,
            "health_reasons": list(
                dict.fromkeys(
                    r
                    for r in (
                        cause,
                        self.health.blocked,
                        self.fault,
                        self.busy,
                        self.load,
                        self.strict_reason,
                        "foreign_process" if self.leased_load else None,
                    )
                    if r
                )
            ),
            "eligible": reason is None,
            "strict_eligible": strict is None,
            "reason": reason,
            "strict_reason": strict,
            "cooldown_remaining_s": remaining,
            "sample_age_s": age,
            "observed_at": wall - age if age is not None else None,
            "total_bytes": self.total_bytes or None,
            "mean_used_bytes": avg.used_bytes if avg else None,
            "mean_utilization_pct": avg.utilization_pct if avg else None,
            "threshold_bytes": self.threshold if self.total_bytes else None,
            "threshold_pct": self.policy.utilization_threshold_pct,
        }
