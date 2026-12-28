"""Per-GPU signal-aware measurements and classification for workload admission."""

from __future__ import annotations

import math
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .gpu_health import Color, DeviceHealth, HealthPolicyLike
from .models import RESERVED_ROLE, GpuDeviceRecord, GpuTelemetry
from .scheduling import placement
from .telemetry import _CLEAN_VRAM_MAX_MIB


@dataclass(frozen=True)
class DefaultRecoveryPolicy:
    """Default recovery cadence when no host GPU policy is explicitly loaded."""

    enabled: bool = True
    interval_seconds: float = 60.0
    timeout_seconds: float = 5.0
    successful_probes: int = 2


@dataclass(frozen=True)
class DefaultHealthPolicy:
    """Default GPU health and observation settings."""

    scan_interval_seconds: float = 0.25
    sample_max_age_seconds: float = 5.0
    probe_timeout_seconds: float = 5.0
    signal_settle_seconds: float = 1.1
    signal_poll_seconds: float = 0.05
    max_residual_mib: int = 4
    max_unattributed_utilization_pct: float = 0.0
    suspect_utilization_pct: float = 100.0
    clean_samples: int = 2
    fault_window_seconds: float = 600.0
    faults_to_red: int = 3
    missing_confirmations: int = 1
    fault_cooldown_seconds: float = 30.0
    recovery: DefaultRecoveryPolicy = field(default_factory=DefaultRecoveryPolicy)


@dataclass(frozen=True)
class AdmissionPolicy:
    """Resolved host settings and device-size functions for a physical GPU pool."""

    target_bytes: Callable[[int], int]
    threshold_bytes: Callable[[int], float]
    release_memory: bool
    release_sm: bool
    sm_target: float
    sm_threshold: float
    window_seconds: float
    cooldown_seconds: float
    fingerprint: str
    health: HealthPolicyLike = field(default_factory=DefaultHealthPolicy)

    @classmethod
    def from_host(cls, settings: Any) -> AdmissionPolicy:
        """Build an ``AdmissionPolicy`` from a ``GpuPolicy`` instance."""
        signals, limits = settings.gpu_reservation, settings.gpu_busyness
        return cls(
            signals.vram.target_bytes,
            limits.vram.threshold_bytes,
            signals.vram.release_on_booking,
            signals.sm.release_on_booking,
            signals.sm.target_utilization_pct,
            limits.sm.threshold_utilization_pct,
            limits.averaging_window_seconds,
            limits.cooldown_seconds,
            settings.fingerprint,
            settings.gpu_health,
        )


MIB = 1 << 20
SHAREABLE = frozenset(
    {
        "external_vram",
        "external_utilization",
        "compute_process",
        "residual_memory",
        "utilization",
        "cooldown",
    }
)


@dataclass(frozen=True, slots=True)
class Reading:
    """One monotonic observation and concurrent host signal contributions."""

    at: float
    used: float
    utilization: float
    held: float
    activity: float


@dataclass
class UsageWindow:
    """Bounded elapsed-time average of GPU samples, including idle history."""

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
        used = util = held = activity = 0.0
        last = samples[0]
        for current in samples:
            if current.at > start:
                weight = (current.at - max(last.at, start)) / (end - start)
                used += weight * last.used
                util += weight * last.utilization
                held += weight * last.held
                activity += weight * last.activity
            last = current
        return Reading(end, used, util, held, activity)


@dataclass
class Admission:
    """Volatile signal-aware measurements for one physical GPU in a host pool."""

    policy: AdmissionPolicy
    window: UsageWindow = field(init=False)
    average: Reading | None = None
    total: int = 0
    target: int = 0
    threshold: float = 0.0
    sm_active: bool = False
    sm_pct: float = 0.0
    context_bytes: int = 0
    fault: str | None = None
    busy: str | None = None
    strict: str | None = None
    retry_at: float = 0.0
    settling_until: float = 0.0
    sm_fault: bool = False
    foreign: bool = False
    device: DeviceHealth = field(default_factory=DeviceHealth)
    observed: float | None = None
    load: str | None = None
    quiet: int = 0
    leased_load: bool = False

    def __post_init__(self) -> None:
        self.window = UsageWindow(self.policy.window_seconds)

    def reset(self) -> None:
        """Exclude workload samples and history with uncertain attribution."""
        self.window.samples.clear()
        self.average = None
        self.strict = None
        self.foreign = False
        self.leased_load = False

    def needs_standby(self, gpu: GpuDeviceRecord, now: float) -> bool:
        """Identify missing standby effects and skip redundant per-device probing."""
        if now < self.retry_at:
            return False
        if self.fault or not self.total:
            return True
        if bool(self.policy.sm_target) != self.sm_active or bool(self.target) != bool(
            gpu.signal_bytes
        ):
            return True
        return bool(self.sm_active or self.target) and gpu.status != "STANDBY"

    @property
    def external_bytes(self) -> float:
        """Return residual memory after averaging the matching time intervals."""
        a = self.average
        return max(0.0, a.used - a.held) if a else 0.0

    @property
    def external_pct(self) -> float:
        """Return the estimated percentage points of non-signal activity."""
        a = self.average
        return max(0.0, a.utilization - a.activity) if a else 0.0

    def observe(
        self,
        gpu: GpuDeviceRecord,
        sample: GpuTelemetry,
        since: float,
        now: float,
        sm_pid: int | None,
    ) -> bool:
        """Update verified evidence under the state lock for the current epoch."""
        total = sample.memory_total_mib
        used = sample.memory_used_mib
        util = sample.utilization_pct
        if (
            sample.uuid != gpu.uuid
            or sample.index != gpu.index
            or not since <= sample.probed_at <= now
            or now - sample.probed_at > self.policy.health.sample_max_age_seconds
            or not sample.memory_verified
            or not total
            or total <= 0
            or not 0 <= used <= total
            or util is None
            or not 0 <= util <= 100
            or not math.isfinite(self.sm_pct)
            or not 0 <= self.sm_pct <= 100
        ):
            self.reset()
            self.fault = "telemetry_unavailable"
            return False
        if self.total != total * MIB:
            self.reset()
            self.total = total * MIB
            self.target = self.policy.target_bytes(self.total)
            self.threshold = self.policy.threshold_bytes(self.total)
        if self.average and sample.probed_at - self.average.at > self.window.seconds:
            self.reset()
        self.foreign = any(p.pid != sm_pid for p in sample.processes)
        self.context_bytes = sum(
            max(0, p.memory_mib) * MIB for p in sample.processes if p.pid == sm_pid
        )
        held = gpu.signal_bytes + self.context_bytes
        self.average = self.window.append(
            Reading(sample.probed_at, used * MIB, util, held, self.sm_pct)
        )
        self.fault = None
        self.busy = None
        self.strict = None
        if self.external_bytes >= self.threshold or math.isclose(
            self.external_bytes, self.threshold, rel_tol=1e-12
        ):
            self.busy = "external_vram"
        limit = self.policy.sm_threshold
        if self.external_pct >= limit or math.isclose(
            self.external_pct, limit, rel_tol=1e-12
        ):
            self.busy = "external_utilization"
        health = self.policy.health
        if (
            util >= health.suspect_utilization_pct
            and not self.sm_active
            and not self.foreign
            and used * MIB <= held + health.max_residual_mib * MIB
        ):
            self.strict = "suspect_utilization"
        elif self.foreign:
            self.strict = "compute_process"
        elif used * MIB > held + _CLEAN_VRAM_MAX_MIB * MIB and not self.sm_active:
            self.strict = "residual_memory"
        elif util and not self.sm_active:
            self.strict = "utilization"
        noise = None
        if self.foreign:
            noise = "compute_process"
        elif used * MIB > held + health.max_residual_mib * MIB:
            noise = "residual_memory"
        elif util - self.sm_pct > health.max_unattributed_utilization_pct:
            noise = "utilization"
        if noise:
            self.load = noise
            self.quiet = 0
        elif self.load and sample.probed_at != self.observed:
            self.quiet += 1
            if self.quiet >= health.clean_samples:
                self.load = None
            else:
                self.load = "cooldown"
        self.observed = sample.probed_at
        return True

    def classify(self, gpu: GpuDeviceRecord, mono: float) -> tuple[Color, str | None]:
        """Classify health independently of role, lease, and fence ownership."""
        if self.device.red:
            return "red", self.device.blocked
        if self.device.blocked or self.fault or self.strict == "suspect_utilization":
            return "yellow", self.device.blocked or self.fault or self.strict
        if (
            self.observed is None
            or not 0
            <= mono - self.observed
            <= self.policy.health.sample_max_age_seconds
        ):
            return "yellow", "telemetry_unavailable"
        if gpu.lease_id:
            return (
                ("yellow", "compute_process") if self.leased_load else ("green", None)
            )
        if self.busy or self.load:
            return "yellow", self.busy or self.load
        if gpu.external_busy_until is not None or gpu.status == "EXTERNAL_BUSY":
            return "yellow", "cooldown"
        return "green", None

    def permits(
        self, gpu: GpuDeviceRecord, mono: float, *, yellow: bool, strict: bool
    ) -> bool:
        """Check whether the observed device satisfies admission strictness."""
        color, reason = self.classify(gpu, mono)
        if strict:
            return color == "green" and self.strict is None
        return color == "green" or (
            yellow and color == "yellow" and reason in SHAREABLE
        )

    def status(
        self,
        gpu: GpuDeviceRecord,
        wall: float,
        mono: float,
        *,
        reserved_role: str = RESERVED_ROLE,
    ) -> dict[str, Any]:
        """Expose scoped observations without process identities or native handles."""
        a = self.average
        remaining = max(0.0, (gpu.external_busy_until or 0.0) - wall)
        color, cause = self.classify(gpu, mono)
        reason = (
            None
            if color == "green" or (color == "yellow" and cause in SHAREABLE)
            else cause
        )
        if gpu.fences:
            reason = "fenced"
        elif gpu.lease_id or gpu.pending_lease_id or gpu.partial_holder_lease_id:
            reason = "booked"
        elif not a:
            reason = reason or "telemetry_unavailable"
        elif self.target > self.total or a.used - a.held + self.target > self.total:
            reason = reason or "reservation_capacity"
        elif gpu.status != "EXTERNAL_BUSY" and (
            self.target
            and not gpu.signal_bytes
            or self.policy.sm_target
            and not self.sm_active
        ):
            reason = reason or "reservation_pending"
        strict = reason or self.strict or cause
        age = max(0.0, mono - self.observed) if self.observed is not None else None
        allowed = placement(
            [gpu.uuid],
            [],
            {gpu.uuid: gpu.pin} if gpu.pin else {},
            physical=False,
            reserved_role=reserved_role,
        )
        worker = reason if allowed.workers else "role_restricted"
        reserved = strict if allowed.reserved else "role_restricted"
        profile = strict if allowed.workers else "role_restricted"
        return {
            "health": color,
            "health_reason": cause,
            "health_reasons": list(
                dict.fromkeys(
                    r
                    for r in (
                        cause,
                        self.device.blocked,
                        self.fault,
                        self.busy,
                        self.load,
                        self.strict,
                        "compute_process" if self.leased_load else None,
                    )
                    if r
                )
            ),
            "green_eligible": worker is None and color == "green",
            "green_reason": worker or cause,
            "worker_allowed": bool(allowed.workers),
            "reserved_allowed": bool(allowed.reserved),
            "owner": gpu.pin.owner if gpu.pin else None,
            "worker_eligible": worker is None,
            "reserved_eligible": reserved is None,
            "profile_eligible": profile is None,
            "strict_eligible": strict is None,
            "worker_reason": worker,
            "reserved_reason": reserved,
            "profile_reason": profile,
            "strict_reason": strict,
            "cooldown_remaining_s": remaining,
            "sample_age_s": age,
            "observed_at": wall - age if age is not None else None,
            "total_bytes": self.total or None,
            "target_bytes": self.target if self.total else None,
            "reserved_bytes": gpu.signal_bytes,
            "helper_context_bytes": self.context_bytes,
            "sm_active": self.sm_active,
            "sm_pct": self.sm_pct,
            "sm_target_pct": self.policy.sm_target,
            "mean_used_bytes": a.used if a else None,
            "mean_utilization_pct": a.utilization if a else None,
            "external_bytes": self.external_bytes if a else None,
            "external_pct": self.external_pct if a else None,
            "threshold_bytes": self.threshold if self.total else None,
            "threshold_pct": self.policy.sm_threshold,
        }
