"""Generic resource fault retention and recovery policy across lease boundaries."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

type Color = Literal["green", "yellow", "red"]


class RecoveryPolicy(BaseModel):
    """Recovery probing cadence and confirmation threshold for degraded resources."""

    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    enabled: bool = True
    interval_seconds: float = Field(default=30.0, gt=0)
    successful_probes: int = Field(default=2, ge=1)


class HealthPolicy(BaseModel):
    """Operator-configured fault windows, cooldowns, and observation budgets."""

    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    fault_window_seconds: float = Field(default=600.0, gt=0)
    faults_to_red: int = Field(default=3, ge=1)
    fault_cooldown_seconds: float = Field(default=15.0, ge=0)
    scan_interval_seconds: float = Field(default=2.0, gt=0)
    probe_timeout_seconds: float = Field(default=5.0, gt=0)
    sample_max_age_seconds: float = Field(default=15.0, gt=0)
    clean_samples: int = Field(default=2, ge=1)
    max_residual_bytes: int = Field(default=64 * 1024 * 1024, ge=0)
    max_unattributed_utilization_pct: float = Field(default=5.0, ge=0, le=100)
    recovery: RecoveryPolicy = Field(default_factory=RecoveryPolicy)


class Incident(BaseModel):
    """One attributable resource fault event, deduplicated by key."""

    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    key: str
    reason: str
    at: float
    policy: str


class ResourceHealth(BaseModel):
    """Durable recovery obligations for one managed resource identifier.

    Notes
    -----
    All mutation is serialized by the scheduler owning the resource. Wall times
    survive restart. A timer can schedule a check but never certify recovery.
    """

    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    incidents: list[Incident] = Field(default_factory=list)
    blocked: str | None = None
    red: bool = False
    missing: int = Field(default=0, ge=0)
    successes: int = Field(default=0, ge=0)
    next_probe: float | None = None
    changed_at: float | None = None
    revision: str | None = None
    probing: bool = False

    def record(self, event: Incident, policy: HealthPolicy) -> bool:
        """Count an independent resource incident and start or extend a hold.

        Parameters
        ----------
        event
            Attributable incident record.
        policy
            Active health policy controlling thresholds and cooldowns.

        Returns
        -------
        bool
            Whether the event was new. Duplicate reports never renew timers.
        """
        if (
            self.blocked == event.reason
            and event.reason in {"resource_missing", "resource_unavailable"}
        ) or any(previous.key == event.key for previous in self.incidents):
            return False
        self.incidents = [
            old
            for old in self.incidents
            if old.at > event.at - policy.fault_window_seconds
        ]
        self.incidents.append(event)
        self.changed_at = event.at
        self.revision = event.policy
        if (
            self.blocked not in {"resource_missing", "resource_unavailable"}
            or event.reason == "resource_missing"
        ):
            self.blocked = event.reason
        self.red = (
            self.red
            or event.reason in {"resource_missing", "resource_unavailable"}
            or len(self.incidents) >= policy.faults_to_red
        )
        self.successes = 0
        self.next_probe = event.at + (
            policy.recovery.interval_seconds
            if self.red
            else policy.fault_cooldown_seconds
        )
        return True

    def due(self, now: float, policy: HealthPolicy) -> bool:
        """Indicate whether a recovery observation can start."""
        return bool(
            self.blocked
            and not self.probing
            and self.next_probe is not None
            and now >= self.next_probe
            and (policy.recovery.enabled or not self.red)
        )

    def checked(
        self,
        ok: bool,
        now: float,
        policy: HealthPolicy,
        revision: str,
    ) -> bool:
        """Record one completed recovery probe under current authority.

        Parameters
        ----------
        ok
            Whether the probe observed a healthy resource.
        now
            Current wall-clock timestamp.
        policy
            Active health policy.
        revision
            Policy revision string.

        Returns
        -------
        bool
            ``True`` only after the required consecutive confirmations.
        """
        if not self.blocked:
            return False
        self.probing = False
        self.successes = self.successes + 1 if ok else 0
        self.revision = revision
        required = (
            policy.recovery.successful_probes if self.red else policy.clean_samples
        )
        if self.successes < required:
            self.next_probe = now + (
                policy.recovery.interval_seconds
                if self.red
                else policy.scan_interval_seconds
            )
            return False
        self.blocked = None
        self.next_probe = None
        self.successes = self.missing = 0
        self.red = False
        self.changed_at = now
        return True

    def summary(self, policy: HealthPolicy, *, running: bool = False) -> dict[str, Any]:
        """Expose inspection evidence and the next required recovery action."""
        if running:
            action = "probe_running"
        elif not self.blocked:
            action = "observe"
        elif self.probing:
            action = "verify_interrupted_probe"
        elif self.red and not policy.recovery.enabled:
            action = "operator_verification"
        else:
            action = "probe"
        return {**self.model_dump(), "next_action": action}
