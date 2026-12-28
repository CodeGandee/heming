"""Physical GPU fault retention and recovery state across lease boundaries."""

from __future__ import annotations

from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

type Color = Literal["green", "yellow", "red"]


class RecoveryPolicyLike(Protocol):
    """Structural protocol for recovery cadence settings."""

    @property
    def enabled(self) -> bool: ...

    @property
    def interval_seconds(self) -> float: ...

    @property
    def successful_probes(self) -> int: ...


class HealthPolicyLike(Protocol):
    """Structural protocol for GPU health and observation settings."""

    @property
    def scan_interval_seconds(self) -> float: ...

    @property
    def sample_max_age_seconds(self) -> float: ...

    @property
    def probe_timeout_seconds(self) -> float: ...

    @property
    def signal_settle_seconds(self) -> float: ...

    @property
    def signal_poll_seconds(self) -> float: ...

    @property
    def max_residual_mib(self) -> int: ...

    @property
    def max_unattributed_utilization_pct(self) -> float: ...

    @property
    def suspect_utilization_pct(self) -> float: ...

    @property
    def clean_samples(self) -> int: ...

    @property
    def fault_window_seconds(self) -> float: ...

    @property
    def faults_to_red(self) -> int: ...

    @property
    def missing_confirmations(self) -> int: ...

    @property
    def fault_cooldown_seconds(self) -> float: ...

    @property
    def recovery(self) -> RecoveryPolicyLike: ...


class Incident(BaseModel):
    """One attributable physical GPU fault event, deduplicated by key."""

    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    key: str
    reason: str
    at: float
    policy: str


class DeviceHealth(BaseModel):
    """Durable recovery obligations for one physical GPU UUID.

    Notes
    -----
    All mutation is serialized by the scheduler owning the device. Wall times
    survive restart. A timer can schedule a check but never certify recovery.
    """

    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    incidents: list[Incident] = Field(default_factory=list)
    blocked: str | None = None
    red: bool = False
    missing: int = Field(default=0, ge=0)
    successes: int = Field(default=0, ge=0)
    next_probe: float | None = None
    clocks: dict[str, Any] | None = None
    clock_check: bool = False
    changed_at: float | None = None
    revision: str | None = None
    probing: bool = False

    def record(
        self,
        event: Incident,
        policy: HealthPolicyLike,
        *,
        clocks: dict[str, Any] | None = None,
    ) -> bool:
        """Count an independent device incident and start or extend a hold.

        Returns
        -------
        bool
            Whether the event was new. Duplicate reports never renew timers.
        """
        if (
            self.blocked == event.reason
            and event.reason in {"device_missing", "device_unavailable"}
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
            self.blocked not in {"device_missing", "device_unavailable"}
            or event.reason == "device_missing"
        ):
            self.blocked = event.reason
        if event.reason.startswith("clock_"):
            self.clock_check = True
            if clocks and clocks.get("mode") == "locked":
                self.clocks = dict(clocks)
        self.red = (
            self.red
            or event.reason in {"device_missing", "device_unavailable"}
            or len(self.incidents) >= policy.faults_to_red
        )
        self.successes = 0
        self.next_probe = event.at + (
            policy.recovery.interval_seconds
            if self.red
            else policy.fault_cooldown_seconds
        )
        return True

    def due(self, now: float, policy: HealthPolicyLike) -> bool:
        """Indicate whether a recovery observation can start."""
        return bool(
            self.blocked
            and not self.probing
            and (not self.clock_check or self.clocks is not None)
            and self.next_probe is not None
            and now >= self.next_probe
            and (policy.recovery.enabled or not (self.red or self.clock_check))
        )

    def checked(
        self,
        ok: bool,
        now: float,
        policy: HealthPolicyLike,
        revision: str,
        *,
        capability_failed: bool = False,
    ) -> bool:
        """Record one completed cause-specific probe under current authority.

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
        if not self.red and not ok and capability_failed and self.clock_check:
            self.record(
                Incident(
                    key=f"probe:{now}",
                    reason="clock_verification_failed",
                    at=now,
                    policy=revision,
                ),
                policy,
            )
        required = (
            policy.recovery.successful_probes if self.red else policy.clean_samples
        )
        if self.successes < required:
            self.next_probe = now + (
                policy.recovery.interval_seconds
                if self.red or self.clock_check
                else policy.scan_interval_seconds
            )
            return False
        self.blocked = None
        self.next_probe = None
        self.successes = self.missing = 0
        self.red = self.clock_check = False
        self.clocks = None
        self.changed_at = now
        return True

    def summary(
        self, policy: HealthPolicyLike, *, running: bool = False
    ) -> dict[str, Any]:
        """Expose private inspection evidence without clock helper details."""
        if running:
            action = "probe_running"
        elif not self.blocked:
            action = "observe"
        elif self.probing:
            action = "verify_interrupted_probe"
        elif (
            self.clock_check
            and not self.clocks
            or ((self.red or self.clock_check) and not policy.recovery.enabled)
        ):
            action = "operator_verification"
        else:
            action = "probe"
        return {**self.model_dump(exclude={"clocks"}), "next_action": action}
