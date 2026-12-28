"""Lifecycle audit hook SPI (``heming.hooks``) for qualification, canary, gate, closeout."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

HookStage = Literal["qualification", "canary", "release_gate", "closeout"]

ALL_HOOK_STAGES: frozenset[HookStage] = frozenset(
    {"qualification", "canary", "release_gate", "closeout"}
)


@dataclass(frozen=True)
class AuditCheckSpec:
    """Stable semantic release-gate check specification contributed by a hook.

    Attributes
    ----------
    check_id
        Immutable dot-separated check identifier (for example ``"domain.preflight"``).
    guide
        Operational guide filename documenting this requirement.
    section
        Section heading inside ``guide`` owning this requirement.
    description
        Concise summary of the evidence required to satisfy this check.
    required
        Whether the release gate requires this check to be recorded.
    """

    check_id: str
    guide: str
    section: str
    description: str
    required: bool = True


@dataclass(frozen=True)
class AuditFinding:
    """Structured outcome emitted by one ``LifecycleAuditHook`` stage check.

    Attributes
    ----------
    hook_name
        Identifier of the hook emitting this finding.
    stage
        Lifecycle stage in which this check executed.
    check_id
        Stable identifier of the check performed.
    passed
        Whether the check succeeded.
    detail
        Concise human-readable summary of the outcome.
    data
        Non-secret structured telemetry or evidence fields.
    """

    hook_name: str
    stage: HookStage
    check_id: str
    passed: bool
    detail: str
    data: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this finding to a JSON-compatible dictionary."""
        return {
            "hook_name": self.hook_name,
            "stage": self.stage,
            "check_id": self.check_id,
            "passed": self.passed,
            "detail": self.detail,
            "data": dict(self.data),
        }


@runtime_checkable
class LifecycleAuditHook(Protocol):
    """SPI for domain-specific qualification, canary, release-gate, and closeout checks."""

    @property
    def name(self) -> str:
        """Return the unique audit hook identifier."""
        ...

    @property
    def stages(self) -> frozenset[HookStage]:
        """Return the set of lifecycle stages handled by this hook."""
        ...

    def release_gate_checks(self) -> Sequence[AuditCheckSpec]:
        """Return additional stable-ID release-gate check specifications."""
        ...

    def run_qualification(
        self,
        context: Mapping[str, Any],
    ) -> Sequence[AuditFinding]:
        """Execute host or runtime qualification checks."""
        ...

    def run_canary(
        self,
        context: Mapping[str, Any],
    ) -> Sequence[AuditFinding]:
        """Execute domain-specific canary preflight checks."""
        ...

    def run_release_gate(
        self,
        context: Mapping[str, Any],
    ) -> Sequence[AuditFinding]:
        """Execute release-gate verification checks."""
        ...

    def run_closeout(
        self,
        context: Mapping[str, Any],
    ) -> Sequence[AuditFinding]:
        """Execute post-run closeout and final audit checks."""
        ...


class BaseLifecycleAuditHook:
    """Convenience base class with empty default implementations for all stages.

    Parameters
    ----------
    name
        Unique audit hook identifier.
    stages
        Lifecycle stages handled by this hook.
    """

    def __init__(
        self,
        name: str,
        *,
        stages: frozenset[HookStage] = ALL_HOOK_STAGES,
    ) -> None:
        self._name = name
        self._stages = frozenset(stages)

    @property
    def name(self) -> str:
        """Return the unique audit hook identifier."""
        return self._name

    @property
    def stages(self) -> frozenset[HookStage]:
        """Return the lifecycle stages handled by this hook."""
        return self._stages

    def release_gate_checks(self) -> Sequence[AuditCheckSpec]:
        """Return no extra release-gate checks by default."""
        return ()

    def run_qualification(
        self,
        context: Mapping[str, Any],
    ) -> Sequence[AuditFinding]:
        """Return no qualification findings by default."""
        del context
        return ()

    def run_canary(
        self,
        context: Mapping[str, Any],
    ) -> Sequence[AuditFinding]:
        """Return no canary findings by default."""
        del context
        return ()

    def run_release_gate(
        self,
        context: Mapping[str, Any],
    ) -> Sequence[AuditFinding]:
        """Return no release-gate findings by default."""
        del context
        return ()

    def run_closeout(
        self,
        context: Mapping[str, Any],
    ) -> Sequence[AuditFinding]:
        """Return no closeout findings by default."""
        del context
        return ()
