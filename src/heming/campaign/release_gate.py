"""Explicit stable-ID campaign release gating with ``LifecycleAuditHook`` integration."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from heming.plugins import AuditFinding, PluginRegistry, get_registry

CheckStatus = Literal["passed", "failed", "not_applicable"]


class ReleaseGateError(ValueError):
    """Raised when a campaign release assessment fails gate validation."""


@dataclass(frozen=True)
class ChecklistItemSpec:
    """Stable semantic definition of one campaign release-gate requirement.

    Attributes
    ----------
    check_id : str
        Immutable dot-separated identifier (for example ``"transport.persistent_ssh"``).
    guide : str
        Basename of the operational guide documenting this requirement.
    section : str
        Heading title inside ``guide`` owning this requirement.
    description : str
        Concise summary of the evidence required to satisfy this check.
    required : bool, optional
        Whether this check must be present in every release assessment.
    """

    check_id: str
    guide: str
    section: str
    description: str
    required: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize this check specification to a JSON-compatible dictionary."""
        return {
            "check_id": self.check_id,
            "guide": self.guide,
            "section": self.section,
            "description": self.description,
            "required": self.required,
        }


CHECK_SPECS: tuple[ChecklistItemSpec, ...] = (
    ChecklistItemSpec(
        check_id="layout.fleet_workspace_roots",
        guide="agent-fleet-checklist.md",
        section="Directory layout",
        description="Fleet definition, agent workspaces, and shared Pixi manifest roots verified.",
    ),
    ChecklistItemSpec(
        check_id="sockets.tmp_hashed_manifest",
        guide="agent-fleet-checklist.md",
        section="Directory layout",
        description="Per-run sockets reside under <system-tmp>/socks/<hash>.sock (< 65B) and are mapped in run-manifest.json.",
    ),
    ChecklistItemSpec(
        check_id="runtime.shared_container_and_network",
        guide="agent-fleet-checklist.md",
        section="Runtime placement",
        description="Shared fleet container, runtime mode, OS account policy, and network mode verified.",
    ),
    ChecklistItemSpec(
        check_id="model.context_and_compaction",
        guide="agent-fleet-checklist.md",
        section="Model context and compaction",
        description="Model context window, max output tokens, and automatic compaction headroom verified.",
    ),
    ChecklistItemSpec(
        check_id="transport.persistent_ssh",
        guide="agent-fleet-checklist.md",
        section="Model endpoint transport",
        description="Model transport uses direct IP, cloud API, or persistent SSH forwarding (never Accept=yes) and passes concurrent burst.",
    ),
    ChecklistItemSpec(
        check_id="mounts.fleet_isolation",
        guide="agent-fleet-checklist.md",
        section="Container mounts",
        description="Fleet container mounts expose only this fleet's paths and single-file agent.sock; other fleets and host-only sockets are inaccessible.",
    ),
    ChecklistItemSpec(
        check_id="houmao.gateway_and_reminders",
        guide="agent-fleet-checklist.md",
        section="Houmao continue reminders",
        description="Houmao gateway access policy and continue reminder lifecycle verified.",
    ),
    ChecklistItemSpec(
        check_id="prompts.persona_and_task_placement",
        guide="agent-fleet-checklist.md",
        section="Task placement",
        description="Personas rendered into system prompts and task instructions placed in per-agent guidance.",
    ),
    ChecklistItemSpec(
        check_id="services.readiness_and_comms",
        guide="agent-fleet-checklist.md",
        section="Service readiness before a run",
        description="Per-run HTTP/UDS services, Git, run-local web search, Mail notifier, and collaboration channels pass health and access checks.",
    ),
    ChecklistItemSpec(
        check_id="git.branch_isolation",
        guide="agent-fleet-checklist.md",
        section="Git repositories",
        description="Per-agent clones, branch push permissions, and cross-fleet Git isolation verified.",
    ),
    ChecklistItemSpec(
        check_id="mgr.agent_isolation",
        guide="agent-fleet-checklist.md",
        section="Run manager isolation",
        description="Agent container installs heming-run-mgr, mounts only agent.sock with unique per-agent bearer-token config, and rejects admin mutations.",
    ),
    ChecklistItemSpec(
        check_id="env.pixi_ready",
        guide="agent-fleet-checklist.md",
        section="Pixi environments",
        description="Bound Pixi projects and default environments resolve cleanly for workers.",
    ),
    ChecklistItemSpec(
        check_id="instructions.agent_tools_doc",
        guide="agent-fleet-checklist.md",
        section="Per-agent tool instructions",
        description="Each agent's workspace guidance documents heming-run-mgr, Pixi discovery, and collaboration commands.",
    ),
    ChecklistItemSpec(
        check_id="canary.preflight_acceptance",
        guide="agent-fleet-checklist.md",
        section="Service readiness before a run",
        description="1-worker throwaway canary built from RunManifest verified UDS isolation, slot supervision, durable storage, and clean teardown.",
    ),
)

CHECK_REGISTRY: dict[str, ChecklistItemSpec] = {
    spec.check_id: spec for spec in CHECK_SPECS
}
REQUIRED_CHECK_IDS: frozenset[str] = frozenset(
    spec.check_id for spec in CHECK_SPECS if spec.required
)


def effective_check_registry(
    registry: PluginRegistry | None = None,
) -> dict[str, ChecklistItemSpec]:
    """Return core release-gate specs merged with ``LifecycleAuditHook`` check specs."""
    active = registry or get_registry()
    merged = dict(CHECK_REGISTRY)
    for spec in active.release_gate_checks():
        merged[spec.check_id] = ChecklistItemSpec(
            check_id=spec.check_id,
            guide=spec.guide,
            section=spec.section,
            description=spec.description,
            required=spec.required,
        )
    return merged


@dataclass(frozen=True)
class CheckRecord:
    """Recorded evidence for one release-gate check ID."""

    check_id: str
    status: CheckStatus
    evidence: tuple[str, ...]
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this check record to a JSON-compatible dictionary."""
        out: dict[str, Any] = {
            "id": self.check_id,
            "status": self.status,
            "evidence": list(self.evidence),
        }
        if self.reason is not None:
            out["reason"] = self.reason
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CheckRecord:
        """Parse a :class:`CheckRecord` from JSON data."""
        raw_id = data.get("id") or data.get("check_id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise ReleaseGateError("Checklist record is missing a non-empty 'id'")
        raw_status = str(data.get("status", ""))
        if raw_status not in {"passed", "failed", "not_applicable"}:
            raise ReleaseGateError(
                f"Invalid status {raw_status!r} for check {raw_id!r}"
            )
        raw_evidence = data.get("evidence", ())
        if isinstance(raw_evidence, str):
            evidence: tuple[str, ...] = (raw_evidence,) if raw_evidence.strip() else ()
        elif isinstance(raw_evidence, Sequence):
            evidence = tuple(
                str(item).strip()
                for item in raw_evidence
                if isinstance(item, str) and item.strip()
            )
        else:
            evidence = ()
        raw_reason = data.get("reason")
        reason = (
            str(raw_reason).strip()
            if isinstance(raw_reason, str) and raw_reason.strip()
            else None
        )
        return cls(
            check_id=raw_id.strip(),
            status=raw_status,  # type: ignore[arg-type]
            evidence=evidence,
            reason=reason,
        )


@dataclass(frozen=True)
class ReleaseGateReport:
    """Structured result of evaluating a campaign release assessment."""

    passed: bool
    errors: tuple[str, ...]
    observed_ids: tuple[str, ...]
    missing_ids: tuple[str, ...]
    unknown_ids: tuple[str, ...]
    hook_findings: tuple[AuditFinding, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this report to a JSON-compatible dictionary."""
        return {
            "passed": self.passed,
            "errors": list(self.errors),
            "observed_ids": list(self.observed_ids),
            "missing_ids": list(self.missing_ids),
            "unknown_ids": list(self.unknown_ids),
            "hook_findings": [finding.to_dict() for finding in self.hook_findings],
        }


def verify_registry_guides(
    guides_dir: Path, *, registry: PluginRegistry | None = None
) -> tuple[str, ...]:
    """Verify every guide file and section referenced by the check registry exists."""
    errors: list[str] = []
    cache: dict[str, set[str]] = {}
    for spec in effective_check_registry(registry).values():
        if spec.guide not in cache:
            guide_path = guides_dir / spec.guide
            if not guide_path.is_file():
                cache[spec.guide] = set()
                errors.append(f"Missing guide file for {spec.check_id}: {guide_path}")
                continue
            headings = {
                line.lstrip("#").strip()
                for line in guide_path.read_text(encoding="utf-8").splitlines()
                if line.startswith("#")
            }
            cache[spec.guide] = headings
        if cache[spec.guide] and spec.section not in cache[spec.guide]:
            errors.append(
                f"Missing section {spec.section!r} in {spec.guide} for {spec.check_id}"
            )
    return tuple(errors)


def evaluate_release_gate(
    *,
    gate: Mapping[str, Any],
    checks: Sequence[CheckRecord | Mapping[str, Any]],
    expected_run_id: str,
    expected_container_id: str,
    expected_container_started_at: str,
    expected_roster: Sequence[str],
    checklist_bytes: bytes | None = None,
    current_native_bindings: Mapping[str, Mapping[str, Any]] | None = None,
    guides_dir: Path | None = None,
    registry: PluginRegistry | None = None,
    hook_context: Mapping[str, Any] | None = None,
) -> ReleaseGateReport:
    """Validate a campaign release assessment against core and plugin check specs.

    Parameters
    ----------
    gate
        Contents of ``release.json``.
    checks
        Check records from ``checklist.json``.
    expected_run_id
        Expected run identifier.
    expected_container_id
        Expected container ID of the run container.
    expected_container_started_at
        Expected container start timestamp.
    expected_roster
        Ordered agent identifiers enrolled in this run.
    checklist_bytes
        Optional raw bytes of ``checklist.json`` verified against ``checklist_sha256``.
    current_native_bindings
        Optional live ``agent_id -> {"generation", "native_session_id"}`` map.
    guides_dir
        Optional guides directory verified for referenced files and headings.
    registry
        Optional plugin registry override.
    hook_context
        Optional extra context forwarded to ``LifecycleAuditHook.run_release_gate``.

    Returns
    -------
    ReleaseGateReport
        Detailed validation outcome including plugin hook findings.
    """
    active_registry = registry or get_registry()
    check_registry = effective_check_registry(active_registry)
    required_ids = frozenset(
        cid for cid, spec in check_registry.items() if spec.required
    )
    errors: list[str] = []

    if gate.get("passed") is not True:
        errors.append("release.json 'passed' is not True")
    if gate.get("run_id") != expected_run_id:
        errors.append(
            f"run_id mismatch: expected {expected_run_id!r}, got {gate.get('run_id')!r}"
        )
    if gate.get("container_id") != expected_container_id:
        errors.append("container_id mismatch")
    if gate.get("container_started_at") != expected_container_started_at:
        errors.append("container_started_at mismatch")
    if list(gate.get("roster") or ()) != list(expected_roster):
        errors.append("roster mismatch")

    if checklist_bytes is not None:
        actual_sha = hashlib.sha256(checklist_bytes).hexdigest()
        if gate.get("checklist_sha256") != actual_sha:
            errors.append("checklist_sha256 does not match checklist.json bytes")

    parsed_records: list[CheckRecord] = []
    for raw_item in checks:
        try:
            record = (
                raw_item
                if isinstance(raw_item, CheckRecord)
                else CheckRecord.from_dict(raw_item)
            )
            parsed_records.append(record)
        except ReleaseGateError as exc:
            errors.append(str(exc))

    observed_ids = tuple(rec.check_id for rec in parsed_records)
    seen: set[str] = set()
    duplicates: list[str] = []
    for cid in observed_ids:
        if cid in seen:
            duplicates.append(cid)
        seen.add(cid)
    if duplicates:
        errors.append(f"Duplicate check IDs: {', '.join(sorted(set(duplicates)))}")

    missing_ids = tuple(sorted(required_ids - seen))
    unknown_ids = tuple(sorted(seen - set(check_registry)))
    if missing_ids:
        errors.append(f"Missing required check IDs: {', '.join(missing_ids)}")
    if unknown_ids:
        errors.append(
            f"Unknown check IDs not in CHECK_REGISTRY: {', '.join(unknown_ids)}"
        )

    for rec in parsed_records:
        if rec.status == "failed":
            errors.append(f"Check {rec.check_id!r} failed")
        if not rec.evidence:
            errors.append(f"Check {rec.check_id!r} is missing evidence")
        if rec.status == "not_applicable" and not rec.reason:
            errors.append(f"Check {rec.check_id!r} is not_applicable without a reason")
        if rec.check_id == "canary.preflight_acceptance" and rec.status != "passed":
            errors.append(
                "Check 'canary.preflight_acceptance' must have status 'passed' before kickoff"
            )

    if current_native_bindings is not None:
        recorded_bindings = gate.get("native_bindings")
        if not isinstance(recorded_bindings, Mapping):
            errors.append("release.json is missing 'native_bindings'")
        else:
            for agent_id in expected_roster:
                live = current_native_bindings.get(agent_id)
                recorded = recorded_bindings.get(agent_id)
                if not isinstance(live, Mapping) or not isinstance(recorded, Mapping):
                    errors.append(f"Missing native binding for {agent_id!r}")
                    continue
                if recorded.get("generation") != live.get("generation") or recorded.get(
                    "native_session_id"
                ) != live.get("native_session_id"):
                    errors.append(
                        f"Qualified native generation changed after release for {agent_id!r}"
                    )

    if guides_dir is not None:
        errors.extend(verify_registry_guides(guides_dir, registry=active_registry))

    findings = tuple(
        active_registry.run_audit_hooks(
            "release_gate",
            {
                "run_id": expected_run_id,
                "roster": list(expected_roster),
                "gate": dict(gate),
                "checks": [rec.to_dict() for rec in parsed_records],
                **(dict(hook_context) if hook_context else {}),
            },
        )
    )
    for finding in findings:
        if not finding.passed:
            errors.append(
                f"Audit hook {finding.hook_name!r} check {finding.check_id!r} failed: {finding.detail}"
            )

    return ReleaseGateReport(
        passed=len(errors) == 0,
        errors=tuple(errors),
        observed_ids=observed_ids,
        missing_ids=missing_ids,
        unknown_ids=unknown_ids,
        hook_findings=findings,
    )


def validate_release_assessment_dir(
    assessment_dir: Path,
    *,
    expected_run_id: str,
    expected_container_id: str,
    expected_container_started_at: str,
    expected_roster: Sequence[str],
    current_native_bindings: Mapping[str, Mapping[str, Any]] | None = None,
    guides_dir: Path | None = None,
    registry: PluginRegistry | None = None,
) -> ReleaseGateReport:
    """Load ``release.json`` and ``checklist.json`` from ``assessment_dir`` and validate them."""
    release_path = assessment_dir / "release.json"
    checklist_path = assessment_dir / "checklist.json"
    try:
        gate = json.loads(release_path.read_text(encoding="utf-8"))
        checklist_bytes = checklist_path.read_bytes()
        checklist = json.loads(checklist_bytes.decode("utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReleaseGateError(
            f"Could not read release assessment files in {assessment_dir}: {exc}"
        ) from exc
    if not isinstance(gate, Mapping) or not isinstance(checklist, Mapping):
        raise ReleaseGateError("release.json and checklist.json must be JSON objects")
    raw_checks = checklist.get("checks")
    if not isinstance(raw_checks, list):
        raise ReleaseGateError("checklist.json must contain a 'checks' list")

    return evaluate_release_gate(
        gate=gate,
        checks=raw_checks,
        expected_run_id=expected_run_id,
        expected_container_id=expected_container_id,
        expected_container_started_at=expected_container_started_at,
        expected_roster=expected_roster,
        checklist_bytes=checklist_bytes,
        current_native_bindings=current_native_bindings,
        guides_dir=guides_dir,
        registry=registry,
    )
