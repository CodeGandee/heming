"""Shared GPU placement, admission policy, and private physical-grant invariants."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from .models import RESERVED_ROLE, reject_gpu_overrides

type Positive = Annotated[int, Field(strict=True, gt=0, le=2**31 - 1)]
type Role = str

_GPU_UUID_RE = re.compile(r"GPU-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")


class Restriction(Protocol):
    """Read-only eligibility pin shared by manifests and physical allocations."""

    @property
    def role(self) -> Role | None: ...

    @property
    def owner(self) -> str | None: ...


class GpuOrder(BaseModel):
    """Independent, complete preference lists for one physical GPU allocation.

    Attributes
    ----------
    version
        Contract version identifier.
    workers
        Canonical GPU UUIDs ordered for ordinary worker allocation.
    reserved
        Canonical GPU UUIDs ordered for high-priority reserved role allocation.
    reserved_exclusive
        Unordered GPU reservations kept outside ordinary worker access.
    """

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    version: Literal[1] = 1
    workers: list[str]
    reserved: list[str] = Field(default_factory=list)
    reserved_exclusive: list[str] = Field(default_factory=list)


def worker_permissions(
    members: Sequence[str], overrides: Mapping[str, bool]
) -> dict[str, bool]:
    """Resolve each logical worker's ordinary yellow-admission booking permission.

    Parameters
    ----------
    members
        Complete worker roster.
    overrides
        Explicit per-member boolean overrides.

    Returns
    -------
    dict of str to bool
        Total worker permission map.
    """
    if set(overrides).difference(members) or any(
        type(flag) is not bool for flag in overrides.values()
    ):
        raise ValueError("GPU allow_yellow requires known workers and boolean values")
    return {name: overrides.get(name, True) for name in members}


@dataclass(frozen=True)
class Placement:
    """Physical role pools after exclusions, independent of transient occupancy.

    Attributes
    ----------
    workers
        GPU UUIDs eligible for ordinary worker leases.
    reserved
        GPU UUIDs eligible for high-priority reserved leases.
    """

    workers: tuple[str, ...]
    reserved: tuple[str, ...]

    @property
    def width(self) -> int:
        """Return physical reserved-pool width."""
        return len(self.reserved)


def placement(
    devices: Sequence[str],
    excluded: Sequence[str],
    pins: Mapping[str, Restriction],
    *,
    physical: bool = True,
    order: GpuOrder | None = None,
    reserved_role: str = RESERVED_ROLE,
    worker_role: str = "agent",
) -> Placement:
    """Resolve shared and dedicated GPU eligibility, preserving manifest order.

    Parameters
    ----------
    devices
        Selected GPU UUIDs.
    excluded
        Explicitly excluded GPU UUIDs.
    pins
        Per-device owner and role restrictions.
    physical
        Require canonical physical UUIDs unless using a simulated provider.
    order
        Optional independent role preference orders covering permitted UUIDs.
    reserved_role
        High-priority reserved role identifier (defaults to ``"reserved"``).
    worker_role
        Ordinary worker role identifier (defaults to ``"agent"``).

    Returns
    -------
    Placement
        Worker visibility and distinct GPUs eligible for the reserved role.
    """
    allowed_roles = {None, reserved_role, worker_role, "worker"}
    for group in (devices, excluded):
        if len({u.lower() for u in group}) != len(group):
            raise ValueError("duplicate GPU UUID in selection")
        if physical and any(not _GPU_UUID_RE.fullmatch(u) for u in group):
            raise ValueError(
                "expected unique canonical physical GPU UUIDs; use --eligible-gpu, "
                "--worker-gpu, or --reserved-gpu"
            )
    active = [u for u in devices if u not in excluded]
    if set(pins).difference(active):
        raise ValueError("GPU pin outside selected pool or on excluded device")
    workers: list[str] = []
    reserved_list: list[str] = []
    for u in active:
        pin = pins.get(u)
        role, owner = (pin.role, pin.owner) if pin else (None, None)
        if role not in allowed_roles or (
            owner is not None and (not owner or not isinstance(owner, str))
        ):
            raise ValueError("invalid GPU pin")
        is_worker_role = role in (worker_role, "worker")
        if (role == reserved_role and owner not in (None, reserved_role)) or (
            is_worker_role and owner == reserved_role
        ):
            raise ValueError("incompatible GPU role and owner restrictions")
        if role != reserved_role and owner != reserved_role:
            workers.append(u)
        if not is_worker_role and owner in (None, reserved_role):
            reserved_list.append(u)
    if order is not None:
        for name, ranked, allowed in (
            ("workers", order.workers, workers),
            ("reserved", order.reserved, reserved_list),
        ):
            if len(ranked) != len(allowed) or set(ranked) != set(allowed):
                raise ValueError(f"GPU {name} order must cover the permitted set once")
        exclusive = set(order.reserved_exclusive)
        if (
            len(exclusive) != len(order.reserved_exclusive)
            or exclusive.difference(reserved_list)
            or exclusive.intersection(workers)
        ):
            raise ValueError(
                "reserved_exclusive must select distinct reserved-only GPUs"
            )
        return Placement(tuple(order.workers), tuple(order.reserved))
    return Placement(tuple(workers), tuple(reserved_list))


class ReservedPolicy(BaseModel):
    """Authored controls for private high-priority reserved execution."""

    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    max_pending_per_agent: Positive = 1
    execution_timeout_seconds: Positive = Field(default=600, le=86400)


class BudgetPolicy(BaseModel):
    """Optional lifetime budget for accepted reserved-role executions."""

    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    max_executions: Positive | None = None


_RETIRED: dict[str, str] = {
    "max_outstanding_official": "remove this global gate",
    "max_outstanding_per_agent": "run_policy.reserved.max_pending_per_agent",
    "max_official_admissions": "run_policy.budget.max_executions",
    "queue_timeout_seconds": "derived from cutoff and drain",
    "drain_seconds": "derived from cutoff and unfinished work",
    "max_workers": "select GPU UUIDs in the manifest",
    "reserved_width": "select GPU UUIDs in the manifest",
    "max_concurrent_executions": "select GPU UUIDs in the manifest",
    "gpu_scheduler": "use run_policy.reserved",
    **{
        k: "run_policy.reserved.execution_timeout_seconds"
        for k in (
            "execution_timeout_seconds",
            "job_timeout_seconds",
            "wall_timeout_s",
            "timeout_seconds",
            "execution_timeout_s",
            "job_timeout_s",
        )
    },
}


def reject_overrides(data: Mapping[str, Any], *, generated: bool = False) -> None:
    """Diagnose invalid fleet scheduling overrides before persisting state."""
    if not isinstance(data, Mapping):
        raise TypeError("expected a scheduling policy mapping")
    reject_gpu_overrides(data)
    for group in ("runtime_overrides", "profile_overrides"):
        overrides = data.get(group, [])
        if isinstance(overrides, list):
            for item in overrides:
                if isinstance(item, str):
                    path = item.partition("=")[0].strip().lstrip("+~").split(".")
                    reject_gpu_overrides(dict.fromkeys(path))
                    key = path[-1]
                    if key in _RETIRED or key in {
                        "eligible_uuids",
                        "max_pending_per_agent",
                        "max_executions",
                    }:
                        raise ValueError(
                            f"{group} cannot override {key}. "
                            "Use the manifest and run_policy.reserved"
                        )
    for key, hint in _RETIRED.items():
        if key in data and not (generated and key == "execution_timeout_seconds"):
            raise ValueError(f"{key} is retired. {hint}")
    if not generated:
        for key, source in (
            ("eligible_uuids", "manifest GPU selectors"),
            ("max_pending_per_agent", "run_policy.reserved"),
            ("max_executions", "run_policy.budget"),
        ):
            if key in data:
                raise ValueError(f"{key} must come from {source}")


def drain_offsets(count: int, width: int, timeout: int) -> tuple[int, int]:
    """Return the last grant and execution bounds relative to the original cutoff."""
    if (
        any(type(v) is not int for v in (count, width, timeout))
        or count < 0
        or width < 0
        or timeout <= 0
    ):
        raise ValueError("invalid scheduling bounds")
    if count == 0:
        return 0, 0
    if width <= 0:
        raise ValueError("reserved execution requires at least one eligible UUID")
    last = ((count + width - 1) // width) * timeout
    if count > 2**31 - 1 or last + timeout > 2**31 - 1:
        raise ValueError("pending count or scheduling horizon would overflow")
    return last, last + timeout


def resolve_schedule(
    run_id: str,
    roster: Sequence[str],
    devices: Sequence[str],
    excluded: Sequence[str],
    pins: Mapping[str, Restriction],
    policy: Mapping[str, Any],
    *,
    reserved_enabled: bool = True,
    order: GpuOrder | None = None,
    workers: Sequence[str] | None = None,
    worker_overrides: Mapping[str, bool] | None = None,
    reserved_role: str = RESERVED_ROLE,
) -> dict[str, Any]:
    """Produce a deterministic GPU schedule report for preview, preparation, and replay.

    Parameters
    ----------
    run_id
        Run identifier.
    roster
        Authorized participant identifiers.
    devices
        Selected GPU UUIDs.
    excluded
        Excluded GPU UUIDs.
    pins
        Per-device role/owner restrictions.
    policy
        Authored ``run_policy`` mapping.
    reserved_enabled
        Whether high-priority reserved pool scheduling is enabled.
    order
        Optional sealed preference order.
    workers
        Optional full worker roster (defaults to ``roster``).
    worker_overrides
        Optional explicit per-worker yellow-admission preferences.
    reserved_role
        High-priority reserved role identifier (defaults to ``"reserved"``).

    Returns
    -------
    dict of str to Any
        Immutable schedule fields, digest, and explanatory sources.
    """
    reject_overrides(policy)
    reserved_policy = ReservedPolicy.model_validate(policy.get("reserved", {}))
    budget = BudgetPolicy.model_validate(policy.get("budget", {}))
    pool = placement(devices, excluded, pins, order=order, reserved_role=reserved_role)
    permissions = worker_permissions(
        roster if workers is None else workers, worker_overrides or {}
    )
    if len(set(roster)) != len(roster) or (reserved_enabled and not roster):
        raise ValueError("invalid participant roster")
    if reserved_enabled and not pool.width:
        raise ValueError("reserved scheduling requires at least one eligible UUID")
    width = pool.width if reserved_enabled else 0
    maximum = (
        len(roster) * reserved_policy.max_pending_per_agent if reserved_enabled else 0
    )
    grant, end = drain_offsets(
        maximum, width, reserved_policy.execution_timeout_seconds
    )
    controls = {**reserved_policy.model_dump(), **budget.model_dump()}
    resolved = {
        "run_id": run_id,
        "participants": sorted(roster),
        "reserved_role": reserved_role,
        "worker_uuids": list(pool.workers),
        "worker_allow_yellow": permissions,
        "reserved_exclusive": sorted(order.reserved_exclusive) if order else [],
        "eligible_uuids": list(pool.reserved) if reserved_enabled else [],
        "pins": {u: {"role": p.role, "owner": p.owner} for u, p in pins.items()},
        "reserved_width": width,
        "max_pending": maximum,
        **controls,
        "worst_grant_offset_seconds": grant,
        "worst_execution_offset_seconds": end,
    }
    revision = hashlib.sha256(
        json.dumps(resolved, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    sources = {
        k: (f"run_policy.{group}.{k}" if k in policy.get(group, {}) else "default")
        for group, keys in (
            ("reserved", ReservedPolicy.model_fields),
            ("budget", BudgetPolicy.model_fields),
        )
        for k in keys
    }
    return {
        **resolved,
        "schedule_revision": revision,
        "worker_permission_sources": {
            name: "override"
            if worker_overrides and name in worker_overrides
            else "default"
            for name in permissions
        },
        "sources": sources,
        "cutoff_source": "original release deadline",
        "worker_wait": "remaining authorized window, --wait 0 for immediate acquisition",
        "availability": "current occupancy changes availability only",
    }


def validate_grant(
    authority: dict[str, Any],
    *,
    registration_id: str,
    run_id: str,
    operation_id: str,
    purpose: str,
    schedule_revision: str,
    reserved_width: int,
    execution_timeout_seconds: int,
) -> None:
    """Verify private attempt bounds against the registered schedule and membership."""

    def stamp(name: str) -> float:
        value = authority.get(name)
        if (
            isinstance(value, bool)
            or not isinstance(value, (float, int))
            or not math.isfinite(value)
            or value <= 0
        ):
            raise ValueError("invalid grant timestamp")
        return float(value)

    if (
        not isinstance(authority, dict)
        or authority.get("schedule_revision") != schedule_revision
        or not isinstance(operation_id, str)
        or not operation_id
    ):
        raise ValueError("unregistered grant authority")
    phase = authority.get("phase")
    c, b, e, a = map(
        stamp,
        ("cutoff_utc", "grant_before_utc", "execution_end_utc", "acquire_before_utc"),
    )
    if (
        a > b
        or b > e
        or (phase == "setup") != (purpose in ("admin-test", "interface-test"))
    ):
        raise ValueError("conflicting grant bounds or purpose")
    decision = authority.get("drain")
    if phase in ("setup", "authoring"):
        if (
            b != c
            or e != c + (execution_timeout_seconds if phase == "authoring" else 0)
            or decision is not None
        ):
            raise ValueError("invalid pre-cutoff grant")
        return
    if phase != "drain" or not isinstance(decision, dict):
        raise ValueError("missing drain authority")
    ids = decision.get("operation_ids")
    if (
        not isinstance(ids, list)
        or not all(isinstance(x, str) for x in ids)
        or len(set(ids)) != len(ids)
        or operation_id not in ids
    ):
        raise ValueError("operation outside frozen membership")
    grant, end = drain_offsets(len(ids), reserved_width, execution_timeout_seconds)
    required = {
        "registration_id": registration_id,
        "run_id": run_id,
        "schedule_revision": schedule_revision,
        "cutoff_utc": c,
        "unfinished_count": len(ids),
        "reserved_width": reserved_width,
        "execution_timeout_seconds": execution_timeout_seconds,
        "grant_before_utc": c + grant,
        "execution_end_utc": c + end,
    }
    if (
        b != c + grant
        or e != c + end
        or any(
            type(decision.get(k)) is bool or decision.get(k) != v
            for k, v in required.items()
        )
    ):
        raise ValueError("inconsistent drain decision")
