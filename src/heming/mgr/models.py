"""Strongly typed domain models for ``heming-run-mgr``."""

from __future__ import annotations

import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from heming.mgr.config import DEFAULT_ROLE_PRIORITIES, IdleProfile, PinConfig

LifecycleState = Literal["active", "paused", "draining", "stopped"]
EffectiveState = Literal["active", "paused", "draining", "stopped"]
ResourceStatus = Literal["IDLE", "STANDBY", "LEASED", "EXTERNAL_BUSY", "FENCED"]
LeaseStatus = Literal["queued", "granted", "released", "expired", "cancelled"]
Quality = Literal["good", "degraded"]

ROLE_PRIORITY: dict[str, int] = dict(DEFAULT_ROLE_PRIORITIES)


def resolve_role_priority(
    role: str, priorities: Mapping[str, int] | None = None
) -> int:
    """Resolve the numeric scheduling priority for ``role``.

    Parameters
    ----------
    role
        Lease priority role name.
    priorities
        Optional configured role-to-priority mapping.

    Returns
    -------
    int
        Numeric priority (higher values dequeue first).
    """
    table = priorities if priorities is not None else ROLE_PRIORITY
    if role not in table:
        raise ValueError(f"Unknown lease role: {role!r}")
    return table[role]


def normalize_resource_id(resource_id: str) -> str:
    """Normalize a resource identifier for case-insensitive matching.

    Parameters
    ----------
    resource_id
        Raw resource identifier string.

    Returns
    -------
    str
        Stripped lowercase identifier key.
    """
    return resource_id.strip().lower()


@dataclass(frozen=True)
class ResourceProcess:
    """Single process observed using a managed resource.

    Attributes
    ----------
    pid
        Host PID observed by the resource backend.
    memory_bytes
        Memory used by this process in bytes.
    process_name
        Optional executable name reported by the backend.
    """

    pid: int
    memory_bytes: int = 0
    process_name: str = ""


@dataclass(frozen=True)
class ResourceTelemetry:
    """Live telemetry snapshot for one managed resource.

    Attributes
    ----------
    resource_id
        Canonical resource identifier.
    index
        Numeric slot or index reported by the backend.
    utilization_pct
        Utilization percentage (0..100), or ``None`` if unavailable.
    memory_used_bytes
        Total resource memory used in bytes.
    processes
        Active processes observed on this resource.
    probed_at
        Monotonic timestamp when the probe completed.
    memory_verified
        Whether the backend supplied a valid memory observation.
    memory_total_bytes
        Total resource memory capacity in bytes, or ``None`` when unavailable.
    """

    resource_id: str
    index: int
    utilization_pct: float | None = None
    memory_used_bytes: int = 0
    processes: tuple[ResourceProcess, ...] = ()
    probed_at: float = 0.0
    memory_verified: bool = True
    memory_total_bytes: int | None = None


@dataclass
class ResourceDeviceRecord:
    """In-memory state of a single plugin-managed resource.

    Attributes
    ----------
    resource_id
        Canonical resource identifier.
    index
        Numeric resource index.
    kind
        Resource kind label (for example ``"generic"`` or a plugin resource type).
    status
        Current state machine status of the resource.
    lease_id
        Active lease identifier if ``status == "LEASED"``.
    pending_lease_id
        Lease currently performing pre-grant verification on this resource.
    partial_holder_lease_id
        Single-head queued lease temporarily holding this resource as a partial allocation.
    holder
        Authenticated holder identity for the active lease.
    role
        Lease role for the active lease.
    fences
        Independent per-owner fence map ``{owner: reason}``.
    external_busy_until
        Unix epoch timestamp until which ``EXTERNAL_BUSY`` cooldown holds.
    pending_external_busy_until
        Deferred ``EXTERNAL_BUSY`` cooldown applied when an active lease ends.
    recovery_clean_count
        Consecutive clean telemetry scans observed after cooldown expiry.
    device_epoch
        Monotonic counter incremented on every ownership, fence, busy, or handoff change.
    pin
        Optional static role/owner pin restricting eligible callers.
    last_holder
        Last holder identity that leased this resource.
    last_quality
        Last recorded completion quality on this resource.
    utilization_pct
        Most recently observed utilization percentage.
    memory_used_bytes
        Most recently observed memory usage in bytes.
    process_count
        Most recently observed active process count.
    metadata
        Opaque plugin-supplied descriptive attributes.
    """

    resource_id: str
    index: int
    kind: str = "generic"
    status: ResourceStatus = "IDLE"
    lease_id: str | None = None
    pending_lease_id: str | None = None
    partial_holder_lease_id: str | None = None
    holder: str | None = None
    role: str | None = None
    fences: dict[str, str] = field(default_factory=dict)
    external_busy_until: float | None = None
    pending_external_busy_until: float | None = None
    recovery_clean_count: int = 0
    device_epoch: int = 0
    pin: PinConfig | None = None
    last_holder: str | None = None
    last_quality: Quality | None = None
    utilization_pct: float | None = None
    memory_used_bytes: int | None = None
    process_count: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def is_available_for_claim(self) -> bool:
        """Return whether this resource is unleased, unfenced, unreserved, and idle."""
        return (
            self.status in ("IDLE", "STANDBY")
            and self.lease_id is None
            and self.pending_lease_id is None
            and self.partial_holder_lease_id is None
            and not self.fences
        )

    def matches_pin(self, role: str, holder: str) -> bool:
        """Return whether ``(role, holder)`` satisfies this resource's static pin."""
        if self.pin is None:
            return True
        if self.pin.role is not None and self.pin.role != role:
            return False
        return not (self.pin.owner is not None and self.pin.owner != holder)

    def to_status_dict(self) -> dict[str, Any]:
        """Serialize resource status for ``GET /v1/status``."""
        return {
            "resource_id": self.resource_id,
            "index": self.index,
            "kind": self.kind,
            "status": self.status,
            "lease_id": self.lease_id,
            "holder": self.holder,
            "role": self.role,
            "fences": dict(self.fences),
            "external_busy_until": self.external_busy_until,
            "pins": (
                {"role": self.pin.role, "owner": self.pin.owner}
                if self.pin is not None
                else None
            ),
            "utilization_pct": self.utilization_pct,
            "memory_used_bytes": self.memory_used_bytes,
            "process_count": self.process_count,
            "metadata": dict(self.metadata),
        }

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize resource audit summary for ``GET /v1/audit``."""
        return {
            "resource_id": self.resource_id,
            "kind": self.kind,
            "status": self.status,
            "lease_active": self.lease_id is not None,
            "fences": dict(self.fences),
            "last_holder": self.last_holder,
            "last_quality": self.last_quality,
        }


@dataclass
class SlotRecord:
    """Countable named concurrency slot.

    Attributes
    ----------
    name
        Logical slot name.
    capacity
        Total non-negative slot capacity.
    allocations
        Mapping from ``lease_id`` to ``(holder, count)`` currently held.
    """

    name: str
    capacity: int
    allocations: dict[str, tuple[str, int]] = field(default_factory=dict)

    @property
    def in_use(self) -> int:
        """Return total units of this slot currently allocated."""
        return sum(count for _, count in self.allocations.values())

    @property
    def available(self) -> int:
        """Return remaining free units of this slot."""
        return max(0, self.capacity - self.in_use)

    @property
    def holders(self) -> list[str]:
        """Return holder identities currently occupying this slot."""
        return [holder for holder, _ in self.allocations.values()]

    def to_status_dict(self) -> dict[str, Any]:
        """Serialize slot state for ``GET /v1/status`` and ``GET /v1/slots``."""
        return {
            "capacity": self.capacity,
            "in_use": self.in_use,
            "holders": self.holders,
        }


@dataclass
class LeaseRecord:
    """In-memory record for a queued, active, or completed resource/slot lease.

    Attributes
    ----------
    lease_id
        Unique lease identifier.
    holder
        Authenticated caller identity (for example ``"agent-01"`` or ``"admin"``).
    role
        Configurable lease priority role (for example ``"agent"`` or ``"operator"``).
    priority
        Numeric priority derived from ``role``.
    resources_requested
        Number of backend-managed resources requested (``0`` for slot-only leases).
    requested_resource_ids
        Optional explicit ordered tuple of requested resource IDs.
    eligible_resource_ids
        Optional subset of eligible resource IDs specified by the caller.
    exclude_resource_ids
        Normalized lowercase resource IDs excluded by the caller.
    strict
        Whether strict admission/handoff was requested.
    idle_profile
        Pre-grant idle check profile (``"normal"`` or ``"strict"``).
    slots_requested
        Named countable slots requested (for example ``{"worker_slots": 1}``).
    status
        Current lifecycle status of this lease.
    resource_ids
        Granted resource identifiers (populated when ``status == "granted"``).
    partial_resource_ids
        Partially reserved resource IDs held only while at queue position 0.
    slots_held
        Slots currently reserved by this lease.
    enqueued_seq
        Monotonic sequence number for FIFO tie-breaking within a priority level.
    enqueued_at
        Unix epoch timestamp when the lease was created.
    granted_at
        Unix epoch timestamp when the lease was granted.
    last_heartbeat_at
        Monotonic timestamp of the most recent heartbeat or grant.
    ttl_s
        Optional hard TTL in seconds (used by bounded ``reserve``).
    expires_at
        Optional hard Unix epoch expiration timestamp (``granted_at + ttl_s``).
    heartbeat_expires_at
        Absolute expiry of a heartbeat-managed lease.
    deadline_mono
        Same-boot monotonic expiry for heartbeats or hard reservations.
    queue_expires_at
        Original acquisition wall-clock budget.
    queue_deadline_mono
        Original acquisition boot-relative budget.
    window_id
        Optional trusted worker authorization window identifier.
    control_epoch
        Optional control epoch active when the lease was created.
    authorized_until
        Optional absolute end of authorization.
    authorization_mono
        Optional monotonic end of authorization.
    intent_digest
        Identity of the authenticated acquisition, checked on replay.
    end_reason
        Why a pending request or authorized lease stopped.
    worker_started
        Whether a supervised worker has verified its first heartbeat.
    delivery
        Progress of the original claim reply, used to reconcile a lost response.
    recovery_hold
        Reason ownership cannot yet be safely transferred after recovery.
    released_at
        Unix epoch timestamp when the lease transitioned to a terminal state.
    quality
        Accumulated lease quality (``"good"`` or ``"degraded"``).
    contended
        Whether foreign mid-run contention was observed on this lease.
    note
        Optional caller-supplied description.
    host_pid
        Host-namespace PID of the lease holder process.
    host_start_ticks
        Kernel ``starttime`` ticks of ``host_pid``.
    boot_id
        Host kernel boot UUID captured at lease creation.
    pid_namespace
        Linux PID namespace inode string of ``host_pid``.
    nspids
        Namespace PID chain parsed from ``/proc/<host_pid>/status``.
    from_admin_socket
        Whether this lease was created over ``admin.sock``.
    env
        Optional environment variables exported to supervised child processes by
        the active ``ResourceBackendPlugin``.
    metadata
        Opaque plugin or caller metadata attached to the lease.
    ready_event
        Event signaled when the lease leaves ``"queued"``.
    """

    lease_id: str
    holder: str
    role: str
    priority: int
    resources_requested: int = 0
    requested_resource_ids: tuple[str, ...] | None = None
    eligible_resource_ids: tuple[str, ...] | None = None
    exclude_resource_ids: frozenset[str] = field(default_factory=frozenset)
    strict: bool = False
    idle_profile: IdleProfile = "normal"
    slots_requested: dict[str, int] = field(default_factory=dict)
    status: LeaseStatus = "queued"
    resource_ids: list[str] = field(default_factory=list)
    partial_resource_ids: list[str] = field(default_factory=list)
    slots_held: dict[str, int] = field(default_factory=dict)
    enqueued_seq: int = 0
    enqueued_at: float = 0.0
    granted_at: float | None = None
    last_heartbeat_at: float | None = None
    ttl_s: float | None = None
    expires_at: float | None = None
    heartbeat_expires_at: float | None = None
    deadline_mono: float | None = None
    queue_expires_at: float | None = None
    queue_deadline_mono: float | None = None
    window_id: str | None = None
    control_epoch: int | None = None
    authorized_until: float | None = None
    authorization_mono: float | None = None
    intent_digest: str | None = None
    end_reason: str | None = None
    worker_started: bool = False
    delivery: Literal["pending", "sending", "confirmed"] = "confirmed"
    recovery_hold: str | None = None
    released_at: float | None = None
    quality: Quality = "good"
    contended: bool = False
    note: str | None = None
    host_pid: int | None = None
    host_start_ticks: int | None = None
    boot_id: str | None = None
    pid_namespace: str | None = None
    nspids: tuple[int, ...] = ()
    from_admin_socket: bool = False
    env: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    ready_event: threading.Event = field(
        default_factory=threading.Event, repr=False, compare=False
    )

    def sort_key(self) -> tuple[int, int, str]:
        """Return priority-queue sort key ``(-priority, enqueued_seq, lease_id)``."""
        return (-self.priority, self.enqueued_seq, self.lease_id)

    def _bounds(self) -> dict[str, Any]:
        return {
            "queue_expires_at": self.queue_expires_at,
            "enqueued_at": self.enqueued_at,
            "authorized_until": self.authorized_until,
            "control_epoch": self.control_epoch,
            "window_id": self.window_id,
            "heartbeat_expires_at": self.heartbeat_expires_at,
            "granted_at": self.granted_at,
        }

    def to_grant_dict(self) -> dict[str, Any]:
        """Serialize granted lease payload for ``POST /v1/leases`` (HTTP 200)."""
        return {
            "lease_id": self.lease_id,
            "status": "granted",
            **self._bounds(),
            "resource_ids": list(self.resource_ids),
            "slots": dict(self.slots_held),
            "holder": self.holder,
            "role": self.role,
            "strict": self.strict,
            "quality": self.quality,
            "expires_at": self.expires_at,
            "env": dict(self.env),
            "metadata": dict(self.metadata),
        }

    def to_detail_dict(self, *, position: int | None = None) -> dict[str, Any]:
        """Serialize lease inspection payload for ``GET /v1/leases/{lease_id}``."""
        return {
            "lease_id": self.lease_id,
            "status": self.status,
            **self._bounds(),
            "resource_ids": list(self.resource_ids),
            "slots": dict(
                self.slots_held if self.status == "granted" else self.slots_requested
            ),
            "position": position,
            "end_reason": self.end_reason,
            "holder": self.holder,
            **({"recovery_hold": self.recovery_hold} if self.recovery_hold else {}),
            "role": self.role,
            "strict": self.strict,
            "quality": self.quality,
            "expires_at": self.expires_at,
            "env": dict(self.env),
            "metadata": dict(self.metadata),
        }

    def to_status_summary(self) -> dict[str, Any]:
        """Serialize active lease summary for ``GET /v1/status``."""
        return {
            "lease_id": self.lease_id,
            "status": self.status,
            "holder": self.holder,
            "role": self.role,
            "strict": self.strict,
            "resource_ids": list(self.resource_ids),
            "slots": dict(self.slots_held),
            "granted_at": self.granted_at,
            **({"recovery_hold": self.recovery_hold} if self.recovery_hold else {}),
            "expires_at": self.expires_at,
            "quality": self.quality,
            "note": self.note,
        }

    def to_queue_dict(self, position: int) -> dict[str, Any]:
        """Serialize waiting queue entry for ``GET /v1/queue``."""
        return {
            "lease_id": self.lease_id,
            "position": position,
            "holder": self.holder,
            "role": self.role,
            "strict": self.strict,
            "priority": self.priority,
            "resources_requested": self.resources_requested,
            "slots_requested": dict(self.slots_requested),
            "partial_resource_ids": list(self.partial_resource_ids),
            "enqueued_at": self.enqueued_at,
            "queue_expires_at": self.queue_expires_at,
            **({"recovery_hold": self.recovery_hold} if self.recovery_hold else {}),
            "note": self.note,
        }
