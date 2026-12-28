"""GPU-specific models, host override guards, and durable row codecs."""

from __future__ import annotations

import re
import threading
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field, fields
from types import MappingProxyType
from typing import Any, Literal

from heming.mgr.config import ConfigError, IdleProfile, PinConfig
from heming.mgr.models import (
    EffectiveState,
    LeaseStatus,
    LifecycleState,
    Quality,
    SlotRecord,
    resolve_role_priority,
)
from heming.plugins import DEFAULT_ROLE_PRIORITIES

SignalMode = Literal["vram", "vram_and_sm_pulse"]
GpuStatus = Literal["IDLE", "STANDBY", "LEASED", "EXTERNAL_BUSY", "FENCED"]
ContentionPolicy = Literal["ignore", "wait_idle", "wait_and_retry", "find_another_gpu"]

RESERVED_ROLE = "reserved"
RESERVED_SLOT_NAME = "reserved_slots"
WORKAROUND_OWNER = "watchdog-workaround"

DEFAULT_GPU_ROLE_PRIORITIES: Mapping[str, int] = MappingProxyType(
    {
        **DEFAULT_ROLE_PRIORITIES,
        RESERVED_ROLE: 90,
    }
)

_HOST_GPU_FIELDS: tuple[str, ...] = (
    "standby_gpus",
    "signal_vram_mib",
    "signal_mode",
    "external_busy_cooldown_s",
    "gpu_reservation",
    "gpu_busyness",
    "gpu_health",
)

type ResourceRows = dict[str, dict[str, dict[str, Any]]]


class HostGpuOverride(ConfigError):
    """Raised when a host-only GPU policy setting appears in run-level input."""


def reject_gpu_overrides(data: Mapping[str, Any]) -> None:
    """Reject duplicate per-run GPU controls before preparing a registered allocation.

    Parameters
    ----------
    data
        A fleet, manager, or placement policy mapping.

    Raises
    ------
    HostGpuOverride
        If any host-only GPU policy key is present in ``data``.
    """
    for key in _HOST_GPU_FIELDS:
        if key in data:
            raise HostGpuOverride(
                f"{key} is host-only. Configure heming-host-mgr serve --gpu-policy "
                "and regenerate the run materials"
            )


def normalize_uuid(uuid: str) -> str:
    """Normalize a GPU UUID string for case-insensitive matching.

    Parameters
    ----------
    uuid
        Raw GPU UUID string.

    Returns
    -------
    str
        Stripped lowercase GPU UUID key.
    """
    return uuid.strip().lower()


@dataclass(frozen=True)
class PinSpec:
    """Static role or owner restriction applied to one physical GPU UUID.

    Attributes
    ----------
    role
        Optional required lease priority role (for example ``"agent"`` or
        ``"reserved"``).
    owner
        Optional required holder identity.
    """

    role: str | None = None
    owner: str | None = None


@dataclass(frozen=True)
class GpuProcess:
    """Single compute process observed on a physical GPU.

    Attributes
    ----------
    pid
        Host PID reported by ``nvidia-smi``.
    memory_mib
        GPU memory used by this process in MiB.
    process_name
        Optional executable name reported by telemetry.
    """

    pid: int
    memory_mib: int
    process_name: str = ""


@dataclass(frozen=True)
class GpuTelemetry:
    """Live telemetry snapshot for one physical GPU.

    Attributes
    ----------
    uuid
        Canonical physical GPU UUID (for example ``GPU-...``).
    index
        Physical GPU index reported by ``nvidia-smi``.
    utilization_pct
        GPU utilization percentage, or ``None`` if ``nvidia-smi`` reported ``[N/A]``.
    memory_used_mib
        Total framebuffer memory used in MiB.
    processes
        Active compute processes observed on this GPU.
    probed_at
        Monotonic timestamp when the probe completed.
    memory_verified
        Whether the driver supplied a valid memory observation.
    memory_total_mib
        Reported physical memory in MiB, or ``None`` when unavailable.
    """

    uuid: str
    index: int
    utilization_pct: int | None
    memory_used_mib: int
    processes: tuple[GpuProcess, ...] = ()
    probed_at: float = 0.0
    memory_verified: bool = True
    memory_total_mib: int | None = None


@dataclass
class GpuDeviceRecord:
    """In-memory state of a single managed physical GPU.

    Attributes
    ----------
    uuid
        Canonical physical GPU UUID.
    index
        Physical GPU index.
    status
        Current state machine status of the GPU.
    lease_id
        Active lease identifier if ``status == "LEASED"``.
    pending_lease_id
        Lease currently performing unlocked pre-grant verification/handoff.
    partial_holder_lease_id
        Single-head queued lease temporarily holding this GPU as a partial allocation.
    holder
        Authenticated holder identity for the active lease.
    role
        Lease role for the active lease.
    fences
        Independent per-owner fence map ``{owner: reason}``.
    external_busy_until
        Unix epoch timestamp until which ``EXTERNAL_BUSY`` cooldown holds.
    pending_external_busy_until
        Deferred ``EXTERNAL_BUSY`` cooldown applied immediately when an active lease ends.
    recovery_clean_count
        Consecutive clean telemetry scans observed after cooldown expiry.
    signal_bytes
        Active standby VRAM allocation size in bytes (``0`` if none).
    device_epoch
        Monotonic counter incremented on every ownership, fence, busy, or handoff change.
    pin
        Optional static role/owner pin restricting eligible callers.
    last_holder
        Last holder identity that leased this GPU.
    last_quality
        Last recorded completion quality on this GPU.
    utilization_pct
        Most recently observed utilization percentage.
    memory_used_mib
        Most recently observed framebuffer memory usage in MiB.
    process_count
        Most recently observed compute process count.
    signal_process_count
        Verified standby workers among the observed compute processes.
    lease_evidence
        Host-only lease baseline and exit proof for the last physical grant.
    """

    uuid: str
    index: int
    status: GpuStatus = "IDLE"
    lease_id: str | None = None
    pending_lease_id: str | None = None
    partial_holder_lease_id: str | None = None
    holder: str | None = None
    role: str | None = None
    fences: dict[str, str] = field(default_factory=dict)
    external_busy_until: float | None = None
    pending_external_busy_until: float | None = None
    recovery_clean_count: int = 0
    signal_bytes: int = 0
    device_epoch: int = 0
    pin: PinConfig | None = None
    last_holder: str | None = None
    last_quality: Quality | None = None
    utilization_pct: int | None = None
    memory_used_mib: int | None = None
    process_count: int = 0
    signal_process_count: int = 0
    lease_evidence: dict[str, Any] = field(default_factory=dict)

    def is_available_for_claim(self) -> bool:
        """Return whether this GPU is unleased, unfenced, unreserved, and not busy."""
        return (
            self.status in ("IDLE", "STANDBY")
            and self.lease_id is None
            and self.pending_lease_id is None
            and self.partial_holder_lease_id is None
            and not self.fences
        )

    def matches_pin(
        self, role: str, holder: str, *, reserved_role: str = RESERVED_ROLE
    ) -> bool:
        """Return whether ``(role, holder)`` satisfies this GPU's static pin."""
        if self.pin is None:
            return True
        if self.pin.owner == reserved_role and role != reserved_role:
            return False
        if self.pin.role is not None and self.pin.role != role:
            return False
        return not (self.pin.owner is not None and self.pin.owner != holder)

    def to_status_dict(self) -> dict[str, Any]:
        """Serialize GPU status for ``GET /v1/status`` (no foreign PIDs or usernames)."""
        return {
            "uuid": self.uuid,
            "index": self.index,
            "status": self.status,
            "lease_id": self.lease_id,
            "holder": self.holder,
            "role": self.role,
            "fences": dict(self.fences),
            "external_busy_until": self.external_busy_until,
            "signal_bytes": self.signal_bytes,
            "pins": (
                {"role": self.pin.role, "owner": self.pin.owner}
                if self.pin is not None
                else None
            ),
            "utilization_pct": self.utilization_pct,
            "memory_used_mib": self.memory_used_mib,
            "process_count": self.process_count,
        }

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize GPU audit summary for ``GET /v1/audit``."""
        return {
            "gpu_uuid": self.uuid,
            "status": self.status,
            "lease_active": self.lease_id is not None,
            "fences": dict(self.fences),
            "last_holder": self.last_holder,
            "last_quality": self.last_quality,
        }


@dataclass
class GpuLeaseRecord:
    """In-memory record for a queued, active, or completed physical GPU lease."""

    lease_id: str
    holder: str
    role: str
    priority: int
    gpus_requested: int
    requested_gpu_uuids: tuple[str, ...] | None = None
    eligible_uuids: tuple[str, ...] | None = None
    exclude_uuids: frozenset[str] = field(default_factory=frozenset)
    profile: bool = False
    allow_yellow: bool = False
    grant_health: dict[str, str] = field(default_factory=dict)
    expected_hardware: tuple[str, str | None] | None = None
    clean_vram: bool = False
    idle_profile: IdleProfile = "normal"
    slots_requested: dict[str, int] = field(default_factory=dict)
    status: LeaseStatus = "queued"
    gpu_uuids: list[str] = field(default_factory=list)
    gpu_indices: list[int] = field(default_factory=list)
    partial_gpu_uuids: list[str] = field(default_factory=list)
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
    worker_scope: dict[str, Any] | None = field(default=None, repr=False)
    pending_worker_cleanup: tuple[str, ...] | None = None
    reserved_return: Literal["repair_verified", "repaired", "returned"] | None = None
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
            "gpu_uuids": list(self.gpu_uuids),
            "gpu_indices": list(self.gpu_indices),
            "slots": dict(self.slots_held),
            "holder": self.holder,
            "role": self.role,
            "profile": self.profile,
            "allow_yellow": self.allow_yellow,
            "grant_health": dict(self.grant_health),
            "quality": self.quality,
            "expires_at": self.expires_at,
        }

    def to_detail_dict(self, *, position: int | None = None) -> dict[str, Any]:
        """Serialize lease inspection payload for ``GET /v1/leases/{lease_id}``."""
        return {
            "lease_id": self.lease_id,
            "status": self.status,
            **self._bounds(),
            "gpu_uuids": list(self.gpu_uuids),
            "gpu_indices": list(self.gpu_indices),
            "slots": dict(
                self.slots_held if self.status == "granted" else self.slots_requested
            ),
            "position": position,
            "end_reason": self.end_reason,
            "holder": self.holder,
            **({"recovery_hold": self.recovery_hold} if self.recovery_hold else {}),
            "role": self.role,
            "profile": self.profile,
            "allow_yellow": self.allow_yellow,
            "grant_health": dict(self.grant_health),
            "quality": self.quality,
            "expires_at": self.expires_at,
        }

    def to_status_summary(self) -> dict[str, Any]:
        """Serialize active lease summary for ``GET /v1/status``."""
        return {
            "lease_id": self.lease_id,
            "status": self.status,
            "holder": self.holder,
            "role": self.role,
            "profile": self.profile,
            "gpu_uuids": list(self.gpu_uuids),
            "gpu_indices": list(self.gpu_indices),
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
            "profile": self.profile,
            "priority": self.priority,
            "gpus_requested": self.gpus_requested,
            "slots_requested": dict(self.slots_requested),
            "partial_gpu_uuids": list(self.partial_gpu_uuids),
            "enqueued_at": self.enqueued_at,
            "queue_expires_at": self.queue_expires_at,
            **({"recovery_hold": self.recovery_hold} if self.recovery_hold else {}),
            "note": self.note,
        }


@dataclass(frozen=True)
class GpuClaimRequest:
    """Validated parameters for creating a physical GPU lease."""

    holder: str
    role: str = "agent"
    gpus: int = 0
    gpu_ids: list[int | str] | None = None
    eligible_uuids: list[str] | None = None
    exclude_uuids: list[int | str] | None = None
    profile: bool = False
    allow_yellow: bool = False
    expected_hardware: tuple[str, str | None] | None = None
    clean_vram: bool = False
    idle_profile: IdleProfile = "normal"
    slots: dict[str, int] | None = None
    wait_s: float | None = None
    queue_timeout_s: float | None = None
    nonblock: bool = False
    ttl_s: float | None = None
    note: str | None = None
    pid: int | None = None
    start_ticks: int | None = None
    boot_id: str | None = None
    peer_host_pid: int | None = None
    from_admin_socket: bool = False
    stable_id: str | None = None
    window_id: str | None = None
    control_epoch: int | None = None
    authorized_until: float | None = None
    intent_digest: str | None = None
    track_delivery: bool = True
    worker_scope: dict[str, Any] | None = None


def gpu_lease_row(lease: GpuLeaseRecord) -> dict[str, Any]:
    """Copy a GPU lease's durable fields without its process-local event."""
    row: dict[str, Any] = {}
    for field_info in fields(lease):
        if field_info.name in ("ready_event", "worker_scope", "pending_worker_cleanup"):
            continue
        value = getattr(lease, field_info.name)
        if isinstance(value, (tuple, list)):
            value = list(value)
        elif isinstance(value, frozenset):
            value = sorted(value)
        elif isinstance(value, dict):
            value = dict(value)
        row[field_info.name] = value
    if lease.worker_scope is not None or lease.pending_worker_cleanup is not None:
        row["worker_expiry_v1"] = {
            "scope": deepcopy(lease.worker_scope),
            "pending": list(lease.pending_worker_cleanup)
            if lease.pending_worker_cleanup is not None
            else None,
        }
    return row


def validate_worker_scope(
    lease: GpuLeaseRecord, pool: tuple[str, str, int] | None
) -> None:
    """Match private worker evidence to the original physical allocation."""
    scope = lease.worker_scope
    if scope is None:
        return
    attachment = scope.get("attachment")
    if (
        not isinstance(attachment, dict)
        or attachment.get("version") != "v1"
        or any(
            type(attachment.get(name)) is not int or attachment[name] < 1
            for name in ("generation", "init_pid", "start_ticks")
        )
        or any(
            not isinstance(attachment.get(name), str) or not attachment[name]
            for name in ("container_id", "namespace", "started_at", "cgroup")
        )
        or not re.fullmatch(r"[a-f0-9]{64}", attachment["container_id"])
    ):
        raise ValueError("invalid worker scope")
    container = "docker:" + attachment["container_id"]
    namespace, _, hint = (lease.pid_namespace or "").partition("@")
    if (
        pool is None
        or lease.role != "agent"
        or scope.keys()
        != {"registration", "allocation_id", "allocation_generation", "attachment"}
        or (
            scope.get("registration"),
            scope.get("allocation_id"),
            scope.get("allocation_generation"),
        )
        != pool
        or type(scope.get("allocation_generation")) is not int
        or not lease.boot_id
        or lease.boot_id == "unknown-boot"
        or attachment.get("boot_id") != lease.boot_id
        or (hint and hint != container)
        or (namespace.startswith("docker:") and namespace != container)
        or attachment["namespace"] not in (namespace, hint)
        or not lease.host_pid
        or not lease.host_start_ticks
        or not lease.nspids
        or lease.nspids[0] != lease.host_pid
    ):
        raise ValueError("invalid worker scope")


def gpu_row(gpu: GpuDeviceRecord) -> dict[str, Any]:
    """Serialize durable GPU ownership and cooldown fields."""
    return {
        "uuid": gpu.uuid,
        "index": gpu.index,
        "status": "IDLE" if gpu.status == "STANDBY" else gpu.status,
        "lease_id": gpu.lease_id,
        "pending_lease_id": gpu.pending_lease_id,
        "partial_holder_lease_id": gpu.partial_holder_lease_id,
        "holder": gpu.holder,
        "role": gpu.role,
        "fences": dict(gpu.fences),
        "external_busy_until": gpu.external_busy_until,
        "pending_external_busy_until": gpu.pending_external_busy_until,
        "device_epoch": gpu.device_epoch,
        "last_holder": gpu.last_holder,
        "last_quality": gpu.last_quality,
        "lease_evidence": dict(gpu.lease_evidence),
    }


def gpu_owners(gpus: dict[str, GpuDeviceRecord]) -> dict[str, str]:
    """Build the unique GPU allocation index, including provisional ownership."""
    owners: dict[str, str] = {}
    for uuid, gpu in gpus.items():
        for owner in (gpu.lease_id, gpu.pending_lease_id, gpu.partial_holder_lease_id):
            if owner is not None:
                if uuid in owners:
                    raise ValueError("overlapping GPU ownership")
                owners[uuid] = owner
    return owners


def restore_gpu_resources(
    rows: ResourceRows,
    discovered: dict[str, GpuDeviceRecord],
    *,
    worker_pool: tuple[str, str, int] | None = None,
    role_priorities: Mapping[str, int] | None = None,
) -> tuple[
    dict[str, GpuDeviceRecord], dict[str, SlotRecord], dict[str, GpuLeaseRecord]
]:
    """Reconstruct GPU, slot, and lease objects and verify allocation consistency."""
    priorities = (
        role_priorities if role_priorities is not None else DEFAULT_GPU_ROLE_PRIORITIES
    )
    if rows.get("gpus", {}).keys() != discovered.keys():
        raise ValueError("manager GPU inventory changed")
    gpus: dict[str, GpuDeviceRecord] = {}
    for uuid, row in rows.get("gpus", {}).items():
        if row["uuid"] != uuid or (
            worker_pool is None and row["index"] != discovered[uuid].index
        ):
            raise ValueError("manager GPU identity changed")
        gpus[uuid] = GpuDeviceRecord(
            **{**row, "index": discovered[uuid].index, "fences": dict(row["fences"])},
            pin=discovered[uuid].pin,
        )
    slots = {
        name: SlotRecord(name=name, capacity=row["capacity"])
        for name, row in rows.get("slots", {}).items()
    }
    leases: dict[str, GpuLeaseRecord] = {}
    sequences: set[int] = set()
    seq_counter = rows.get("run", {}).get("state", {}).get("seq_counter", 0)
    for key, data in rows.get("leases", {}).items():
        row = data.copy()
        if "worker_scope" in row or "pending_worker_cleanup" in row:
            raise ValueError("unversioned worker evidence")
        if "worker_expiry_v1" in row:
            evidence = row.pop("worker_expiry_v1")
            if not isinstance(evidence, dict) or evidence.keys() != {
                "scope",
                "pending",
            }:
                raise ValueError("invalid worker evidence")
            scope, pending = evidence["scope"], evidence["pending"]
            if scope is None and pending is None:
                raise ValueError("missing worker evidence")
            if scope is not None and not isinstance(scope, dict):
                raise ValueError("invalid worker scope")
            row["worker_scope"] = deepcopy(scope)
            if pending is not None:
                if not isinstance(pending, list):
                    raise ValueError("invalid worker cleanup")
                row["pending_worker_cleanup"] = tuple(pending)
        for attr in ("nspids", "eligible_uuids", "requested_gpu_uuids"):
            if row.get(attr) is not None:
                row[attr] = tuple(row[attr])
        if row.get("expected_hardware") is not None:
            row["expected_hardware"] = tuple(row["expected_hardware"])
        row["exclude_uuids"] = frozenset(row.get("exclude_uuids", ()))
        for attr in (
            "slots_requested",
            "slots_held",
            "gpu_indices",
            "gpu_uuids",
            "partial_gpu_uuids",
        ):
            row[attr] = row[attr].copy()
        lease = GpuLeaseRecord(**row)
        validate_worker_scope(lease, worker_pool)
        pending_cleanup = lease.pending_worker_cleanup
        if pending_cleanup is not None and (
            lease.status != "expired"
            or lease.role != "agent"
            or lease.recovery_hold
            or lease.released_at is None
            or len(set(pending_cleanup)) != len(pending_cleanup)
            or len(set(lease.gpu_uuids)) != lease.gpus_requested
            or not set(pending_cleanup).issubset(lease.gpu_uuids)
            or not set(lease.gpu_uuids).issubset(gpus)
            or (
                worker_pool is None
                and lease.gpu_indices
                != [rows["gpus"][u]["index"] for u in lease.gpu_uuids]
            )
        ):
            raise ValueError("invalid worker cleanup ownership")
        expected_prio = resolve_role_priority(lease.role, priorities)
        if (
            key != lease.lease_id
            or len(lease.gpu_indices) != len(lease.gpu_uuids)
            or len(set(lease.gpu_indices)) != len(lease.gpu_indices)
            or any(type(i) is not int or i < 0 for i in lease.gpu_indices)
            or type(lease.allow_yellow) is not bool
            or (lease.allow_yellow and (lease.profile or lease.role != "agent"))
            or lease.priority != expected_prio
            or lease.enqueued_seq in sequences
            or not 0 < lease.enqueued_seq <= seq_counter
            or lease.status
            not in ("queued", "granted", "released", "expired", "cancelled")
            or lease.delivery not in ("pending", "sending", "confirmed")
        ):
            raise ValueError("invalid lease identity")
        sequences.add(lease.enqueued_seq)
        leases[key] = lease
        if lease.status == "granted" or (
            lease.status == "expired" and lease.recovery_hold
        ):
            if (
                len(set(lease.gpu_uuids)) != lease.gpus_requested
                or any(gpus[u].lease_id != key for u in lease.gpu_uuids)
                or lease.slots_held != lease.slots_requested
                or lease.deadline_mono is None
                or (lease.expires_at is None and lease.heartbeat_expires_at is None)
            ):
                raise ValueError("missing lease allocation")
        elif lease.status != "queued" and lease.slots_held:
            raise ValueError("orphan slot allocation")
        for name, count in lease.slots_held.items():
            if count <= 0 or count != lease.slots_requested[name]:
                raise ValueError("invalid slot allocation")
            slots[name].allocations[key] = (lease.holder, count)
        for uuid in lease.partial_gpu_uuids:
            if gpus[uuid].partial_holder_lease_id != key:
                raise ValueError("inconsistent partial allocation")
    for uuid, key in gpu_owners(gpus).items():
        gpu = gpus[uuid]
        lease = leases[key]
        if gpu.lease_id is not None:
            if (
                gpu.status != "LEASED"
                or (
                    lease.status != "granted"
                    and not (lease.status == "expired" and lease.recovery_hold)
                )
                or uuid not in lease.gpu_uuids
                or gpu.holder != lease.holder
                or gpu.role != lease.role
            ):
                raise ValueError("orphan GPU allocation")
        elif lease.status != "queued" or (
            gpu.partial_holder_lease_id and uuid not in lease.partial_gpu_uuids
        ):
            raise ValueError("orphan provisional GPU allocation")
    return gpus, slots, leases


__all__ = [
    "DEFAULT_GPU_ROLE_PRIORITIES",
    "RESERVED_ROLE",
    "RESERVED_SLOT_NAME",
    "WORKAROUND_OWNER",
    "ContentionPolicy",
    "EffectiveState",
    "GpuClaimRequest",
    "GpuDeviceRecord",
    "GpuLeaseRecord",
    "GpuProcess",
    "GpuStatus",
    "GpuTelemetry",
    "HostGpuOverride",
    "IdleProfile",
    "LeaseStatus",
    "LifecycleState",
    "PinConfig",
    "PinSpec",
    "Quality",
    "ResourceRows",
    "SignalMode",
    "SlotRecord",
    "gpu_lease_row",
    "gpu_owners",
    "gpu_row",
    "normalize_uuid",
    "reject_gpu_overrides",
    "restore_gpu_resources",
    "validate_worker_scope",
]
