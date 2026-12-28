"""Core run lifecycle, slot scheduling, and pluggable resource-backend lease state machine."""

from __future__ import annotations

import contextlib
import logging
import math
import os
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

from heming.mgr.config import IdleProfile, ServeConfig
from heming.mgr.models import (
    EffectiveState,
    LeaseRecord,
    LifecycleState,
    Quality,
    ResourceDeviceRecord,
    SlotRecord,
    normalize_resource_id,
    resolve_role_priority,
)
from heming.mgr.proc import LinuxProcReader, ProcReader, read_boot_id
from heming.mgr.resource_records import (
    ResourceRows,
    lease_row,
    resource_owners,
    resource_row,
    restore_resources,
)
from heming.mgr.sockets import utc_now_iso
from heming.mgr.storage import ManagerStore, StorageError
from heming.plugins import (
    PluginRegistry,
    ResourceAllocation,
    ResourceBackendPlugin,
    ResourceBusyError,
    ResourceClaimSpec,
    get_registry,
)


class StateError(Exception):
    """Structured HTTP-mapped error raised by ``RunState`` and daemon handlers.

    Attributes
    ----------
    status_code
        HTTP status code (for example ``400``, ``403``, ``404``, ``409``).
    error_code
        Machine-readable error identifier.
    detail
        Human-readable description.
    """

    def __init__(self, status_code: int, error_code: str, detail: str = "") -> None:
        super().__init__(detail or error_code)
        self.status_code = status_code
        self.error_code = error_code
        self.detail = detail or error_code


@dataclass(frozen=True)
class ClaimRequest:
    """Validated input for ``POST /v1/leases``."""

    holder: str
    role: str = "agent"
    resources: int = 0
    resource_ids: list[str] | None = None
    eligible_resource_ids: list[str] | None = None
    exclude_resource_ids: list[str] | None = None
    strict: bool = False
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
    intent_digest: str | None = None
    track_delivery: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)


class EventJournal:
    """Thin view over the manager store's durable event journal."""

    def __init__(self, store: ManagerStore, path: Path | None) -> None:
        self._store = store
        self._path = path

    @property
    def path(self) -> Path | None:
        """Return the exported JSONL event log path."""
        return self._path

    def append(self, event_type: str, **fields: Any) -> None:
        """Append one sanitized event to the durable store."""
        self._store.put_documents({}, event_type, **fields)

    def lifecycle(self, run_id: str) -> list[dict[str, Any]]:
        """Read lifecycle transitions for ``run_id`` from SQL storage."""
        return [
            row for row in self._store.lifecycle() if row.get("run_id") == run_id
        ]


class RunState:
    """Thread-safe lifecycle, slot-lease, and pluggable resource-backend state machine.

    Parameters
    ----------
    config
        Validated ``ServeConfig`` for this run.
    store
        Exclusive ``ManagerStore`` bound to this run.
    resource_backend
        Optional ``ResourceBackendPlugin`` managing exclusive physical/logical
        resources. When omitted, ``config.resource_backend`` is looked up in
        ``registry``; when neither is set, the scheduler operates cleanly in
        slot-only mode with zero plugin dependencies.
    registry
        Optional plugin registry override.
    proc_reader
        Optional process table reader for deterministic tests.
    events_log_path
        Path to the exported JSONL event journal.
    on_lifecycle_change
        Optional callback invoked whenever lifecycle state transitions.
    clock
        Wall-clock function (defaults to ``time.time``).
    monotonic
        Monotonic clock function (defaults to ``time.monotonic``).
    """

    def __init__(
        self,
        config: ServeConfig,
        *,
        store: ManagerStore,
        resource_backend: ResourceBackendPlugin | None = None,
        registry: PluginRegistry | None = None,
        proc_reader: ProcReader | None = None,
        events_log_path: Path | None = None,
        on_lifecycle_change: Callable[[LifecycleState], None] | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._store = store
        # The host service has exclusive responsibility for physical leases.
        # Local capacity limits remain usable even if the host is unavailable.
        if config.host_binding is not None and (
            resource_backend is not None or config.resource_backend is not None
        ):
            raise StateError(409, "managed_backend_requires_host")
        self._registry = registry or get_registry()
        self._backend: ResourceBackendPlugin | None = resource_backend
        if self._backend is None and config.resource_backend is not None:
            resolved = self._registry.get_resource_backend(config.resource_backend)
            if resolved is None:
                raise StateError(
                    503,
                    "unknown_resource_backend",
                    f"Resource backend plugin {config.resource_backend!r} is not installed",
                )
            self._backend = resolved

        self._proc = proc_reader or LinuxProcReader()
        self._clock = clock
        self._mono = monotonic
        self._on_lifecycle_change = on_lifecycle_change
        self._journal = EventJournal(store, events_log_path)

        priorities = self._registry.role_priorities(config.role_priorities)
        if self._backend is not None:
            priorities = {**priorities, **self._backend.role_priorities(), **config.role_priorities}
        self._role_priorities: dict[str, int] = priorities

        self._lock = threading.RLock()
        self._lifecycle: LifecycleState = "active"
        self._seq_counter = 0
        self._resources: dict[str, ResourceDeviceRecord] = {}
        self._slots: dict[str, SlotRecord] = {
            name: SlotRecord(name=name, capacity=cap)
            for name, cap in config.slots.items()
        }
        self._leases: dict[str, LeaseRecord] = {}
        self._allocations: dict[str, ResourceAllocation] = {}
        self._cancelled_claims: set[str] = set()
        self._pending_events: list[dict[str, Any]] = []
        self._bg_stop = threading.Event()
        self._bg_thread: threading.Thread | None = None

        self._init_resources()
        self._restore_or_seed()

    @property
    def config(self) -> ServeConfig:
        """Return service configuration."""
        return self._config

    @property
    def run_id(self) -> str:
        """Return the run identifier."""
        return self._config.run_id

    @property
    def lifecycle(self) -> LifecycleState:
        """Return current lifecycle state."""
        with self._lock:
            return self._lifecycle

    @property
    def role_priorities(self) -> dict[str, int]:
        """Return a copy of the active role-to-priority mapping."""
        return dict(self._role_priorities)

    @property
    def resource_backend(self) -> ResourceBackendPlugin | None:
        """Return the attached resource backend plugin, if any."""
        return self._backend

    @property
    def journal(self) -> EventJournal:
        """Return the event journal wrapper."""
        return self._journal

    def _init_resources(self) -> None:
        if self._backend is None:
            return
        units = self._backend.discover()
        for idx, unit in enumerate(units):
            pin = self._config.pins.get(unit.unit_id)
            rec = ResourceDeviceRecord(
                resource_id=unit.unit_id,
                index=unit.index if unit.index is not None else idx,
                kind=unit.kind,
                status="FENCED" if unit.fences else "IDLE",
                fences=dict(unit.fences),
                pin=pin,
                metadata=dict(unit.metadata),
            )
            self._resources[unit.unit_id] = rec

    def _records(self) -> ResourceRows:
        return {
            "run": {
                "state": {
                    "lifecycle": self._lifecycle,
                    "seq_counter": self._seq_counter,
                    "cancelled_claims": sorted(self._cancelled_claims),
                }
            },
            "resources": {
                rid: resource_row(res) for rid, res in self._resources.items()
            },
            "slots": {
                name: {"capacity": slot.capacity}
                for name, slot in self._slots.items()
            },
            "leases": {
                lid: lease_row(lease) for lid, lease in self._leases.items()
            },
        }

    def _emit(self, event_type: str, **fields: Any) -> None:
        self._pending_events.append(
            {
                "ts": utc_now_iso(),
                "event": event_type,
                "run_id": self._config.run_id,
                **fields,
            }
        )

    def _persist_locked(self) -> None:
        events = list(self._pending_events)
        self._pending_events.clear()
        self._store.save_resources(
            self._records(), resource_owners(self._resources), events
        )

    def _restore_or_seed(self) -> None:
        existing = self._store.load_resources()
        if not existing:
            self._emit("run_initialized", lifecycle=self._lifecycle)
            self._persist_locked()
            return
        try:
            run_row = existing.get("run", {}).get("state", {})
            lc = run_row.get("lifecycle", "active")
            if lc not in ("active", "paused", "draining", "stopped"):
                raise ValueError(f"invalid lifecycle state: {lc!r}")
            self._lifecycle = lc
            self._seq_counter = int(run_row.get("seq_counter", 0))
            self._cancelled_claims = set(run_row.get("cancelled_claims", ()))
            resources, slots, leases = restore_resources(
                existing,
                self._resources,
                role_priorities=self._role_priorities,
            )
            self._resources = resources
            self._slots = slots
            self._leases = leases
        except (ValueError, KeyError, TypeError) as exc:
            raise StorageError(f"Failed to restore run state: {exc}") from exc

    # ------------------------------------------------------------------
    # Background monitor loop
    # ------------------------------------------------------------------

    def start_background(self) -> None:
        """Start background lease expiration and maintenance loop."""
        with self._lock:
            if self._bg_thread is not None and self._bg_thread.is_alive():
                return
            self._bg_stop.clear()
            self._bg_thread = threading.Thread(
                target=self._background_loop,
                name=f"heming-mgr-bg-{self.run_id[:10]}",
                daemon=True,
            )
            self._bg_thread.start()

    def stop_background(self) -> None:
        """Stop the background maintenance loop."""
        self._bg_stop.set()
        thread = self._bg_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)
        self._bg_thread = None

    def _background_loop(self) -> None:
        interval = max(0.05, self._config.monitor_interval_s)
        while not self._bg_stop.wait(timeout=interval):
            with contextlib.suppress(StorageError):
                self.expire_stale_leases()
                self._dispatch_queue()

    # ------------------------------------------------------------------
    # Read-only inspection views
    # ------------------------------------------------------------------

    def _effective_state_locked(self) -> EffectiveState:
        return self._lifecycle

    def _queued_leases_locked(self) -> list[LeaseRecord]:
        return sorted(
            (lease for lease in self._leases.values() if lease.status == "queued"),
            key=lambda lease: lease.sort_key(),
        )

    def get_health(self, *, version: str) -> dict[str, Any]:
        """Return daemon health payload for ``GET /v1/health``."""
        with self._lock:
            return {
                "service": "heming-run-mgr",
                "version": version,
                "run_id": self.run_id,
                "state": self._lifecycle,
                "effective_state": self._effective_state_locked(),
                "pid": os.getpid(),
                "resource_backend": self._backend.kind if self._backend else None,
            }

    def get_status(self) -> dict[str, Any]:
        """Return current lifecycle, resources, slots, leases, and queue depth."""
        with self._lock:
            queued = self._queued_leases_locked()
            active = [
                lease.to_status_summary()
                for lease in self._leases.values()
                if lease.status == "granted"
            ]
            payload: dict[str, Any] = {
                "run_id": self.run_id,
                "state": self._lifecycle,
                "effective_state": self._effective_state_locked(),
                "queue_depth": len(queued),
                "resources": [
                    res.to_status_dict() for res in self._resources.values()
                ],
                "slots": {
                    name: slot.to_status_dict() for name, slot in self._slots.items()
                },
                "leases": active,
                "role_priorities": dict(self._role_priorities),
            }
            if self._backend is not None:
                payload["backend_status"] = self._backend.status()
            return payload

    def get_queue(self) -> dict[str, Any]:
        """Return queued lease entries in priority order."""
        with self._lock:
            queued = self._queued_leases_locked()
            return {
                "run_id": self.run_id,
                "state": self._lifecycle,
                "queue": [
                    lease.to_queue_dict(idx) for idx, lease in enumerate(queued)
                ],
                "resources": [
                    res.to_status_dict() for res in self._resources.values()
                ],
            }

    def get_audit(self) -> dict[str, Any]:
        """Return per-resource and slot audit snapshot (admin socket only)."""
        with self._lock:
            return {
                "run_id": self.run_id,
                "state": self._lifecycle,
                "resources": [
                    res.to_audit_dict() for res in self._resources.values()
                ],
                "slots": {
                    name: slot.to_status_dict() for name, slot in self._slots.items()
                },
                "active_leases": sum(
                    1 for lease in self._leases.values() if lease.status == "granted"
                ),
            }

    def get_slots(self) -> dict[str, Any]:
        """Return all configured countable slots."""
        with self._lock:
            return {
                "run_id": self.run_id,
                "slots": {
                    name: slot.to_status_dict() for name, slot in self._slots.items()
                },
            }

    def get_slot(self, name: str) -> dict[str, Any]:
        """Return a single countable slot by name."""
        with self._lock:
            slot = self._slots.get(name)
            if slot is None:
                raise StateError(404, "slot_not_found", f"Unknown slot: {name!r}")
            return {"name": name, **slot.to_status_dict()}

    def set_slot(self, name: str, capacity: int) -> dict[str, Any]:
        """Create or update a countable slot's capacity (admin socket only)."""
        if not name or not name.strip():
            raise StateError(400, "invalid_request", "Slot name must be non-empty")
        if isinstance(capacity, bool) or capacity < 0:
            raise StateError(
                400, "invalid_request", "Slot capacity must be a non-negative integer"
            )
        with self._lock:
            existing = self._slots.get(name)
            if existing is None:
                self._slots[name] = SlotRecord(name=name, capacity=capacity)
            else:
                existing.capacity = capacity
            self._emit("slot_updated", slot=name, capacity=capacity)
            self._persist_locked()
        self._dispatch_queue()
        return self.get_slot(name)

    def delete_slot(self, name: str) -> dict[str, Any]:
        """Remove an idle slot definition (admin socket only)."""
        with self._lock:
            slot = self._slots.get(name)
            if slot is None:
                raise StateError(404, "slot_not_found", f"Unknown slot: {name!r}")
            if slot.in_use > 0:
                raise StateError(
                    409, "slot_in_use", f"Slot {name!r} currently has active holders"
                )
            del self._slots[name]
            self._emit("slot_deleted", slot=name)
            self._persist_locked()
            return {"name": name, "deleted": True}

    def get_lease(
        self, lease_id: str, *, caller_id: str, from_admin: bool
    ) -> dict[str, Any]:
        """Inspect a single lease, enforcing caller ownership on ``agent.sock``."""
        with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None:
                raise StateError(404, "lease_not_found", f"Unknown lease: {lease_id}")
            if not from_admin and lease.holder != caller_id:
                raise StateError(403, "forbidden", "Lease belongs to another holder")
            position: int | None = None
            if lease.status == "queued":
                queued = self._queued_leases_locked()
                for idx, item in enumerate(queued):
                    if item.lease_id == lease_id:
                        position = idx
                        break
            return lease.to_detail_dict(position=position)

    # ------------------------------------------------------------------
    # Lease acquisition, heartbeats, release, cancellation
    # ------------------------------------------------------------------

    def _validate_claim_locked(self, req: ClaimRequest) -> int:
        if self._lifecycle == "stopped":
            raise StateError(409, "run_stopped", "Run service has stopped")
        if self._lifecycle == "paused":
            raise StateError(409, "run_paused", "Run admission is paused")
        priority = self._resolve_role_locked(req.role)
        if self._lifecycle == "draining" and not req.from_admin_socket:
            raise StateError(
                409, "run_draining", "Run is draining; new worker claims rejected"
            )
        if req.resources < 0:
            raise StateError(400, "invalid_request", "'resources' must be non-negative")
        if req.resources > 0 and self._backend is None:
            raise StateError(
                409,
                "no_resource_backend",
                "No ResourceBackendPlugin is configured for exclusive resource leases",
            )
        if req.resources == 0 and not req.slots:
            raise StateError(
                400,
                "invalid_request",
                "Lease must request at least one slot or resource",
            )
        if req.ttl_s is not None:
            if not math.isfinite(req.ttl_s) or req.ttl_s <= 0:
                raise StateError(400, "invalid_request", "'ttl_s' must be positive")
            if req.ttl_s > self._config.max_reserve_ttl_s:
                raise StateError(
                    400,
                    "invalid_request",
                    f"'ttl_s' exceeds max_reserve_ttl_s ({self._config.max_reserve_ttl_s}s)",
                )
        for slot_name, count in (req.slots or {}).items():
            if count <= 0:
                raise StateError(
                    400, "invalid_request", f"Slot count for {slot_name!r} must be > 0"
                )
            slot = self._slots.get(slot_name)
            if slot is None:
                raise StateError(
                    409, "unsatisfiable", f"Unknown slot {slot_name!r}"
                )
            if count > slot.capacity:
                raise StateError(
                    409,
                    "unsatisfiable",
                    f"Slot {slot_name!r} request {count} exceeds capacity {slot.capacity}",
                )
        if req.resources > 0:
            eligible = self._compatible_resources_locked(
                role=req.role,
                holder=req.holder,
                requested_ids=tuple(req.resource_ids) if req.resource_ids else None,
                eligible_ids=(
                    tuple(req.eligible_resource_ids)
                    if req.eligible_resource_ids is not None
                    else None
                ),
                exclude_ids=frozenset(
                    normalize_resource_id(item)
                    for item in (req.exclude_resource_ids or ())
                ),
            )
            if len(eligible) < req.resources:
                raise StateError(
                    409,
                    "unsatisfiable",
                    f"Requested {req.resources} resource(s), but only {len(eligible)} compatible",
                )
        return priority

    def _resolve_role_locked(self, role: str) -> int:
        try:
            return resolve_role_priority(role, self._role_priorities)
        except ValueError as exc:
            raise StateError(400, "invalid_request", str(exc)) from exc

    def _compatible_resources_locked(
        self,
        *,
        role: str,
        holder: str,
        requested_ids: tuple[str, ...] | None,
        eligible_ids: tuple[str, ...] | None,
        exclude_ids: frozenset[str],
    ) -> list[str]:
        candidates = list(self._resources.values())
        if requested_ids is not None:
            by_norm = {normalize_resource_id(r.resource_id): r for r in candidates}
            chosen: list[ResourceDeviceRecord] = []
            for key in dict.fromkeys(map(normalize_resource_id, requested_ids)):
                res = by_norm.get(key)
                if res is None:
                    return []
                chosen.append(res)
            candidates = chosen
        if eligible_ids is not None:
            allow = {normalize_resource_id(item) for item in eligible_ids}
            candidates = [
                r for r in candidates if normalize_resource_id(r.resource_id) in allow
            ]
        return [
            r.resource_id
            for r in candidates
            if normalize_resource_id(r.resource_id) not in exclude_ids
            and r.matches_pin(role, holder)
        ]

    def _claim_candidates_locked(self, lease: LeaseRecord) -> list[str] | None:
        for name, count in lease.slots_requested.items():
            slot = self._slots.get(name)
            if slot is None or slot.available < count:
                return None
        if lease.resources_requested == 0:
            return []
        compatible = self._compatible_resources_locked(
            role=lease.role,
            holder=lease.holder,
            requested_ids=lease.requested_resource_ids,
            eligible_ids=lease.eligible_resource_ids,
            exclude_ids=lease.exclude_resource_ids,
        )
        available = [
            rid for rid in compatible if self._resources[rid].is_available_for_claim()
        ]
        if len(available) < lease.resources_requested:
            return None
        # Only the backend can check live availability across these candidates.
        return available

    def _cancel_queued_locked(self, lease: LeaseRecord, reason: str) -> None:
        lease.status = "cancelled"
        lease.end_reason = reason
        lease.released_at = self._clock()
        lease.ready_event.set()
        self._emit("lease_cancelled", lease_id=lease.lease_id, reason=reason)

    def _claim_backend_locked(
        self, lease: LeaseRecord, candidates: list[str]
    ) -> ResourceAllocation | None:
        backend = self._backend
        if backend is None:
            raise RuntimeError("Missing resource backend")
        spec = ResourceClaimSpec(
            lease_id=lease.lease_id,
            holder=lease.holder,
            role=lease.role,
            count=lease.resources_requested,
            requested_ids=tuple(candidates),
            eligible_ids=lease.eligible_resource_ids,
            exclude_ids=lease.exclude_resource_ids,
            options={"strict": lease.strict, "idle_profile": lease.idle_profile},
        )
        try:
            allocation = backend.claim(spec)
        except ResourceBusyError:
            return None
        try:
            ids = set(allocation.unit_ids)
            if (
                allocation.kind != backend.kind
                or len(allocation.unit_ids) != spec.count
                or len(ids) != spec.count
                or not ids.issubset(candidates)
            ):
                raise ValueError("Backend returned an invalid resource selection")
            env = dict(allocation.env_vars)
            metadata = dict(allocation.metadata)
        except Exception:
            backend.release(lease.lease_id, allocation, reason="invalid_allocation")
            raise
        lease.env = env
        lease.metadata.update(metadata)
        return allocation

    def _try_grant_locked(self, lease: LeaseRecord) -> None:
        candidates = self._claim_candidates_locked(lease)
        if candidates is None:
            return
        granted_ids: list[str] = []
        if candidates:
            try:
                allocation = self._claim_backend_locked(lease, candidates)
            except Exception as exc:  # noqa: BLE001 -- plugin failures must terminate the claim
                logging.getLogger(__name__).error(
                    "Resource claim %s failed (%s)", lease.lease_id, type(exc).__name__
                )
                self._cancel_queued_locked(lease, "resource_backend_error")
                return
            if allocation is None:
                return
            self._allocations[lease.lease_id] = allocation
            granted_ids = list(allocation.unit_ids)

        now = self._clock()
        mono = self._mono()
        for rid in granted_ids:
            res = self._resources[rid]
            res.status = "LEASED"
            res.lease_id = lease.lease_id
            res.pending_lease_id = None
            res.partial_holder_lease_id = None
            res.holder = lease.holder
            res.role = lease.role
            res.device_epoch += 1

        for name, count in lease.slots_requested.items():
            self._slots[name].allocations[lease.lease_id] = (lease.holder, count)
        lease.slots_held = dict(lease.slots_requested)
        lease.resource_ids = granted_ids
        lease.partial_resource_ids = []
        lease.status = "granted"
        lease.granted_at = now
        lease.last_heartbeat_at = mono
        if lease.ttl_s is not None:
            lease.expires_at = now + lease.ttl_s
            lease.deadline_mono = mono + lease.ttl_s
        else:
            lease.heartbeat_expires_at = now + self._config.heartbeat_timeout_s
            lease.deadline_mono = mono + self._config.heartbeat_timeout_s
        lease.ready_event.set()
        self._emit(
            "lease_granted",
            lease_id=lease.lease_id,
            holder=lease.holder,
            role=lease.role,
            resource_ids=list(granted_ids),
            slots=dict(lease.slots_held),
        )

    def _dispatch_queue(self) -> None:
        with self._lock:
            if self._lifecycle in ("paused", "stopped"):
                return
            changed = False
            for lease in self._queued_leases_locked():
                if self._lifecycle == "draining" and not lease.from_admin_socket:
                    continue
                self._try_grant_locked(lease)
                if lease.status != "queued":
                    changed = True
            if changed:
                self._persist_locked()

    def claim_lease(
        self,
        req: ClaimRequest,
        *,
        queue_deadline: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Acquire or enqueue a resource/slot lease."""
        with self._lock:
            if req.stable_id is not None:
                if req.stable_id in self._cancelled_claims:
                    raise StateError(
                        409, "cancelled", "This claim was already cancelled"
                    )
                existing = self._leases.get(req.stable_id)
                if existing is not None:
                    if existing.intent_digest != req.intent_digest:
                        raise StateError(
                            409,
                            "claim_conflict",
                            "Claim ID reused with different request parameters",
                        )
                    if existing.status == "granted":
                        return 200, existing.to_grant_dict()
                    if existing.status == "queued":
                        return 202, existing.to_detail_dict()
                    return 200, existing.to_detail_dict()

            priority = self._validate_claim_locked(req)
            now = self._clock()
            mono = self._mono()
            self._seq_counter += 1
            lease_id = req.stable_id or f"lease-{uuid4().hex[:16]}"
            host_pid = req.peer_host_pid if req.peer_host_pid is not None else req.pid
            proc = self._proc.read_process(host_pid) if host_pid is not None else None
            q_expires = queue_deadline
            q_mono: float | None = None
            if q_expires is not None:
                q_mono = mono + max(0.0, q_expires - now)
            elif req.queue_timeout_s is not None:
                q_expires = now + req.queue_timeout_s
                q_mono = mono + req.queue_timeout_s

            lease = LeaseRecord(
                lease_id=lease_id,
                holder=req.holder,
                role=req.role,
                priority=priority,
                resources_requested=req.resources,
                requested_resource_ids=(
                    tuple(req.resource_ids) if req.resource_ids else None
                ),
                eligible_resource_ids=(
                    tuple(req.eligible_resource_ids)
                    if req.eligible_resource_ids is not None
                    else None
                ),
                exclude_resource_ids=frozenset(
                    normalize_resource_id(item)
                    for item in (req.exclude_resource_ids or ())
                ),
                strict=req.strict,
                idle_profile=req.idle_profile,
                slots_requested=dict(req.slots or {}),
                status="queued",
                enqueued_seq=self._seq_counter,
                enqueued_at=now,
                ttl_s=req.ttl_s,
                queue_expires_at=q_expires,
                queue_deadline_mono=q_mono,
                intent_digest=req.intent_digest,
                delivery="sending" if req.track_delivery else "confirmed",
                note=req.note,
                host_pid=host_pid,
                host_start_ticks=(
                    proc.start_ticks if proc is not None else req.start_ticks
                ),
                boot_id=req.boot_id or read_boot_id(),
                pid_namespace=proc.pid_namespace if proc is not None else None,
                nspids=proc.nspids if proc is not None else (),
                from_admin_socket=req.from_admin_socket,
                metadata=dict(req.metadata),
            )
            self._leases[lease_id] = lease
            self._emit(
                "lease_enqueued",
                lease_id=lease_id,
                holder=lease.holder,
                role=lease.role,
                resources=lease.resources_requested,
                slots=dict(lease.slots_requested),
            )

            self._try_grant_locked(lease)
            if lease.status == "queued" and req.nonblock:
                self._cancel_queued_locked(lease, "busy")
            self._persist_locked()
            if lease.status == "granted":
                return 200, lease.to_grant_dict()
            if lease.end_reason == "resource_backend_error":
                raise StateError(500, "resource_backend_error", "Resource claim failed")
            if lease.end_reason == "busy":
                raise StateError(
                    409, "busy", "No free capacity available for non-blocking claim"
                )

            wait_budget = (
                min(req.wait_s, self._config.long_poll_max_s)
                if req.wait_s is not None
                else 0.0
            )

        if wait_budget > 0:
            lease.ready_event.wait(timeout=wait_budget)

        with self._lock:
            if lease.status == "granted":
                return 200, lease.to_grant_dict()
            queued = self._queued_leases_locked()
            pos = next(
                (i for i, item in enumerate(queued) if item.lease_id == lease.lease_id),
                None,
            )
            return 202, lease.to_detail_dict(position=pos)

    def confirm_claim(self, lease_id: str) -> None:
        """Mark an initial claim response as delivered to the caller."""
        with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None or lease.delivery == "confirmed":
                return
            lease.delivery = "confirmed"
            self._persist_locked()

    def abort_unacknowledged_grant(self, lease_id: str) -> None:
        """Release a newly granted lease whose HTTP response failed mid-write."""
        with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None or lease.delivery == "confirmed":
                return
            if lease.status == "granted":
                self._release_granted_locked(
                    lease, status="cancelled", reason="unacknowledged_delivery"
                )
            elif lease.status == "queued":
                self._cancel_queued_locked(lease, "unacknowledged_delivery")
            self._persist_locked()
        self._dispatch_queue()

    def heartbeat_lease(
        self,
        lease_id: str,
        *,
        caller_id: str,
        from_admin: bool,
        check_contention: bool = False,
        known_pids: Sequence[int] | None = None,
        pid: int | None = None,
        start_ticks: int | None = None,
        boot_id: str | None = None,
        peer_host_pid: int | None = None,
    ) -> dict[str, Any]:
        """Refresh a granted lease's heartbeat deadline and report liveness."""
        del check_contention, known_pids, pid, start_ticks, boot_id, peer_host_pid
        with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None:
                raise StateError(404, "lease_not_found", f"Unknown lease: {lease_id}")
            if not from_admin and lease.holder != caller_id:
                raise StateError(403, "forbidden", "Lease belongs to another holder")
            if lease.status != "granted":
                return {
                    "lease_id": lease_id,
                    "alive": False,
                    "status": lease.status,
                    "quality": lease.quality,
                    "contended": lease.contended,
                }
            now = self._clock()
            mono = self._mono()
            lease.last_heartbeat_at = mono
            lease.worker_started = True
            if lease.ttl_s is None:
                lease.heartbeat_expires_at = now + self._config.heartbeat_timeout_s
                lease.deadline_mono = mono + self._config.heartbeat_timeout_s
            self._persist_locked()
            return {
                "lease_id": lease_id,
                "alive": True,
                "status": lease.status,
                "quality": lease.quality,
                "contended": lease.contended,
                "heartbeat_expires_at": lease.heartbeat_expires_at,
                "expires_at": lease.expires_at,
            }

    def report_contention(
        self,
        lease_id: str,
        *,
        caller_id: str,
        from_admin: bool,
        resource_ids: Sequence[str] | None = None,
        reason: str = "external_contention",
        cooldown_s: float | None = None,
    ) -> dict[str, Any]:
        """Record mid-run contention on an active lease and apply resource cooldown."""
        with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None:
                raise StateError(404, "lease_not_found", f"Unknown lease: {lease_id}")
            if not from_admin and lease.holder != caller_id:
                raise StateError(403, "forbidden", "Lease belongs to another holder")
            lease.quality = "degraded"
            lease.contended = True
            cooldown = (
                cooldown_s
                if cooldown_s is not None
                else self._config.external_busy_cooldown_s
            )
            until = self._clock() + max(0.0, cooldown)
            targets = list(resource_ids) if resource_ids is not None else list(lease.resource_ids)
            for rid in targets:
                if rid in self._resources:
                    res = self._resources[rid]
                    if res.lease_id == lease_id:
                        res.pending_external_busy_until = until
                    else:
                        res.external_busy_until = until
                        res.status = "EXTERNAL_BUSY"
            self._emit(
                "lease_contention",
                lease_id=lease_id,
                resource_ids=targets,
                reason=reason,
            )
            self._persist_locked()
            return {
                "lease_id": lease_id,
                "quality": lease.quality,
                "contended": True,
                "resource_ids": targets,
            }

    def _release_granted_locked(
        self,
        lease: LeaseRecord,
        *,
        status: LifecycleState | str = "released",
        quality: Quality | None = None,
        reason: str | None = None,
    ) -> None:
        final_quality: Quality = (
            "degraded"
            if (quality == "degraded" or lease.quality == "degraded")
            else "good"
        )
        lease.quality = final_quality
        lease.end_reason = reason or lease.end_reason
        allocation = self._allocations.pop(lease.lease_id, None)
        if allocation is not None and self._backend is not None:
            with contextlib.suppress(Exception):
                if status == "expired":
                    self._backend.on_deadline(lease.lease_id, allocation)
                self._backend.release(
                    lease.lease_id, allocation, reason=reason or str(status)
                )

        now = self._clock()
        for rid in lease.resource_ids:
            res = self._resources.get(rid)
            if res is None:
                continue
            res.lease_id = None
            res.holder = None
            res.role = None
            res.last_holder = lease.holder
            res.last_quality = final_quality
            res.device_epoch += 1
            if res.fences:
                res.status = "FENCED"
            elif res.pending_external_busy_until is not None and res.pending_external_busy_until > now:
                res.external_busy_until = res.pending_external_busy_until
                res.pending_external_busy_until = None
                res.status = "EXTERNAL_BUSY"
            else:
                res.status = "IDLE"

        for name in list(lease.slots_held):
            slot = self._slots.get(name)
            if slot is not None:
                slot.allocations.pop(lease.lease_id, None)
        lease.slots_held = {}
        lease.status = "expired" if status == "expired" else (
            "cancelled" if status == "cancelled" else "released"
        )
        lease.released_at = now
        lease.ready_event.set()
        self._emit(
            "lease_" + lease.status,
            lease_id=lease.lease_id,
            holder=lease.holder,
            quality=lease.quality,
            reason=reason,
        )

    def release_lease(
        self,
        lease_id: str,
        *,
        caller_id: str,
        from_admin: bool,
        quality: Quality = "good",
        cleanup_uncertain: bool = False,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Release a granted lease and immediately dispatch waiting claims."""
        with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None:
                raise StateError(404, "lease_not_found", f"Unknown lease: {lease_id}")
            if not from_admin and lease.holder != caller_id:
                raise StateError(403, "forbidden", "Lease belongs to another holder")
            if lease.status == "granted":
                eff_quality: Quality = (
                    "degraded" if cleanup_uncertain or quality == "degraded" else "good"
                )
                self._release_granted_locked(
                    lease, status="released", quality=eff_quality, reason=reason
                )
                self._persist_locked()
            elif lease.status == "queued":
                self._cancel_queued_locked(lease, reason or "released_while_queued")
                self._persist_locked()
            result = {
                "lease_id": lease.lease_id,
                "status": lease.status,
                "quality": lease.quality,
                "cleanup_uncertain": cleanup_uncertain,
            }
        self._dispatch_queue()
        return result

    def cancel_lease(
        self,
        lease_id: str,
        *,
        caller_id: str,
        from_admin: bool,
        remember_missing: bool = False,
    ) -> dict[str, Any]:
        """Cancel a queued or active lease."""
        with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None:
                if remember_missing:
                    self._cancelled_claims.add(lease_id)
                    self._persist_locked()
                    return {"lease_id": lease_id, "status": "cancelled"}
                raise StateError(404, "lease_not_found", f"Unknown lease: {lease_id}")
            if not from_admin and lease.holder != caller_id:
                raise StateError(403, "forbidden", "Lease belongs to another holder")
            if lease.status == "queued":
                self._cancel_queued_locked(lease, "cancelled")
                self._persist_locked()
            elif lease.status == "granted":
                self._release_granted_locked(
                    lease, status="cancelled", reason="cancelled"
                )
                self._persist_locked()
            out = {"lease_id": lease.lease_id, "status": lease.status}
        self._dispatch_queue()
        return out

    # ------------------------------------------------------------------
    # Admin fencing, lifecycle, expiration, and shutdown
    # ------------------------------------------------------------------

    def fence_resource(
        self, resource_id: str, owner: str, *, reason: str = ""
    ) -> dict[str, Any]:
        """Apply an owner-scoped fence on a managed resource (admin only)."""
        with self._lock:
            res = self._resources.get(resource_id)
            if res is None:
                raise StateError(
                    404, "resource_not_found", f"Unknown resource: {resource_id!r}"
                )
            if not owner or not owner.strip():
                raise StateError(400, "invalid_request", "Fence owner is required")
            if self._backend is not None:
                self._backend.fence(resource_id, owner, reason)
            res.fences[owner] = reason
            if res.lease_id is None:
                res.status = "FENCED"
            res.device_epoch += 1
            self._emit(
                "resource_fenced", resource_id=resource_id, owner=owner, reason=reason
            )
            self._persist_locked()
            return {
                "resource_id": resource_id,
                "owner": owner,
                "fenced": True,
                "lease_active": res.lease_id is not None,
                "fences": dict(res.fences),
            }

    def unfence_resource(self, resource_id: str, owner: str) -> dict[str, Any]:
        """Remove an owner-scoped fence from a managed resource (admin only)."""
        with self._lock:
            res = self._resources.get(resource_id)
            if res is None:
                raise StateError(
                    404, "resource_not_found", f"Unknown resource: {resource_id!r}"
                )
            if self._backend is not None:
                self._backend.unfence(resource_id, owner)
            res.fences.pop(owner, None)
            if not res.fences and res.lease_id is None:
                res.status = "IDLE"
            res.device_epoch += 1
            self._emit("resource_unfenced", resource_id=resource_id, owner=owner)
            self._persist_locked()
            result = {
                "resource_id": resource_id,
                "owner": owner,
                "fenced": bool(res.fences),
                "remaining_owners": sorted(res.fences),
            }
        self._dispatch_queue()
        return result

    def set_lifecycle(self, action: str) -> dict[str, Any]:
        """Transition run lifecycle state (``pause``, ``resume``, ``drain``, ``stop``)."""
        mapping: dict[str, LifecycleState] = {
            "pause": "paused",
            "resume": "active",
            "drain": "draining",
            "stop": "stopped",
        }
        if action not in mapping:
            raise StateError(
                400, "invalid_request", f"Unsupported lifecycle action: {action!r}"
            )
        target = mapping[action]
        with self._lock:
            if self._lifecycle == "stopped" and target != "stopped":
                raise StateError(409, "run_stopped", "Cannot leave stopped state")
            previous = self._lifecycle
            self._lifecycle = target
            self._emit(f"lifecycle_{action}", previous=previous, state=target)
            self._persist_locked()
        if self._on_lifecycle_change is not None:
            self._on_lifecycle_change(target)
        if target == "active":
            self._dispatch_queue()
        return {
            "run_id": self.run_id,
            "previous": previous,
            "state": target,
            "effective_state": target,
        }

    def expire_stale_leases(self) -> list[str]:
        """Expire timed-out queued claims, TTL reservations, and stale heartbeats."""
        expired: list[str] = []
        now = self._clock()
        mono = self._mono()
        with self._lock:
            for res in self._resources.values():
                if (
                    res.status == "EXTERNAL_BUSY"
                    and res.external_busy_until is not None
                    and now >= res.external_busy_until
                ):
                    res.external_busy_until = None
                    res.status = "FENCED" if res.fences else "IDLE"
                    res.device_epoch += 1

            for lease in list(self._leases.values()):
                if lease.status == "queued":
                    if (
                        lease.queue_deadline_mono is not None
                        and mono >= lease.queue_deadline_mono
                    ) or (
                        lease.queue_expires_at is not None
                        and now >= lease.queue_expires_at
                    ):
                        lease.status = "expired"
                        lease.end_reason = "acquisition_expired"
                        lease.released_at = now
                        lease.ready_event.set()
                        expired.append(lease.lease_id)
                        self._emit(
                            "lease_expired",
                            lease_id=lease.lease_id,
                            reason="acquisition_expired",
                        )
                elif lease.status == "granted" and (
                    (lease.deadline_mono is not None and mono >= lease.deadline_mono)
                    or (lease.expires_at is not None and now >= lease.expires_at)
                    or (
                        lease.heartbeat_expires_at is not None
                        and now >= lease.heartbeat_expires_at
                    )
                ):
                    self._release_granted_locked(
                        lease, status="expired", reason="lease_expired"
                    )
                    expired.append(lease.lease_id)
            if expired:
                self._persist_locked()
        if expired:
            self._dispatch_queue()
        return expired

    def shutdown_release_resources(self) -> dict[str, str]:
        """Release backend handles cleanly on daemon shutdown."""
        released: dict[str, str] = {}
        with self._lock:
            for lease in list(self._leases.values()):
                if lease.status == "queued":
                    lease.status = "cancelled"
                    lease.end_reason = "service_stopped"
                    lease.released_at = self._clock()
                    lease.ready_event.set()
                    released[lease.lease_id] = "cancelled"
            if self._lifecycle != "stopped":
                self._lifecycle = "stopped"
                self._emit("run_stopped")
            self._persist_locked()
            if self._backend is not None:
                with contextlib.suppress(Exception):
                    self._backend.close()
        return released
