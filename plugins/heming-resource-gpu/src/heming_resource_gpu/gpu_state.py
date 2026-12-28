"""Physical GPU pool scheduling, transactional ownership, and host reconciliation."""

from __future__ import annotations

import contextlib
import math
import os
import tempfile
import threading
import time
import uuid as uuid_lib
import weakref
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from typing import Any, Literal

from heming.mgr.config import (
    ConfigError,
    PinConfig,
    ServeConfig,
    parse_duration_s,
)
from heming.mgr.models import (
    EffectiveState,
    LifecycleState,
    Quality,
    SlotRecord,
    resolve_role_priority,
)
from heming.mgr.proc import (
    LinuxProcReader,
    ProcIdentity,
    ProcReader,
    descendant_pids,
    is_owned_process,
)
from heming.mgr.sockets import utc_now_iso
from heming.mgr.state import StateError
from heming.mgr.storage import ManagerStore, StorageError

from .admission import SHAREABLE, Admission, AdmissionPolicy
from .gpu_health import DeviceHealth, Incident
from .gpu_monitor import DeviceMonitor
from .models import (
    DEFAULT_GPU_ROLE_PRIORITIES,
    RESERVED_ROLE,
    RESERVED_SLOT_NAME,
    WORKAROUND_OWNER,
    GpuClaimRequest,
    GpuDeviceRecord,
    GpuLeaseRecord,
    GpuTelemetry,
    ResourceRows,
    SignalMode,
    gpu_lease_row,
    gpu_owners,
    gpu_row,
    normalize_uuid,
    restore_gpu_resources,
    validate_worker_scope,
)
from .scheduling import GpuOrder
from .signaling import (
    NoopSignalBackend,
    SignalBackend,
    SignalCapacityError,
    SignalController,
    SignalError,
    verify_proof,
)
from .telemetry import (
    GPUProvider,
    NvidiaSmiProvider,
    TelemetryError,
    fleet_idle,
    is_telemetry_idle,
)

_MIB = 1024 * 1024

ClaimRequest = GpuClaimRequest
LeaseRecord = GpuLeaseRecord


@dataclass
class GpuServeConfig:
    """Configuration for a GPU-managed pool or standalone GPU run scheduler.

    Attributes
    ----------
    run_id
        Unique identifier of the run or pool allocation.
    eligible_gpus
        Allowlist of GPU UUIDs or indices managed by this pool.
    excluded_gpus
        Explicitly excluded GPU UUIDs or indices.
    max_gpus
        Optional cap on discovered GPUs.
    gpu_order
        Optional ordered worker and reserved preference lists.
    worker_allow_yellow
        Per-worker ordinary yellow-admission booking overrides.
    pins
        Per-GPU static role/owner restrictions.
    slots
        Countable named concurrency slots and their capacities.
    role_priorities
        Configurable role-to-priority mapping.
    reserved_role
        High-priority reserved role identifier (defaults to ``"reserved"``).
    reserved_slot_name
        Slot name coupled with reserved-role claims (defaults to ``"reserved_slots"``).
    standby_gpus
        Number of idle GPUs held in standby signaling mode.
    signal_vram_mib
        Standby VRAM reservation in MiB for standalone mode.
    signal_mode
        Standby signaling mode (``"vram"`` or ``"vram_and_sm_pulse"``).
    clean_vram_max_mib
        Maximum clean framebuffer usage in MiB for strict handoff.
    normal_idle_max_mib
        Maximum normal framebuffer usage in MiB for non-strict handoff.
    clean_vram_timeout_s
        Timeout waiting for VRAM cleanup during handoff.
    external_busy_cooldown_s
        Cooldown duration when external contention is observed.
    heartbeat_timeout_s
        Liveness timeout for active leases without a hard TTL.
    max_reserve_ttl_s
        Maximum hard reservation TTL in seconds.
    monitor_interval_s
        Background monitoring polling interval in seconds.
    recovery_clean_scans
        Consecutive clean scans required to recover from ``EXTERNAL_BUSY``.
    long_poll_max_s
        Maximum long-poll wait in seconds on lease acquisition.
    agent_tokens
        Optional per-agent bearer token map.
    """

    run_id: str = "default-run"
    eligible_gpus: list[int | str] | None = None
    excluded_gpus: list[int | str] = field(default_factory=list)
    max_gpus: int | None = None
    gpu_order: GpuOrder | None = None
    worker_allow_yellow: dict[str, bool] = field(default_factory=dict)
    pins: dict[str, PinConfig] = field(default_factory=dict)
    slots: dict[str, int] = field(default_factory=dict)
    role_priorities: dict[str, int] = field(
        default_factory=lambda: dict(DEFAULT_GPU_ROLE_PRIORITIES)
    )
    reserved_role: str = RESERVED_ROLE
    reserved_slot_name: str = RESERVED_SLOT_NAME
    standby_gpus: int = 0
    signal_vram_mib: int = 0
    signal_mode: SignalMode = "vram"
    clean_vram_max_mib: int = 4
    normal_idle_max_mib: int = 100
    clean_vram_timeout_s: float = 5.0
    external_busy_cooldown_s: float = 30.0
    heartbeat_timeout_s: float = 300.0
    max_reserve_ttl_s: float = 3600.0
    monitor_interval_s: float = 2.0
    recovery_clean_scans: int = 2
    long_poll_max_s: float = 5.0
    agent_tokens: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_mapping(
        cls, raw: Mapping[str, Any], *, default_run_id: str = "default-run"
    ) -> GpuServeConfig:
        """Validate a GPU pool configuration mapping."""
        run_id = str(raw.get("run_id") or default_run_id)
        eligible_raw = raw.get("eligible_gpus")
        eligible_gpus: list[int | str] | None = None
        if eligible_raw is not None:
            if not isinstance(eligible_raw, Sequence) or isinstance(eligible_raw, str):
                raise ConfigError("eligible_gpus must be a sequence")
            eligible_gpus = list(eligible_raw)

        excluded_raw = raw.get("excluded_gpus", [])
        if not isinstance(excluded_raw, Sequence) or isinstance(excluded_raw, str):
            raise ConfigError("excluded_gpus must be a sequence")
        excluded_gpus = list(excluded_raw)

        gpu_order_raw = raw.get("gpu_order")
        gpu_order = (
            GpuOrder.model_validate(gpu_order_raw)
            if gpu_order_raw is not None
            else None
        )

        raw_yellow = raw.get("worker_allow_yellow", {})
        if not isinstance(raw_yellow, Mapping):
            raise ConfigError("worker_allow_yellow must be a mapping")
        worker_allow_yellow = {str(k): bool(v) for k, v in raw_yellow.items()}

        pins: dict[str, PinConfig] = {}
        raw_pins = raw.get("pins", {})
        if raw_pins is not None:
            if not isinstance(raw_pins, Mapping):
                raise ConfigError("pins must be a mapping")
            for key, pin_data in raw_pins.items():
                if isinstance(pin_data, PinConfig):
                    pins[str(key)] = pin_data
                elif isinstance(pin_data, Mapping):
                    role = (
                        str(pin_data["role"])
                        if pin_data.get("role") is not None
                        else None
                    )
                    owner = (
                        str(pin_data["owner"])
                        if pin_data.get("owner") is not None
                        else None
                    )
                    pins[str(key)] = PinConfig(role=role, owner=owner)
                else:
                    raise ConfigError(f"Invalid pin entry for {key!r}")

        slots: dict[str, int] = {}
        raw_slots = raw.get("slots", {})
        if raw_slots is not None:
            if not isinstance(raw_slots, Mapping):
                raise ConfigError("slots must be a mapping")
            for sname, cap in raw_slots.items():
                if isinstance(cap, bool) or not isinstance(cap, int) or cap < 0:
                    raise ConfigError(f"Invalid slot capacity for {sname!r}")
                slots[str(sname)] = cap

        role_priorities = dict(DEFAULT_GPU_ROLE_PRIORITIES)
        raw_priorities = raw.get("role_priorities")
        if isinstance(raw_priorities, Mapping):
            for rname, prio in raw_priorities.items():
                if isinstance(prio, bool) or not isinstance(prio, int):
                    raise ConfigError(f"Invalid role priority for {rname!r}")
                role_priorities[str(rname)] = prio

        reserved_role = str(raw.get("reserved_role") or RESERVED_ROLE)
        reserved_slot_name = str(raw.get("reserved_slot_name") or RESERVED_SLOT_NAME)
        if reserved_role not in role_priorities:
            role_priorities[reserved_role] = 90

        signal_mode_raw = str(raw.get("signal_mode", "vram"))
        if signal_mode_raw not in ("vram", "vram_and_sm_pulse"):
            raise ConfigError(f"Invalid signal_mode: {signal_mode_raw!r}")
        signal_mode: SignalMode = (
            "vram_and_sm_pulse" if signal_mode_raw == "vram_and_sm_pulse" else "vram"
        )

        return cls(
            run_id=run_id,
            eligible_gpus=eligible_gpus,
            excluded_gpus=excluded_gpus,
            max_gpus=int(raw["max_gpus"]) if raw.get("max_gpus") is not None else None,
            gpu_order=gpu_order,
            worker_allow_yellow=worker_allow_yellow,
            pins=pins,
            slots=slots,
            role_priorities=role_priorities,
            reserved_role=reserved_role,
            reserved_slot_name=reserved_slot_name,
            standby_gpus=int(raw.get("standby_gpus", 0)),
            signal_vram_mib=int(raw.get("signal_vram_mib", 0)),
            signal_mode=signal_mode,
            clean_vram_max_mib=int(raw.get("clean_vram_max_mib", 4)),
            normal_idle_max_mib=int(raw.get("normal_idle_max_mib", 100)),
            clean_vram_timeout_s=parse_duration_s(raw.get("clean_vram_timeout_s", 5.0)),
            external_busy_cooldown_s=parse_duration_s(
                raw.get("external_busy_cooldown_s", 30.0)
            ),
            heartbeat_timeout_s=parse_duration_s(raw.get("heartbeat_timeout_s", 300.0)),
            max_reserve_ttl_s=parse_duration_s(raw.get("max_reserve_ttl_s", 3600.0)),
            monitor_interval_s=parse_duration_s(raw.get("monitor_interval_s", 2.0)),
            recovery_clean_scans=max(1, int(raw.get("recovery_clean_scans", 2))),
            long_poll_max_s=parse_duration_s(raw.get("long_poll_max_s", 5.0)),
            agent_tokens={
                str(k): str(v) for k, v in (raw.get("agent_tokens") or {}).items()
            },
        )

    def to_core_serve_config(self) -> ServeConfig:
        """Build a core ``heming.mgr.config.ServeConfig`` for ``ManagerStore``."""
        resource_cfg: dict[str, Any] = {
            "eligible_gpus": list(self.eligible_gpus)
            if self.eligible_gpus is not None
            else None,
            "excluded_gpus": list(self.excluded_gpus),
            "reserved_role": self.reserved_role,
            "reserved_slot_name": self.reserved_slot_name,
        }
        if self.gpu_order is not None:
            resource_cfg["gpu_order"] = self.gpu_order.model_dump(mode="json")
        if self.worker_allow_yellow:
            resource_cfg["worker_allow_yellow"] = dict(self.worker_allow_yellow)
        return ServeConfig(
            run_id=self.run_id,
            slots=dict(self.slots),
            role_priorities=dict(self.role_priorities),
            pins=dict(self.pins),
            resource_backend="gpu",
            resource_config=resource_cfg,
            agent_tokens=dict(self.agent_tokens),
            external_busy_cooldown_s=self.external_busy_cooldown_s,
            heartbeat_timeout_s=self.heartbeat_timeout_s,
            max_reserve_ttl_s=self.max_reserve_ttl_s,
            monitor_interval_s=self.monitor_interval_s,
            recovery_clean_scans=self.recovery_clean_scans,
            long_poll_max_s=self.long_poll_max_s,
        )


class EventJournal:
    """Collect audit records for the active scheduler transaction."""

    def __init__(self, store: ManagerStore, path: Path | None) -> None:
        self._store = store
        self._path = path
        self.pending: list[dict[str, Any]] = []

    @property
    def path(self) -> Path | None:
        """Return the configured JSONL export path."""
        return self._path

    def append(self, event_type: str, **fields: Any) -> None:
        """Stage an event for atomic commit with resource ownership."""
        self.pending.append({"ts": utc_now_iso(), "event": event_type, **fields})

    def lifecycle(self, run_id: str) -> list[dict[str, Any]]:
        """Read committed lifecycle records independently of the JSONL export."""
        return [row for row in self._store.lifecycle() if row["run_id"] == run_id]


class GpuRunState:
    """Concurrency-safe scheduling view of the committed per-run SQL records.

    Protects all in-memory transitions with a fine-grained lock that is never
    held across ``nvidia-smi`` telemetry probes, ``cuMemCreate`` / SM-pulse
    operations, or handoff sleeps.
    """

    def __init__(
        self,
        config: GpuServeConfig,
        gpu_provider: GPUProvider,
        *,
        signal_backend: SignalBackend | None = None,
        proc_reader: ProcReader | None = None,
        events_log_path: Path | None = None,
        store: ManagerStore | None = None,
        on_lifecycle_change: Callable[[LifecycleState], None] | None = None,
        clock: Callable[[], float] = time.time,
        mono_clock: Callable[[], float] = time.monotonic,
        fleet_host: bool = False,
        gpu_policy: AdmissionPolicy | None = None,
        inactive: Callable[[str], bool] | None = None,
        unverified: set[str] | None = None,
        worker_pool: tuple[str, str, int] | None = None,
        worker_scope_gone: Callable[[dict[str, Any]], bool] | None = None,
    ) -> None:
        self._config = config
        self._role_priorities: dict[str, int] = dict(config.role_priorities)
        self._reserved_role: str = config.reserved_role
        self._reserved_slot_name: str = config.reserved_slot_name
        self._fleet_host = fleet_host
        self._worker_pool = worker_pool
        self._worker_scope_gone = worker_scope_gone
        self._pending_workers: OrderedDict[str, LeaseRecord] = OrderedDict()
        self._unverified = unverified if unverified is not None else set()
        self._handoff = False
        self._gpu_provider = gpu_provider
        self._signals = SignalController(signal_backend or NoopSignalBackend())
        self._proc = proc_reader or LinuxProcReader()
        self._scratch: tempfile.TemporaryDirectory[str] | None = None
        self._owns_store = store is None
        if store is None:
            # Direct state-machine callers can supply a file or use an isolated run.
            if events_log_path is None:
                self._scratch = tempfile.TemporaryDirectory(prefix="heming-gpu-")
                events_log_path = Path(self._scratch.name) / "resource-events.jsonl"
            store = ManagerStore(
                events_log_path.parent,
                config.to_core_serve_config(),
                events_log_path=events_log_path,
            )
            weakref.finalize(self, store.close)
        self._store = store
        self._journal = EventJournal(store, events_log_path)
        self._boot_id = self._proc.boot_id()
        self._pending_wakes: list[threading.Event] = []
        self._failed = False
        self._on_lifecycle_change = on_lifecycle_change
        self._clock = clock
        self._mono = mono_clock

        self._lock = threading.RLock()
        self._lifecycle: LifecycleState = "active"
        self._seq_counter = 0
        self._gpus: dict[str, GpuDeviceRecord] = {}
        self._signal_generations: dict[str, str | None] = {}
        self._inactive = inactive
        self._ordinary: dict[str, tuple[int, float, bool]] = {}
        self._gpu_order: list[str] = []
        self._uuid_by_norm: dict[str, str] = {}
        self._uuid_by_index: dict[int, str] = {}
        self._slots: dict[str, SlotRecord] = {
            name: SlotRecord(name=name, capacity=cap)
            for name, cap in config.slots.items()
        }
        self._leases: dict[str, LeaseRecord] = {}
        self._queue: list[LeaseRecord] = []
        self._withdrawn: dict[str, str] = {}
        self._authoring_amendment: dict[str, Any] | None = None

        self._bg_stop = threading.Event()
        self._bg_wake = threading.Event()
        self._bg_thread: threading.Thread | None = None
        self._recovering: set[str] = set()

        self._monitor = (
            DeviceMonitor(gpu_provider, gpu_policy.health) if gpu_policy else None
        )
        self._init_gpus()
        self._admission = (
            {u: Admission(gpu_policy) for u in self._gpu_order} if gpu_policy else {}
        )
        self._policy = gpu_policy
        self._committed = self._store.load_resources()
        if self._committed:
            self._restore()
            if self._lifecycle != "stopped":
                self._recover()
        else:
            with self._transition():
                self._journal.append(
                    "run_initialized",
                    run_id=config.run_id,
                    eligible_gpus=list(self._gpu_order),
                    slots=dict(config.slots),
                )

    @property
    def lifecycle(self) -> LifecycleState:
        """Return the last committed lifecycle intent for manifest publication."""
        with self._lock:
            return self._lifecycle

    def _records(self) -> ResourceRows:
        previous = self._committed.get("leases", {})
        leases: dict[str, dict[str, Any]] = {}
        for key, lease in self._leases.items():
            old = previous.get(key)
            # Cleanup evidence can settle after another grant on this UUID.
            if (
                old
                and lease.status in ("expired", "released", "cancelled")
                and old.get("worker_expiry_v1", {}).get("pending")
                == (
                    None
                    if lease.pending_worker_cleanup is None
                    else list(lease.pending_worker_cleanup)
                )
                and old["status"] == lease.status
                and not lease.recovery_hold
                and not old["recovery_hold"]
                and old["quality"] == lease.quality
                and old["contended"] == lease.contended
                and old.get("reserved_return") == lease.reserved_return
            ):
                leases[key] = old
            else:
                leases[key] = gpu_lease_row(lease)
        return {
            "run": {
                "state": {
                    "lifecycle": self._lifecycle,
                    "seq_counter": self._seq_counter,
                    "withdrawn": dict(self._withdrawn),
                    "authoring_amendment": self._authoring_amendment,
                    **(
                        {
                            "device_health": {
                                u: a.device.model_dump()
                                for u, a in self._admission.items()
                            }
                        }
                        if self._admission
                        else {}
                    ),
                    "boot_id": self._boot_id,
                }
            },
            "gpus": {u: gpu_row(gpu) for u, gpu in self._gpus.items()},
            "slots": {
                name: {"capacity": slot.capacity} for name, slot in self._slots.items()
            },
            "leases": leases,
        }

    def _restore(self) -> None:
        try:
            state = self._committed["run"]["state"]
            if state["lifecycle"] not in ("active", "paused", "draining", "stopped"):
                raise ValueError("invalid lifecycle intent")
            self._lifecycle = state["lifecycle"]
            self._seq_counter = state["seq_counter"]
            self._withdrawn = dict(state.get("withdrawn", {}))
            self._authoring_amendment = state.get("authoring_amendment")
            self._gpus, self._slots, self._leases = restore_gpu_resources(
                self._committed,
                self._gpus,
                worker_pool=self._worker_pool,
                role_priorities=self._role_priorities,
            )
            health = state.get("device_health")
            if health is not None:
                if health.keys() != self._admission.keys():
                    raise ValueError("health membership mismatch")
                for u, entry in self._admission.items():
                    entry.device = DeviceHealth.model_validate(health[u])
            self._pending_workers = OrderedDict(
                (key, lease)
                for key, lease in self._leases.items()
                if lease.pending_worker_cleanup
            )
            self._queue = sorted(
                (lease for lease in self._leases.values() if lease.status == "queued"),
                key=LeaseRecord.sort_key,
            )
        except (TypeError, KeyError, ValueError, AttributeError) as exc:
            raise StorageError(
                "Cannot verify resource ownership against this host"
            ) from exc

    @contextlib.contextmanager
    def _transition(self) -> Iterator[None]:
        # This lock guards the proposed view. Only the save operation opens a
        # database transaction. No probe, signal, long poll or callback runs in it.
        with self._lock:
            if self._failed:
                raise StorageError("Restart the manager to reconcile resource state")
            try:
                yield
                records = self._records()
                events = self._journal.pending
                if events or records != self._committed:
                    if not events:
                        self._journal.append("resources_reconciled", run_id=self.run_id)
                    self._store.save_resources(
                        records, gpu_owners(self._gpus), list(events)
                    )
                    self._committed = records
                for waiter in self._pending_wakes:
                    waiter.set()
            except StateError:
                # Domain errors are checked before mutating the proposed view.
                raise
            except BaseException:
                # A commit may have reached SQL. The view is diagnostic only
                # until a new writer reloads the outcome under the same binding.
                self._failed = True
                if self._committed:
                    self._restore()
                raise
            finally:
                self._journal.pending.clear()
                self._pending_wakes.clear()

    def _same_boot(self, lease: LeaseRecord) -> bool:
        return bool(
            self._boot_id
            and self._boot_id != "unknown-boot"
            and self._boot_id == lease.boot_id
        )

    def _owner_status(
        self, lease: LeaseRecord
    ) -> Literal["verified", "stale", "unknown"]:
        if not self._same_boot(lease):
            return (
                "unknown"
                if "unknown-boot" in (self._boot_id, lease.boot_id)
                else "stale"
            )
        if lease.host_pid is None or lease.host_start_ticks is None:
            if (
                self._fleet_host
                and lease.role == self._reserved_role
                and lease.lease_id.startswith(f"{self._reserved_role}-")
            ):
                # A host-owned attempt is identified by the durable session
                # and original queue budget, never by a runner PID.
                return "verified"
            return "unknown"
        current = self._proc.read_process(lease.host_pid)
        if current is None:
            return "unknown"
        if (
            current.start_ticks != lease.host_start_ticks
            or current.pid != lease.host_pid
        ):
            return "stale"
        if (
            not current.pid_namespace
            or not lease.pid_namespace
            or not current.nspids
            or not lease.nspids
        ):
            return "unknown"
        if (
            current.pid_namespace != lease.pid_namespace
            or current.nspids != lease.nspids
        ):
            return "stale"
        return "verified"

    def _elapsed(
        self,
        lease: LeaseRecord,
        *,
        queued: bool = False,
        stamp: tuple[float, float] | None = None,
    ) -> bool:
        wall = (
            lease.queue_expires_at
            if queued
            else (
                lease.expires_at
                if lease.ttl_s is not None
                else lease.heartbeat_expires_at
            )
        )
        mono = lease.queue_deadline_mono if queued else lease.deadline_mono
        now, tick = stamp or (self._clock(), self._mono())
        return bool(
            (wall is not None and now >= wall)
            or (mono is not None and self._same_boot(lease) and tick >= mono)
        )

    def _recover_worker_expiry_locked(
        self, lease: LeaseRecord, legacy: set[str]
    ) -> None:
        """Retire only legacy holds attributable to the original worker timer."""
        if self._expire_worker_locked(lease):
            return
        if (
            lease.status != "expired"
            or lease.lease_id not in legacy
            or lease.role != "agent"
            or lease.pending_worker_cleanup is not None
            or not lease.gpu_uuids
            or not lease.host_pid
            or not lease.host_start_ticks
            or not lease.pid_namespace
            or not lease.boot_id
            or lease.boot_id == "unknown-boot"
            or not lease.nspids
            or lease.nspids[0] != lease.host_pid
            or len(set(lease.gpu_uuids)) != lease.gpus_requested
            or not self._elapsed(lease)
            or lease.delivery != "confirmed"
            or not all(
                u in self._gpus
                and self._gpus[u].lease_evidence.get("last_lease_id") == lease.lease_id
                and self._gpus[u].lease_evidence.get("boot_id") == lease.boot_id
                for u in lease.gpu_uuids
            )
            or lease.gpu_indices != [self._gpus[u].index for u in lease.gpu_uuids]
        ):
            return
        reason = "ttl_expired" if lease.ttl_s is not None else "heartbeat_timeout"
        if (
            lease.recovery_hold == "expired_ownership_uncertain"
            and (len(lease.gpu_uuids) > 1 or lease.slots_held)
            and lease.end_reason is None
        ):
            # restore_resources already verified the complete ownership set.
            self._release_granted_locked(
                lease,
                final_status="expired",
                quality=lease.quality,
                reason=reason,
                worker_deadline=True,
            )
            return
        if (
            lease.recovery_hold
            or lease.end_reason not in (reason, "deadline_elapsed_offline")
            or lease.released_at is None
            or len(lease.gpu_uuids) != 1
        ):
            return
        gpu = self._gpus[lease.gpu_uuids[0]]
        if (
            gpu.lease_id
            or gpu.pending_lease_id
            or gpu.partial_holder_lease_id
            or gpu.fences.get("watchdog-return") != lease.lease_id
            or gpu.lease_evidence.get("cleanup") != "unverified"
        ):
            return
        del gpu.fences["watchdog-return"]
        gpu.device_epoch += 1
        if not gpu.fences:
            gpu.status = (
                "EXTERNAL_BUSY" if gpu.external_busy_until is not None else "IDLE"
            )
        lease.pending_worker_cleanup = (gpu.uuid,)
        self._pending_workers[lease.lease_id] = lease
        self._journal.append(
            "worker_booking_reconciled", lease_id=lease.lease_id, gpu_uuids=[gpu.uuid]
        )

    def _recover(self) -> None:
        if self._fleet_host:
            # Consult the journal only for retained pre-upgrade worker holds.
            legacy: set[str] = set()
            if any(
                lease.status == "expired"
                and lease.role == "agent"
                and lease.pending_worker_cleanup is None
                and (
                    lease.recovery_hold == "expired_ownership_uncertain"
                    or any(
                        g.fences.get("watchdog-return") == lease.lease_id
                        for g in self._gpus.values()
                    )
                )
                for lease in self._leases.values()
            ):
                legacy_fn = getattr(self._store, "legacy_worker_expiries", None)
                legacy = legacy_fn() if callable(legacy_fn) else set()
            with self._transition():
                for lease in self._leases.values():
                    self._recover_worker_expiry_locked(lease, legacy)
        if self._fleet_host and not any(
            lease.status in {"granted", "queued"} or lease.recovery_hold
            for lease in self._leases.values()
        ):
            # Membership and persisted fences survive independently of a driver
            # sample. With no owners to reconcile the normal monitor can supply
            # the first observation. A claim always does fresh grant checks.
            with self._transition():
                self._journal.append(
                    "run_recovered",
                    run_id=self.run_id,
                    state=self._lifecycle,
                    awaiting_observation=list(self._gpu_order),
                )
            return
        # Startup is single-threaded. Gather fresh evidence before committing
        # any admission decisions, even when the last writer stopped normally.
        try:
            if self._monitor and self._gpu_order:
                started = time.monotonic()
                readings, _, _ = self._monitor.read(
                    self._gpu_order,
                    lambda: self._probe_after(self._gpu_order, started, bulk=True),
                    {u: g.device_epoch for u, g in self._gpus.items()},
                    dict.fromkeys(self._gpu_order, started),
                    {u: g.index for u, g in self._gpus.items()},
                )
            else:
                readings = (
                    self._gpu_provider.probe_all(self._gpu_order)
                    if self._gpu_order
                    else {}
                )
        except TelemetryError:
            readings = {}
        now = self._clock()
        busy: set[str] = set()
        unverifiable: set[str] = set()
        for uuid, gpu in self._gpus.items():
            sample = readings.get(uuid)
            if sample is None or sample.uuid != uuid or sample.index != gpu.index:
                busy.add(uuid)
                unverifiable.add(uuid)
                continue
            gpu.memory_used_mib = sample.memory_used_mib
            gpu.utilization_pct = sample.utilization_pct
            gpu.process_count = len(sample.processes)
            if not self._fleet_host and not is_telemetry_idle(
                sample,
                profile="normal",
                clean_vram=False,
                clean_vram_max_mib=self._config.clean_vram_max_mib,
                normal_idle_max_mib=self._config.normal_idle_max_mib,
                ignore_pids=set(),
                expected_signal_mib=0,
            ):
                busy.add(uuid)

        with self._transition():
            for lease in self._leases.values():
                if (
                    lease.status not in ("granted", "queued")
                    and not lease.recovery_hold
                ):
                    continue
                owner = self._owner_status(lease)
                if lease.status == "queued":
                    # Provisional handoff was never a grant. No CUDA handle or
                    # slot reservation from that operation can be reused.
                    self._discard_provisional_locked(lease)
                    if (
                        self._lifecycle == "stopped"
                        or lease.delivery != "confirmed"
                        or owner == "stale"
                        or self._elapsed(lease, queued=True)
                    ):
                        self._remove_from_queue_locked(lease, final_status="cancelled")
                        continue
                    if owner == "unknown":
                        lease.recovery_hold = "waiter_unverified"
                    elif any(u in busy for u in lease.partial_gpu_uuids):
                        lease.recovery_hold = "partial_device_unverified"
                    else:
                        lease.recovery_hold = None
                elif self._expire_worker_locked(lease):
                    # The startup probe may have crossed the original deadline.
                    continue
                elif (
                    self._fleet_host
                    and lease.role == "agent"
                    and (
                        lease.recovery_hold == "authorization_lost"
                        or lease.status == "expired"
                    )
                ):
                    # An independent withdrawal or ambiguous legacy hold must
                    # not become an apparent timer-only return on a later boot.
                    pass
                elif lease.delivery == "pending":
                    # The claim handler had not yet started the socket reply.
                    self._release_granted_locked(
                        lease,
                        final_status="cancelled",
                        quality=lease.quality,
                        reason="unacknowledged_grant",
                    )
                    continue
                else:
                    unsafe_device = any(u in busy for u in lease.gpu_uuids)
                    rebooted = not self._same_boot(lease) and owner == "stale"
                    worker = self._fleet_host and lease.role == "agent"
                    uncertain_time = (rebooted and lease.ttl_s is None) or (
                        lease.granted_at is not None and now < lease.granted_at
                    )
                    if worker and uncertain_time:
                        # Keep an uncertain owner under the original deadline.
                        # A boot change cannot manufacture an earlier timer.
                        lease.recovery_hold = "owner_unverified"
                    elif not worker and (
                        lease.status == "expired"
                        or self._elapsed(lease)
                        or uncertain_time
                    ):
                        if (
                            self._fleet_host
                            or unsafe_device
                            or (
                                lease.slots_held
                                and owner == "unknown"
                                and lease.ttl_s is None
                            )
                        ):
                            # Expiry removes all authorization immediately, even
                            # when live evidence still precludes reallocation.
                            lease.status = "expired"
                            lease.recovery_hold = "expired_ownership_uncertain"
                        else:
                            self._release_granted_locked(
                                lease,
                                final_status="expired",
                                quality=lease.quality,
                                reason="deadline_elapsed_offline",
                            )
                            continue
                    elif lease.recovery_hold == "authorization_lost":
                        pass
                    elif lease.delivery == "sending":
                        lease.recovery_hold = "reply_unconfirmed"
                    elif any(uuid in unverifiable for uuid in lease.gpu_uuids):
                        lease.recovery_hold = "telemetry_unavailable"
                    elif lease.ttl_s is None and owner != "verified":
                        lease.recovery_hold = "owner_unverified"
                    else:
                        # Manual reservations intentionally outlive their CLI.
                        # Never extend their absolute or boot-relative budget.
                        lease.recovery_hold = None
                        if (
                            (unsafe_device or worker)
                            and owner == "verified"
                            and lease.host_pid is not None
                        ):
                            descendants = self._lease_descendants(
                                lease.host_pid,
                                lease.host_start_ticks,
                                lease.pid_namespace,
                                lease.nspids,
                            )

                            if any(
                                proc.pid not in descendants
                                for uuid in lease.gpu_uuids
                                for proc in readings[uuid].processes
                            ):
                                lease.quality = "degraded"
                                lease.contended = True
                self._journal.append(
                    "lease_reconciled",
                    lease_id=lease.lease_id,
                    status=lease.status,
                    owner_verification=owner,
                    recovery_hold=lease.recovery_hold,
                )
            for uuid in busy:
                gpu = self._gpus[uuid]
                if not self._fleet_host and gpu.lease_id is None and not gpu.fences:
                    gpu.status = "EXTERNAL_BUSY"
                    gpu.external_busy_until = max(
                        gpu.external_busy_until or 0,
                        now + self._config.external_busy_cooldown_s,
                    )
                    gpu.device_epoch += 1
            self._journal.append(
                "run_recovered",
                run_id=self.run_id,
                state=self._lifecycle,
                unavailable_gpus=sorted(busy),
            )
        self._dispatch_queue()

    def confirm_claim(self, lease_id: str) -> None:
        """Record successful delivery of the original granted or queued response."""
        with self._transition():
            lease = self._leases.get(lease_id)
            if (
                lease is not None
                and lease.delivery == "sending"
                and lease.status in ("queued", "granted")
            ):
                lease.delivery = "confirmed"
                self._journal.append("lease_reply_confirmed", lease_id=lease_id)

    def _discard_provisional_locked(self, lease: LeaseRecord) -> None:
        for gpu in self._gpus.values():
            if gpu.pending_lease_id == lease.lease_id:
                gpu.pending_lease_id = None
                gpu.device_epoch += 1
        for slot in lease.slots_held:
            self._slots[slot].allocations.pop(lease.lease_id, None)
        lease.slots_held.clear()

    def _init_gpus(self) -> None:
        try:
            discovered = self._gpu_provider.discover_gpus()
        except TelemetryError:
            if not self._fleet_host:
                raise
            discovered = []
        by_norm: dict[str, tuple[int, str]] = {
            normalize_uuid(uuid): (idx, uuid) for idx, uuid in discovered
        }
        by_index: dict[int, tuple[int, str]] = {
            idx: (idx, uuid) for idx, uuid in discovered
        }
        excluded_norms = {
            normalize_uuid(str(item)) for item in self._config.excluded_gpus
        }
        excluded_indices = {
            int(str(item).strip())
            for item in self._config.excluded_gpus
            if str(item).strip().isdigit()
        }

        eligible = (
            self._config.eligible_gpus
            if self._config.eligible_gpus is not None
            else ["all"]
        )
        selected: list[tuple[int, str]] = []
        if any(str(item).strip().lower() == "all" for item in eligible):
            selected = list(discovered)
        else:
            seen: set[str] = set()
            for item in eligible:
                stripped = str(item).strip()
                resolved: tuple[int, str] | None = None
                if stripped.isdigit() and int(stripped) in by_index:
                    resolved = by_index[int(stripped)]
                elif normalize_uuid(stripped) in by_norm:
                    resolved = by_norm[normalize_uuid(stripped)]
                if (
                    resolved is None
                    and self._fleet_host
                    and stripped.startswith("GPU-")
                ):
                    # A committed allocation survives absence or driver outages.
                    # Negative indices are never exposed as a selectable alias.
                    resolved = (-1, stripped)
                if resolved is not None and resolved[1] not in seen:
                    seen.add(resolved[1])
                    selected.append(resolved)

        pins_by_norm: dict[str, PinConfig] = {
            normalize_uuid(u): pin for u, pin in self._config.pins.items()
        }

        for idx, uuid in selected:
            norm = normalize_uuid(uuid)
            if norm in excluded_norms or idx in excluded_indices:
                continue
            record = GpuDeviceRecord(
                uuid=uuid,
                index=idx,
                pin=pins_by_norm.get(norm),
            )
            self._gpus[uuid] = record
            self._gpu_order.append(uuid)
            self._uuid_by_norm[norm] = uuid
            if idx >= 0:
                self._uuid_by_index[idx] = uuid

    @property
    def config(self) -> GpuServeConfig:
        """Return the service configuration."""
        return self._config

    @property
    def run_id(self) -> str:
        """Return the run identifier."""
        return self._config.run_id

    @property
    def signal_controller(self) -> SignalController:
        """Return the per-GPU signal lock controller."""
        return self._signals

    @property
    def journal(self) -> EventJournal:
        """Return the append-only event journal."""
        return self._journal

    def start_background(self) -> None:
        """Start the background telemetry, expiry, and standby reconciliation thread."""
        with self._lock:
            if self._bg_thread is not None and self._bg_thread.is_alive():
                return
            self._bg_stop.clear()
            self._bg_thread = threading.Thread(
                target=self._background_loop,
                name=f"heming-run-mgr-monitor-{self._config.run_id[:12]}",
                daemon=True,
            )
            self._bg_thread.start()

    def stop_background(self) -> None:
        """Stop the background monitor thread and release all standby signals."""
        self._bg_stop.set()
        self._bg_wake.set()
        thread = self._bg_thread
        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
        ):
            thread.join(timeout=5.0)
        self._bg_thread = None

    def physical_checkpoint(self) -> dict[str, dict[str, Any]]:
        """Collect only device-owned state for an exclusive scheduler change."""
        with self._lock:
            if not self._fleet_host or not self._handoff:
                raise StateError(409, "transfer_pending")
            return {
                u: {
                    "index": g.index,
                    "device_epoch": g.device_epoch,
                    "external_busy_until": g.external_busy_until,
                    "device_health": self._admission[u].device.model_dump(),
                    "fences": dict(g.fences),
                }
                for u, g in self._gpus.items()
            }

    def inherit_physical(self, checkpoints: dict[str, dict[str, Any]]) -> None:
        """Adopt physical holds once, starting with fresh eligibility evidence."""
        with self._transition():
            for u, row in checkpoints.items():
                gpu = self._gpus[u]

                if row and gpu.device_epoch < row["device_epoch"]:
                    if (
                        gpu.lease_id
                        or gpu.pending_lease_id
                        or gpu.partial_holder_lease_id
                    ):
                        raise StorageError("unsettled device during transfer")
                    gpu.device_epoch = row["device_epoch"]
                    gpu.external_busy_until = row["external_busy_until"]
                    self._admission[u].device = DeviceHealth.model_validate(
                        row.get("device_health", {})
                    )
                    gpu.fences = dict(row["fences"])
                    gpu.status = (
                        "FENCED"
                        if gpu.fences
                        else ("EXTERNAL_BUSY" if gpu.external_busy_until else "IDLE")
                    )
                self._sync_signal(gpu)
                if self._signal_active(gpu) and gpu.status == "IDLE":
                    gpu.status = "STANDBY"

    @contextlib.contextmanager
    def handoff(self, *, retire: bool = True, settle: bool = True) -> Iterator[None]:
        """Suspend new signals and maintenance until an ownership transfer ends.

        Notes
        -----
        The host serializes reservations and new requests. Bump device epochs
        before waiting for signal operations so a delayed update cannot commit.
        """
        self.reconcile_worker_cleanup()
        with self._transition():
            if self._pending_workers:
                raise StateError(409, "cleanup_unverified")
            if (
                self._handoff
                or self._recovering
                or any(a.device.probing for a in self._admission.values())
                or retire
                and any(WORKAROUND_OWNER in g.fences for g in self._gpus.values())
            ):
                raise StateError(409, "allocation_fenced")
            if self._queue or any(
                g.lease_id or g.pending_lease_id or g.partial_holder_lease_id
                for g in self._gpus.values()
            ):
                # A rejected transfer must not invalidate a running reserved lease's
                # retained-memory proof or change an active worker's signals.
                raise StateError(409, "outstanding_claims")
            self._handoff = True
            for gpu in self._gpus.values():
                gpu.device_epoch += 1
        try:
            if not retire:
                # Wait out effects started under the old epoch without dropping
                # healthy handles that belong to this same physical authority.
                for uuid in sorted(self._gpu_order):
                    with self._signals.gpu_lock(uuid), self._lock:
                        self._sync_signal(self._gpus[uuid])
                        if self._admission[uuid].sm_fault:
                            raise StateError(409, "signal_unverified")
                yield
                return
            settling = [
                u for u in self._gpu_order if self._signal_active(self._gpus[u])
            ]
            for uuid in self._gpu_order:
                if self._signals.release_with_lock(uuid) is not None:
                    raise StateError(409, "signal_unverified")
                with self._lock:
                    gpu = self._gpus[uuid]
                    self._sync_signal(gpu)
                    if gpu.status == "STANDBY":
                        gpu.status = "IDLE"
            # The driver may still report the final owned pulse. The caller
            # must independently verify raw idleness before committing a transfer.
            deadline = self._mono() + self._config.clean_vram_timeout_s
            while settle and settling and self._mono() < deadline:
                again = []
                for uuid in settling:
                    since, sample = self._probe_device(uuid)
                    if (
                        sample
                        and not sample.processes
                        and not fleet_idle(sample, uuid, self._gpus[uuid].index, since)
                    ):
                        again.append(uuid)
                settling = again
                if settling:
                    time.sleep(self._admission[uuid].policy.health.signal_poll_seconds)
            yield
        finally:
            with self._lock:
                self._handoff = False
                self._bg_wake.set()

    def _background_loop(self) -> None:
        interval = (
            self._policy.health.scan_interval_seconds
            if self._policy
            else max(0.05, self._config.monitor_interval_s)
        )
        while not self._bg_stop.is_set():
            with contextlib.suppress(Exception):
                self.expire_stale_leases()
                self.reconcile_telemetry()
                if self._fleet_host:
                    self.reconcile_returns()
                self.reconcile_standby_signals()
            self._bg_wake.wait(timeout=interval)
            self._bg_wake.clear()

    def _current_lifecycle_locked(self) -> LifecycleState:
        return self._lifecycle

    def _active_lease_count_locked(self) -> int:
        return sum(1 for lease in self._leases.values() if lease.status == "granted")

    def _effective_state_locked(self) -> EffectiveState:
        if self._lifecycle == "stopped":
            return "stopped"
        if self._lifecycle == "paused":
            return "paused"
        if self._lifecycle == "draining":
            return "draining"
        if self._active_lease_count_locked() == 0 and not self._queue:
            return "paused"
        return "active"

    def _resolve_gpu_ref_locked(self, ref: int | str) -> str | None:
        if isinstance(ref, int):
            return self._uuid_by_index.get(ref)
        stripped = str(ref).strip()
        if stripped.isdigit():
            return self._uuid_by_index.get(int(stripped))
        return self._uuid_by_norm.get(normalize_uuid(stripped))

    def _compatible_gpus_locked(self, lease: LeaseRecord) -> list[str]:
        """Return ordered eligible GPU UUIDs compatible with ``lease`` constraints."""
        if self._fleet_host:
            order = self._config.gpu_order
            base = list(
                self._gpu_order
                if order is None
                else (
                    order.reserved
                    if lease.role == self._reserved_role
                    else order.workers
                )
            )
            if lease.requested_gpu_uuids is not None:
                base = [u for u in base if u in lease.requested_gpu_uuids]
        elif lease.requested_gpu_uuids is not None:
            base = list(lease.requested_gpu_uuids)
        else:
            base = list(self._gpu_order)

        if lease.eligible_uuids is not None:
            allowed_norms = {normalize_uuid(u) for u in lease.eligible_uuids}
            base = [u for u in base if normalize_uuid(u) in allowed_norms]

        result: list[str] = []
        for uuid in base:
            if normalize_uuid(uuid) in lease.exclude_uuids:
                continue
            gpu = self._gpus.get(uuid)
            if gpu is None:
                continue
            if not gpu.matches_pin(
                lease.role, lease.holder, reserved_role=self._reserved_role
            ):
                continue
            result.append(uuid)
        return result

    def _candidate_order_key_locked(
        self, lease: LeaseRecord, uuid: str
    ) -> tuple[int, int, int, int]:
        gpu = self._gpus[uuid]
        is_partial = 0 if gpu.partial_holder_lease_id == lease.lease_id else 1
        # Prefer GPUs pinned specifically to this caller/role so unpinned GPUs stay flexible.
        pin_score = (
            0
            if (
                gpu.pin is not None
                and gpu.matches_pin(
                    lease.role, lease.holder, reserved_role=self._reserved_role
                )
            )
            else 1
        )
        # Prefer IDLE over STANDBY when clean_vram isn't forcing teardown, avoiding signal churn.
        standby_score = 0 if gpu.status == "IDLE" else 1
        return (is_partial, pin_score, standby_score, gpu.index)

    def _resolve_process_anchor(
        self, req: ClaimRequest
    ) -> tuple[int | None, int | None, str | None, str | None, tuple[int, ...]]:
        """Resolve verified host PID, start_ticks, boot_id, PID namespace, and NSpid chain."""
        host_boot_id = self._proc.boot_id()
        # Prefer SO_PEERCRED host PID when available since Linux automatically translates
        # container PIDs into the host daemon's PID namespace.
        candidate_pid: int | None = req.peer_host_pid
        if candidate_pid is None and req.pid is not None and req.pid > 0:
            candidate_pid = req.pid
        if candidate_pid is None or candidate_pid <= 0:
            return None, req.start_ticks, host_boot_id, None, ()

        proc = self._proc.read_process(candidate_pid)
        if proc is None:
            return candidate_pid, req.start_ticks, host_boot_id, None, ()

        # If caller explicitly supplied a host-namespace PID (for example admin.sock
        # service supervising a different PID) with matching start_ticks, honor it.
        if (
            req.from_admin_socket
            and req.pid is not None
            and req.pid > 0
            and req.pid != candidate_pid
        ):
            explicit = self._proc.read_process(req.pid)
            if explicit is not None and (
                req.start_ticks is None or explicit.start_ticks == req.start_ticks
            ):
                proc = explicit

        return (
            proc.pid,
            proc.start_ticks,
            host_boot_id,
            proc.pid_namespace,
            proc.nspids,
        )

    # ------------------------------------------------------------------
    # Query APIs
    # ------------------------------------------------------------------

    def get_health(self, *, version: str) -> dict[str, Any]:
        """Return payload for ``GET /v1/health``."""
        with self._lock:
            return {
                "service": "heming-gpu-pool",
                "version": version,
                "run_id": self._config.run_id,
                "state": self._lifecycle,
                "effective_state": self._effective_state_locked(),
                "pid": os.getpid(),
            }

    def get_status(self) -> dict[str, Any]:
        """Return payload for ``GET /v1/status``."""
        self._settle_worker_deadlines()
        with self._lock:
            gpus = [self._gpus[u].to_status_dict() for u in self._gpu_order]
            if self._admission:
                wall, mono = self._clock(), time.monotonic()
                for u, row in zip(self._gpu_order, gpus):
                    row["admission"] = self._admission[u].status(
                        self._gpus[u], wall, mono, reserved_role=self._reserved_role
                    )
                    a = self._admission[u]
                    row["admission"]["recovery"] = a.device.summary(
                        a.policy.health, running=u in self._recovering
                    )
                    row["admission"]["policy_revision"] = a.policy.fingerprint
                    if u in self._unverified:
                        for role in (
                            "worker",
                            "reserved",
                            "profile",
                            "strict",
                            "green",
                        ):
                            row["admission"][role + "_eligible"] = False
                            row["admission"][role + "_reason"] = (
                                "reservation_unverified"
                            )
            slots = {
                name: slot.to_status_dict()
                for name, slot in sorted(self._slots.items())
            }
            leases = [
                lease.to_status_summary()
                for lease in self._leases.values()
                if lease.status == "granted"
                or (lease.status == "expired" and lease.recovery_hold)
            ]
            return {
                "run_id": self._config.run_id,
                "state": self._lifecycle,
                "effective_state": self._effective_state_locked(),
                "gpus": gpus,
                "slots": slots,
                "leases": leases,
                "queue_depth": len(self._queue),
            }

    def physical_evidence(self) -> dict[str, dict[str, Any]]:
        """Read consistent host-only maintenance evidence without process IDs."""
        self._settle_worker_deadlines()
        with self._lock:
            pending: dict[str, list[str]] = {u: [] for u in self._gpus}
            for lease in self._pending_workers.values():
                for u in lease.pending_worker_cleanup or ():
                    pending[u].append(lease.lease_id)
            return {
                uuid: {
                    **gpu.lease_evidence,
                    "pending_worker_cleanup": sorted(pending[uuid]),
                    "active_leases": int(gpu.lease_id is not None),
                    "lease_state": self._leases[last].status
                    if (last := gpu.lease_id or gpu.lease_evidence.get("last_lease_id"))
                    in self._leases
                    else None,
                    "fences": dict(gpu.fences),
                }
                for uuid, gpu in self._gpus.items()
            }

    def _workaround_reason(
        self, gpu: GpuDeviceRecord, *, health_probe: bool = False
    ) -> str:
        """Check scheduler ownership, independently of final idle verification."""
        if (
            not self._fleet_host
            or self._failed
            or self._handoff
            or self._lifecycle == "stopped"
        ):
            return "authority_unavailable"
        if not self._boot_id or self._boot_id == "unknown-boot":
            return "unknown_boot"
        if gpu.lease_id or gpu.pending_lease_id:
            return "lease_active"
        if any(
            gpu.uuid in (lease.pending_worker_cleanup or ())
            for lease in self._pending_workers.values()
        ):
            return "worker_exit_unverified"
        a = self._admission.get(gpu.uuid)
        if (
            a
            and not health_probe
            and WORKAROUND_OWNER not in gpu.fences
            and (a.device.blocked or gpu.uuid in self._recovering)
        ):
            return "health_hold"
        if a and a.fault == "settling" and time.monotonic() < a.settling_until:
            return "signal_settling"
        last = gpu.lease_evidence.get("last_lease_id")
        for owner, reason in gpu.fences.items():
            if owner in ("operator", WORKAROUND_OWNER):
                continue
            if last and (
                (owner == "watchdog" and reason == "forced:" + last)
                or (owner == "watchdog-return" and reason == last)
            ):
                continue
            return "scope_unresolved"
        if last:
            lease = self._leases.get(last)
            if (
                not lease
                or lease.status not in ("released", "expired")
                or lease.recovery_hold
                or lease.slots_held
                or gpu.uuid not in lease.gpu_uuids
            ):
                return "scope_unresolved"
            if gpu.lease_evidence.get("cleanup") != "verified" and not (
                gpu.fences.get("watchdog") == "forced:" + last
                or gpu.fences.get("watchdog-return") == last
            ):
                return "scope_unresolved"
        if WORKAROUND_OWNER in gpu.fences and self._signal_active(gpu):
            return "signal_unverified"
        return "eligible"

    def workaround_snapshot(self, uuid: str) -> dict[str, Any] | None:
        """Read host-only admission evidence for one exact physical UUID.

        Returns
        -------
        dict or None
            The current epoch and blockers, or None outside this pool. No
            observation confers authority to dispatch without a matching hold.
        """
        with self._lock:
            gpu = self._gpus.get(uuid)
            if not gpu or not self._fleet_host:
                return None
            last = gpu.lease_evidence.get("last_lease_id")
            reason = self._workaround_reason(gpu)
            lease = self._leases.get(last) if last else None
            epoch, sampled, inactive = self._ordinary.get(uuid, (-1, 0.0, False))
            fresh = (
                gpu.device_epoch == epoch
                and 0
                <= time.monotonic() - sampled
                <= self._admission[uuid].policy.health.sample_max_age_seconds
            )
            result = {
                "gpu_uuid": uuid,
                "index": gpu.index,
                "boot_id": self._boot_id,
                "device_epoch": gpu.device_epoch,
                "ordinary_sample_at": sampled if fresh else None,
                "ordinary_inactive": fresh and inactive,
                "last_lease_id": last,
                "active_leases": int(gpu.lease_id is not None),
                "queue_depth": len(self._queue),
                "fences": dict(gpu.fences),
                "incident_id": gpu.fences.get(WORKAROUND_OWNER),
                "signal_bytes": gpu.signal_bytes,
                "signal_generation": self._signal_generations.get(uuid),
                "signal_active": self._signal_active(gpu),
                "sm_active": self._admission[uuid].sm_active
                if uuid in self._admission
                else False,
                "utilization_pct": gpu.utilization_pct,
                "memory_used_mib": gpu.memory_used_mib,
                "process_count": gpu.process_count
                - (gpu.signal_process_count if self._signal_active(gpu) else 0),
                "cleanup": gpu.lease_evidence.get("cleanup", "unused"),
            }
        # A target or historical byte count cannot prove that this process
        # still owns the same allocation. Check the lifetime outside the lock.
        signal = self._signals.backend.snapshot(uuid)
        proof = signal.proof
        result["signal_verified"] = (
            not signal.sm_fault
            and signal.sm_active == result["sm_active"]
            and signal.vram_bytes == result["signal_bytes"]
            and (
                not signal.vram_bytes
                or bool(
                    proof
                    and proof.get("generation") == result["signal_generation"]
                    and proof.get("vram_bytes") == signal.vram_bytes
                    and verify_proof(proof, uuid)
                )
            )
        )
        if not result["signal_verified"] and reason == "eligible":
            reason = "signal_unverified"
        # Expiry or loss of a heartbeat alone is not proof of process exit.
        # Do not inspect /proc while holding the admission lock.
        if (
            reason == "eligible"
            and lease
            and lease.role == "agent"
            and result["cleanup"] != "verified"
            and not self._worker_exited(lease)
        ):
            reason = "worker_exit_unverified"
        return {**result, "eligible": reason == "eligible", "reason": reason}

    def _worker_exited(self, lease: LeaseRecord) -> bool:
        if not lease.host_pid or lease.host_start_ticks is None:
            return False
        if not self._boot_id or self._boot_id == "unknown-boot":
            return False
        if not self._same_boot(lease):
            return bool(lease.boot_id and lease.boot_id != "unknown-boot")
        try:
            current = self._proc.read_process(lease.host_pid)
            if current:
                return (
                    current.pid == lease.host_pid
                    and current.start_ticks != lease.host_start_ticks
                )
            # An unreadable /proc is ambiguous. Only the physical authority's
            # reader can independently prove exit in the host namespace.
            confirm = getattr(self._proc, "confirmed_exit", None)
            return confirm is not None and confirm(lease.host_pid) is True
        except (OSError, ValueError):
            return False

    def get_queue(self) -> dict[str, Any]:
        """Return payload for ``GET /v1/queue``."""
        self._settle_worker_deadlines()
        with self._lock:
            self._queue.sort(key=lambda item: item.sort_key())
            return {
                **(
                    {
                        "gpus": [
                            {
                                "uuid": u,
                                "admission": a.status(
                                    self._gpus[u], self._clock(), time.monotonic()
                                ),
                            }
                            for u, a in self._admission.items()
                        ]
                    }
                    if self._admission
                    else {}
                ),
                "queue": [
                    entry.to_queue_dict(idx) for idx, entry in enumerate(self._queue)
                ],
            }

    def get_audit(self) -> dict[str, Any]:
        """Return payload for ``GET /v1/audit`` (host admin only)."""
        self._settle_worker_deadlines()
        with self._lock:
            return {
                "run_id": self._config.run_id,
                "state": self._lifecycle,
                "devices": [self._gpus[u].to_audit_dict() for u in self._gpu_order],
            }

    def get_slots(self) -> dict[str, Any]:
        """Return payload for ``GET /v1/slots``."""
        self._settle_worker_deadlines()
        with self._lock:
            return {
                "slots": {
                    name: slot.to_status_dict()
                    for name, slot in sorted(self._slots.items())
                }
            }

    def get_slot(self, name: str) -> dict[str, Any]:
        """Return payload for ``GET /v1/slots/{name}``."""
        self._settle_worker_deadlines()
        with self._lock:
            slot = self._slots.get(name)
            if slot is None:
                raise StateError(404, "not_found", f"Unknown slot: {name}")
            return {"name": slot.name, **slot.to_status_dict()}

    def set_slot(self, name: str, capacity: int) -> dict[str, Any]:
        """Create or update a countable slot capacity (admin only)."""
        if self._fleet_host and name == self._reserved_slot_name:
            raise StateError(403, "derived_capacity")
        if not name or not name.strip():
            raise StateError(400, "invalid_request", "Slot name must be non-empty")
        if isinstance(capacity, bool) or capacity < 0:
            raise StateError(
                400, "invalid_request", "Slot capacity must be a non-negative integer"
            )
        with self._transition():
            slot = self._slots.get(name)
            if slot is None:
                slot = SlotRecord(name=name, capacity=capacity)
                self._slots[name] = slot
            else:
                slot.capacity = capacity
            self._journal.append("slot_updated", name=name, capacity=capacity)
            result = {"name": slot.name, **slot.to_status_dict()}
        self._dispatch_queue()
        return result

    def delete_slot(self, name: str) -> dict[str, Any]:
        """Delete an unused countable slot (admin only)."""
        if self._fleet_host and name == self._reserved_slot_name:
            raise StateError(403, "derived_capacity")
        with self._transition():
            slot = self._slots.get(name)
            if slot is None:
                raise StateError(404, "not_found", f"Unknown slot: {name}")
            if slot.in_use > 0:
                raise StateError(409, "busy", f"Slot {name} is currently in use")
            del self._slots[name]
            self._journal.append("slot_deleted", name=name)
            return {"name": name, "deleted": True}

    def get_lease(
        self,
        lease_id: str,
        *,
        caller_id: str,
        from_admin: bool,
    ) -> dict[str, Any]:
        """Return payload for ``GET /v1/leases/{lease_id}``."""
        with self._lock:
            lease = self._leases.get(lease_id)
            if lease is None:
                raise StateError(404, "not_found", f"Unknown lease: {lease_id}")
            if not from_admin and lease.holder != caller_id:
                raise StateError(
                    403, "forbidden", "Cannot inspect another agent's lease"
                )
            expired = lease.status in {"queued", "granted"} and self._elapsed(
                lease, queued=lease.status == "queued"
            )
        if expired:
            self.expire_stale_leases()
        with self._lock:
            pos: int | None = None
            if lease.status == "queued":
                self._queue.sort(key=lambda item: item.sort_key())
                for idx, entry in enumerate(self._queue):
                    if entry.lease_id == lease_id:
                        pos = idx
                        break
            return lease.to_detail_dict(position=pos)

    # ------------------------------------------------------------------
    # Lease Acquisition, Queueing, Heartbeat, Contention, Release, Cancel
    # ------------------------------------------------------------------

    def claim_lease(
        self,
        req: ClaimRequest,
        *,
        queue_deadline: float | None = None,
        worker_scope: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Create and attempt to grant (or enqueue) a resource lease.

        Parameters
        ----------
        req
            Validated claim from the current caller.
        queue_deadline
            Absolute acquisition cutoff, independent of the grant lifetime.
        worker_scope
            Physical authority's verified attachment and allocation for this
            worker. Only the host supplies this private argument.

        Returns
        -------
        tuple[int, dict[str, Any]]
            ``(200, granted_payload)`` when granted or ``(202, queued_payload)``
            when queued.

        Raises
        ------
        StateError
            On ``400`` invalid request, ``403`` forbidden, ``409`` busy/unsatisfiable/
            run_draining/run_paused, or ``503`` stopping.
        """
        self._settle_worker_deadlines()
        if not req.from_admin_socket and req.role != "agent":
            raise StateError(
                403, "forbidden", f"role={req.role!r} requires admin socket"
            )
        if req.role not in self._role_priorities:
            raise StateError(400, "invalid_request", f"Unsupported role: {req.role!r}")
        if req.idle_profile not in ("normal", "strict"):
            raise StateError(
                400,
                "invalid_request",
                f"Unsupported idle_profile: {req.idle_profile!r}",
            )
        if req.gpus < 0:
            raise StateError(400, "invalid_request", "gpus must be >= 0")

        slots_req: dict[str, int] = {}
        if req.slots:
            for sname, scount in req.slots.items():
                if isinstance(scount, bool) or scount <= 0:
                    raise StateError(
                        400,
                        "invalid_request",
                        f"Slot count for {sname!r} must be positive",
                    )
                slots_req[str(sname)] = int(scount)

        if self._fleet_host:
            if (
                type(req.allow_yellow) is not bool
                or req.allow_yellow
                and (
                    req.role != "agent"
                    or req.profile
                    or not self._config.worker_allow_yellow.get(req.holder, True)
                )
            ):
                raise StateError(403, "yellow_forbidden")
            if req.role == "agent" and self._reserved_slot_name in slots_req:
                raise StateError(403, "reserved_capacity")
            if req.role == self._reserved_role and (
                req.holder != self._reserved_role
                or req.gpus != 1
                or slots_req != {self._reserved_slot_name: 1}
                or not req.clean_vram
                or req.idle_profile != "strict"
            ):
                raise StateError(403, "invalid_reserved_claim")

        if req.queue_timeout_s is not None and (
            not math.isfinite(req.queue_timeout_s) or req.queue_timeout_s <= 0
        ):
            raise StateError(
                400, "invalid_request", "queue_timeout_s must be finite and positive"
            )
        if req.ttl_s is not None:
            if not math.isfinite(req.ttl_s) or req.ttl_s <= 0:
                raise StateError(400, "invalid_request", "ttl_s must be positive")
            if req.ttl_s > self._config.max_reserve_ttl_s:
                raise StateError(
                    400,
                    "invalid_request",
                    f"ttl_s={req.ttl_s} exceeds max_reserve_ttl_s={self._config.max_reserve_ttl_s}",
                )

        host_pid, host_ticks, boot_id, pid_ns, nspids = self._resolve_process_anchor(
            req
        )
        if (
            self._fleet_host
            and req.role == "agent"
            and (
                not pid_ns
                or not nspids
                or req.start_ticks != host_ticks
                or req.boot_id != boot_id
            )
        ):
            raise StateError(403, "stale_worker")

        if req.stable_id:
            self._settle_worker_deadlines(req.stable_id)
        with self._transition():
            if self._lifecycle == "stopped":
                raise StateError(503, "service_stopping", "Service is stopping")
            if self._lifecycle == "paused":
                raise StateError(409, "run_paused", "Run is paused")
            if self._lifecycle == "draining" and req.role != self._reserved_role:
                raise StateError(
                    409, "run_draining", "Run is draining; new agent claims rejected"
                )

            # Resolve explicit gpu_ids if provided.
            requested_gpu_uuids: tuple[str, ...] | None = None
            gpus_requested = req.gpus
            if req.gpu_ids is not None:
                resolved_ids: list[str] = []
                for ref in req.gpu_ids:
                    resolved = self._resolve_gpu_ref_locked(ref)
                    if resolved is None:
                        raise StateError(
                            409,
                            "unsatisfiable",
                            f"Requested GPU {ref!r} is not eligible in this run",
                        )
                    if resolved not in resolved_ids:
                        resolved_ids.append(resolved)
                if req.gpus > 0 and req.gpus != len(resolved_ids):
                    raise StateError(
                        400,
                        "invalid_request",
                        f"gpus={req.gpus} does not match len(gpu_ids)={len(resolved_ids)}",
                    )
                gpus_requested = len(resolved_ids)
                requested_gpu_uuids = tuple(resolved_ids)

            if gpus_requested == 0 and not slots_req:
                raise StateError(
                    400,
                    "invalid_request",
                    "Lease must request at least one GPU or slot",
                )

            # Validate requested slots exist and fit within configured capacity.
            for sname, scount in slots_req.items():
                slot = self._slots.get(sname)
                if slot is None or scount > slot.capacity:
                    raise StateError(
                        409,
                        "unsatisfiable",
                        f"Requested slot {sname}={scount} cannot be satisfied",
                    )

            # Resolve exclude_uuids (accepting UUIDs case-insensitively or integer indices).
            exclude_norms: set[str] = set()
            if req.exclude_uuids:
                for excl in req.exclude_uuids:
                    resolved_excl = self._resolve_gpu_ref_locked(excl)
                    if resolved_excl is not None:
                        exclude_norms.add(normalize_uuid(resolved_excl))
                    elif isinstance(excl, str):
                        exclude_norms.add(normalize_uuid(excl))

            eligible_tuple: tuple[str, ...] | None = None
            if req.eligible_uuids is not None:
                eligible_tuple = tuple(req.eligible_uuids)

            lease_id = req.stable_id or f"lease-{uuid_lib.uuid4().hex[:12]}"
            if self._withdrawn.get(lease_id) == req.holder:
                raise StateError(409, "cancelled")
            if lease_id in self._leases:
                prior = self._leases[lease_id]
                if (
                    not req.stable_id
                    or prior.holder != req.holder
                    or prior.intent_digest != req.intent_digest
                    or prior.allow_yellow != req.allow_yellow
                    or prior.expected_hardware != req.expected_hardware
                    or (
                        prior.worker_scope is not None
                        and prior.worker_scope != worker_scope
                    )
                ):
                    raise StateError(409, "conflicting_claim")
                if prior.status == "granted":
                    if self._elapsed(prior):
                        raise StateError(409, "lease_expired")
                    return 200, prior.to_detail_dict()
                if prior.status == "queued":
                    return 202, prior.to_detail_dict()
                raise StateError(409, "busy" if req.nonblock else "closed_claim")
            now, mono = self._clock(), self._mono()
            if req.authorized_until is not None:
                if (
                    self._fleet_host
                    and req.role == "agent"
                    and self._authoring_amendment
                    and req.authorized_until != self._authoring_amendment["cutoff"]
                ):
                    raise StateError(409, "stale_control")
                if (
                    not math.isfinite(req.authorized_until)
                    or req.authorized_until <= now
                ):
                    raise StateError(409, "authoring_closed")
                if queue_deadline is None or queue_deadline > req.authorized_until:
                    queue_deadline = req.authorized_until
            if req.queue_timeout_s:
                end = now + req.queue_timeout_s
                queue_deadline = (
                    min(queue_deadline, end) if queue_deadline is not None else end
                )
            if queue_deadline is not None and (
                not math.isfinite(queue_deadline) or queue_deadline <= now
            ):
                raise StateError(
                    409,
                    "busy"
                    if req.role == self._reserved_role
                    else "acquisition_expired",
                )
            lease = LeaseRecord(
                lease_id=lease_id,
                holder=req.holder,
                role=req.role,
                priority=resolve_role_priority(req.role, self._role_priorities),
                gpus_requested=gpus_requested,
                requested_gpu_uuids=requested_gpu_uuids,
                eligible_uuids=eligible_tuple,
                exclude_uuids=frozenset(exclude_norms),
                profile=req.profile,
                allow_yellow=req.allow_yellow,
                expected_hardware=req.expected_hardware,
                clean_vram=req.clean_vram,
                idle_profile=req.idle_profile,
                slots_requested=slots_req,
                status="queued",
                enqueued_seq=self._seq_counter + 1,
                delivery="pending" if req.track_delivery else "confirmed",
                queue_expires_at=queue_deadline,
                queue_deadline_mono=mono + (queue_deadline - now)
                if queue_deadline is not None
                else None,
                window_id=req.window_id,
                control_epoch=req.control_epoch,
                authorized_until=req.authorized_until,
                authorization_mono=mono + (req.authorized_until - now)
                if req.authorized_until is not None
                else None,
                intent_digest=req.intent_digest,
                enqueued_at=now,
                ttl_s=req.ttl_s,
                note=req.note,
                host_pid=host_pid,
                host_start_ticks=host_ticks,
                boot_id=boot_id,
                pid_namespace=pid_ns,
                nspids=nspids,
                from_admin_socket=req.from_admin_socket,
                worker_scope=deepcopy(worker_scope),
            )
            try:
                validate_worker_scope(lease, self._worker_pool)
            except ValueError:
                # A peer can disappear or change between runtime verification
                # and reading /proc. Refuse the request without failing the store.
                raise StateError(403, "stale_worker") from None

            # Fast-fail unsatisfiable GPU requests before enqueueing.
            if gpus_requested > 0:
                if (
                    self._config.max_gpus is not None
                    and gpus_requested > self._config.max_gpus
                ):
                    raise StateError(
                        409,
                        "unsatisfiable",
                        f"Requested gpus={gpus_requested} exceeds max_gpus={self._config.max_gpus}",
                    )
                compatible = self._compatible_gpus_locked(lease)
                if len(compatible) < gpus_requested:
                    raise StateError(
                        409,
                        "unsatisfiable",
                        f"Only {len(compatible)} compatible GPU(s) remain after filters/exclusions "
                        f"for gpus={gpus_requested}",
                    )

            self._seq_counter = lease.enqueued_seq
            self._leases[lease_id] = lease
            self._queue.append(lease)
            self._queue.sort(key=lambda item: item.sort_key())
            self._journal.append(
                "lease_requested",
                lease_id=lease_id,
                holder=lease.holder,
                role=lease.role,
                gpus=lease.gpus_requested,
                slots=dict(lease.slots_requested),
                clean_vram=lease.clean_vram,
                idle_profile=lease.idle_profile,
            )

        # Attempt immediate scheduling outside the state lock.
        self._dispatch_queue()
        self._settle_worker_deadlines(lease_id)

        with self._transition():
            if lease.status == "granted":
                self._prepare_reply_locked(lease)
                return 200, lease.to_grant_dict()
            if self._admission and lease.status == "queued":
                # Cached busy devices were skipped by the fast path. Refresh
                # observations now as well as on the next periodic pass.
                self._bg_wake.set()
            if req.nonblock and lease.status == "queued":
                self._remove_from_queue_locked(lease, final_status="cancelled")
        if req.nonblock:
            raise StateError(409, "busy", "Requested resources are currently busy")

        # Optional bounded server-side long-poll wait.
        if req.wait_s is not None and req.wait_s > 0:
            wait_budget = min(float(req.wait_s), self._config.long_poll_max_s)
            lease.ready_event.wait(timeout=wait_budget)
            self._settle_worker_deadlines(lease_id)

        with self._transition():
            status_after: str = lease.status
            if lease.status in ("queued", "granted"):
                self._prepare_reply_locked(lease)
            if status_after == "granted":
                return 200, lease.to_grant_dict()
            if status_after == "queued":
                self._queue.sort(key=lambda item: item.sort_key())
                pos = 0
                for idx, entry in enumerate(self._queue):
                    if entry.lease_id == lease.lease_id:
                        pos = idx
                        break
                return 202, lease.to_detail_dict(position=pos)
            if self._current_lifecycle_locked() == "stopped":
                raise StateError(
                    503, "service_stopping", "Service stopped while waiting"
                )
            raise StateError(409, "busy", f"Lease ended with status={status_after}")

    def _prepare_reply_locked(self, lease: LeaseRecord) -> None:
        if lease.delivery == "pending":
            lease.delivery = "sending"
            self._journal.append("lease_reply_started", lease_id=lease.lease_id)

    def _active_gpu_count_locked(self) -> int:
        return sum(
            1
            for gpu in self._gpus.values()
            if gpu.lease_id is not None or gpu.pending_lease_id is not None
        )

    def _release_partial_holds_locked(self, lease: LeaseRecord) -> None:
        if not lease.partial_gpu_uuids:
            return
        self._journal.append(
            "lease_partial_released",
            lease_id=lease.lease_id,
            gpu_uuids=list(lease.partial_gpu_uuids),
        )
        for uuid in list(lease.partial_gpu_uuids):
            gpu = self._gpus.get(uuid)
            if gpu is not None and gpu.partial_holder_lease_id == lease.lease_id:
                gpu.partial_holder_lease_id = None
        lease.partial_gpu_uuids.clear()

    def _enforce_single_head_partials_locked(self) -> None:
        """Guarantee at most one active partial-allocation holder (strictly at index 0)."""
        self._queue.sort(key=lambda item: item.sort_key())
        for idx, entry in enumerate(self._queue):
            if entry.recovery_hold:
                continue
            if idx > 0:
                self._release_partial_holds_locked(entry)
            else:
                if self._lifecycle in ("paused", "stopped"):
                    self._release_partial_holds_locked(entry)
                    continue
                if self._lifecycle == "draining" and entry.role != self._reserved_role:
                    self._release_partial_holds_locked(entry)
                    continue
                # Drop any invalidated partial hold (fenced, externally busy, or leased).
                valid_partials: list[str] = []
                for uuid in entry.partial_gpu_uuids:
                    gpu = self._gpus.get(uuid)
                    if (
                        gpu is not None
                        and self._schedulable(entry, gpu)
                        and gpu.partial_holder_lease_id == entry.lease_id
                        and self._acceptable_status(entry, gpu)
                        and not gpu.fences
                        and gpu.lease_id is None
                        and gpu.pending_lease_id is None
                    ):
                        valid_partials.append(uuid)
                    elif (
                        gpu is not None
                        and gpu.partial_holder_lease_id == entry.lease_id
                    ):
                        gpu.partial_holder_lease_id = None
                entry.partial_gpu_uuids = valid_partials

    def _signal_active(self, gpu: GpuDeviceRecord) -> bool:
        admission = self._admission.get(gpu.uuid)
        return bool(
            gpu.signal_bytes
            or admission
            and (admission.sm_active or admission.sm_fault)
        )

    def _sync_signal(self, gpu: GpuDeviceRecord) -> int | None:
        """Read memory, activity and helper identity from the same snapshot."""
        if gpu.uuid not in self._admission:
            gpu.signal_bytes = self._signals.backend.active_bytes(gpu.uuid)
            return None
        a = self._admission[gpu.uuid]
        signal = self._signals.backend.snapshot(gpu.uuid)
        gpu.signal_bytes = signal.vram_bytes
        self._signal_generations[gpu.uuid] = (
            signal.proof.get("generation") if signal.proof else None
        )
        a.sm_active = signal.sm_active
        a.sm_fault = signal.sm_fault or bool(signal.vram_bytes and not signal.proof)
        a.sm_pct = signal.sm_pct
        if not a.sm_active:
            a.context_bytes = 0
        return signal.sm_pid

    def _acceptable_status(self, lease: LeaseRecord, gpu: GpuDeviceRecord) -> bool:
        if gpu.status in ("IDLE", "STANDBY"):
            return True
        return bool(
            gpu.status == "EXTERNAL_BUSY"
            and lease.allow_yellow
            and gpu.uuid in self._admission
            and self._admission[gpu.uuid].permits(
                gpu, time.monotonic(), yellow=True, strict=False
            )
        )

    def _schedulable(self, lease: LeaseRecord, gpu: GpuDeviceRecord) -> bool:
        if gpu.uuid in self._unverified:
            return False
        a = self._admission.get(gpu.uuid)
        if not a:
            return True
        if a.device.blocked or self._mono() < a.retry_at:
            return False
        if not self._acceptable_status(lease, gpu):
            return False
        if a.strict and (lease.role == self._reserved_role or lease.profile):
            return False
        return lease.allow_yellow or not (a.load or a.busy)

    def _observe_gpu(
        self,
        gpu: GpuDeviceRecord,
        sample: GpuTelemetry | None,
        since: float,
        *,
        yellow: bool = False,
    ) -> bool:
        """Apply an epoch-checked sample. Workload intervals are never averaged."""
        u = gpu.uuid
        a = self._admission[u]
        pid = self._sync_signal(gpu)
        if a.sm_fault or (a.fault == "signal_unverified" and self._signal_active(gpu)):
            a.fault = "signal_unverified"
            a.reset()
            return False
        if (
            sample
            and a.settling_until
            and not sample.processes
            and sample.memory_used_mib * _MIB
            <= gpu.signal_bytes + a.policy.health.max_residual_mib * _MIB
            and sample.utilization_pct
            and time.monotonic() < a.settling_until
        ):
            a.fault = "settling"
            a.retry_at = self._mono() + a.policy.health.signal_poll_seconds
            return False
        a.settling_until = 0
        if a.fault == "settling":
            a.retry_at = 0
        previous_fault = a.fault
        if sample is None or not a.observe(gpu, sample, since, time.monotonic(), pid):
            a.reset()
            a.fault = "telemetry_unavailable"
            a.retry_at = self._mono() + self._config.monitor_interval_s
            gpu.recovery_clean_count = 0
            return False
        if previous_fault == "telemetry_unavailable":
            # A newer verified event supersedes the monitor retry timer.
            a.retry_at = 0
        gpu.utilization_pct = sample.utilization_pct
        gpu.memory_used_mib = sample.memory_used_mib
        gpu.process_count = len(sample.processes)
        gpu.signal_process_count = sum(p.pid == pid for p in sample.processes)
        if a.strict == "suspect_utilization":
            # A stuck counter must be examined without initializing CUDA.
            # Quarantine even a first spike, but only charge cooldown when
            # the measured threshold has actually been reached.
            above_limit = bool(a.busy)
            a.reset()
            self._busy(gpu, "suspect_utilization", cooldown=above_limit)
            return False
        if a.busy:
            if (
                yellow
                and a.busy in SHAREABLE
                and previous_fault not in {"signal_error", "reservation_capacity"}
            ):
                # Keep the green cooldown without invalidating this authorized
                # handoff. External usage is checked again before commitment.
                gpu.external_busy_until = self._clock() + a.policy.cooldown_seconds
                gpu.status = "EXTERNAL_BUSY"
                gpu.recovery_clean_count = 0
                return True
            self._busy(gpu, a.busy)
            return False
        # A low telemetry reading cannot demonstrate that allocation now
        # succeeds. Keep the failure visible until the next actual attempt.
        if previous_fault in {"signal_error", "reservation_capacity"}:
            a.fault = previous_fault
        return True

    def _busy(
        self, gpu: GpuDeviceRecord, reason: str, *, cooldown: bool = True
    ) -> None:
        a = self._admission[gpu.uuid]
        a.busy = reason
        if gpu.status != "EXTERNAL_BUSY":
            self._journal.append("gpu_external_busy", gpu_uuid=gpu.uuid, reason=reason)
            gpu.device_epoch += 1
        gpu.status = "EXTERNAL_BUSY"
        if cooldown:
            gpu.external_busy_until = self._clock() + a.policy.cooldown_seconds
        gpu.recovery_clean_count = 0
        self._enforce_single_head_partials_locked()

    def confirm_device_loss(self, uuid: str) -> str | None:
        """Corroborate a guard observation failure with fresh inventory evidence.

        Returns
        -------
        str or None
            Attributable loss only for an unchanged bound UUID. The count and
            spacing of confirmation samples come from host policy.
        """
        monitor = self._monitor
        if monitor is None or uuid not in self._admission:
            return None
        policy = monitor.policy
        with self._lock:
            epoch = self._gpus[uuid].device_epoch
        deadline = time.monotonic() + policy.probe_timeout_seconds
        for _ in range(policy.missing_confirmations):
            with self._lock:
                d = self._admission[uuid].device
                if (
                    self._handoff
                    or self._gpus[uuid].device_epoch != epoch
                    or uuid in self._unverified
                ):
                    return None
                if d.red and d.blocked in {"device_missing", "device_unavailable"}:
                    return d.blocked
            inventory = monitor.inventory()
            with self._transition():
                if (
                    self._handoff
                    or self._gpus[uuid].device_epoch != epoch
                    or uuid in self._unverified
                ):
                    return (
                        d.blocked
                        if d.red
                        and d.blocked in {"device_missing", "device_unavailable"}
                        else None
                    )
                if inventory is None or uuid in inventory:
                    d.missing = 0
                    return None
                d.missing += 1
                if d.missing >= policy.missing_confirmations:
                    self._fault_locked(uuid, f"absent:{epoch}", "device_missing")
                    return "device_missing"
            if (
                time.monotonic() + policy.scan_interval_seconds >= deadline
                or self._bg_stop.wait(policy.scan_interval_seconds)
            ):
                return None
        return None

    def _can_probe_locked(self, uuid: str, operator: bool) -> bool:
        a, gpu = self._admission[uuid], self._gpus[uuid]
        return bool(
            a.device.blocked
            and not self._handoff
            and not self._bg_stop.is_set()
            and uuid not in self._unverified
            and uuid not in self._recovering
            and (operator or a.device.due(self._clock(), a.policy.health))
            and not gpu.fences
            and not gpu.lease_id
            and not gpu.pending_lease_id
            and not gpu.partial_holder_lease_id
            and not self._signal_active(gpu)
            and self._workaround_reason(gpu, health_probe=True) == "eligible"
        )

    def pending_health_probes(self) -> list[str]:
        """Return UUIDs due for a separate check without affecting their schedule."""
        with self._lock:
            return [u for u in self._admission if self._can_probe_locked(u, False)]

    def begin_health_probe(
        self, uuid: str, *, operator: bool = False
    ) -> tuple[int, int, DeviceHealth] | None:
        """Pin the current physical authority through a recovery check.

        Parameters
        ----------
        uuid, operator
            Target identity and whether the host operator requested verification.
        """
        with self._transition():
            a, gpu = self._admission[uuid], self._gpus[uuid]
            d = a.device
            if (
                not self._can_probe_locked(uuid, operator)
                or self._boot_id != self._proc.boot_id()
            ):
                return None
            self._recovering.add(uuid)
            # Interrupted clock interventions require explicit operator
            # verification before any further automatic effect.
            before = d.model_copy(deep=True)
            d.probing = d.clock_check
            gpu.device_epoch += 1
            self._journal.append(
                "health_probe_started",
                gpu_uuid=uuid,
                operator=operator,
                policy=a.policy.fingerprint,
            )
            return gpu.device_epoch, gpu.index, before

    def recovery_sample(self, uuid: str, timeout: float) -> GpuTelemetry | None:
        """Obtain a bounded independent reading under a pinned recovery claim."""
        with self._lock:
            if uuid not in self._recovering or self._monitor is None:
                return None
        return self._monitor.single(uuid, timeout)

    def health_probe_valid(self, uuid: str, epoch: int) -> bool:
        """Recheck maintenance authority immediately before touching clocks."""
        with self._lock:
            gpu = self._gpus[uuid]
            return (
                uuid in self._recovering
                and self._proc.boot_id() == self._boot_id
                and gpu.device_epoch == epoch
                and not gpu.fences
                and uuid not in self._unverified
                and not self._signal_active(gpu)
                and not self._bg_stop.is_set()
                and self._workaround_reason(gpu, health_probe=True) == "eligible"
            )

    def finish_health_probe(
        self,
        uuid: str,
        epoch: int,
        ok: bool,
        *,
        restored: bool = True,
        capability_failed: bool = False,
    ) -> bool:
        """Apply a matching bounded probe and retain independent cleanup holds."""
        with self._transition():
            if uuid not in self._recovering:
                return False
            self._recovering.remove(uuid)
            a, gpu = self._admission[uuid], self._gpus[uuid]
            if not restored:
                a.device.probing = True
                a.device.successes = 0
                self._journal.append("health_probe_cleanup_uncertain", gpu_uuid=uuid)
                return False
            a.device.probing = False
            if (
                self._handoff
                or self._bg_stop.is_set()
                or gpu.device_epoch != epoch
                or gpu.fences
                or uuid in self._unverified
            ):
                return False
            recovered = a.device.checked(
                ok,
                self._clock(),
                a.policy.health,
                a.policy.fingerprint,
                capability_failed=capability_failed,
            )
            if recovered:
                a.reset()
                a.observed = None
                a.fault = "telemetry_unavailable"
                a.retry_at = 0
                gpu.device_epoch += 1
                self._bg_wake.set()
            self._journal.append(
                "health_probe_finished",
                gpu_uuid=uuid,
                passed=ok,
                recovered=recovered,
                policy=a.policy.fingerprint,
            )
            return recovered

    def report_device_fault(
        self,
        uuid: str,
        incident: str,
        reason: str,
        clocks: dict[str, Any] | None = None,
    ) -> None:
        """Persist one verified device incident before releasing a reserved grant.

        Parameters
        ----------
        uuid, incident, reason
            Device, original immutable lease identity and host-attributed cause.
        clocks
            Original locked profile used for independent capability verification.
        """
        with self._transition():
            if uuid not in self._admission:
                raise StateError(409, "unmanaged_device")
            self._fault_locked(uuid, incident, reason, clocks)
        self._bg_wake.set()

    def _fault_locked(
        self,
        uuid: str,
        key: str,
        reason: str,
        clocks: dict[str, Any] | None = None,
    ) -> None:
        gpu = self._gpus[uuid]
        a = self._admission[uuid]
        event = Incident(
            key=key, reason=reason, at=self._clock(), policy=a.policy.fingerprint
        )
        if a.device.record(event, a.policy.health, clocks=clocks):
            gpu.device_epoch += 1
            self._enforce_single_head_partials_locked()
            self._journal.append(
                "device_fault",
                gpu_uuid=uuid,
                incident=key,
                reason=reason,
                red=a.device.red,
                policy=event.policy,
            )

    def _probe_after(
        self, uuids: Sequence[str], since: float, *, bulk: bool = False
    ) -> dict[str, GpuTelemetry]:
        """Isolate live lease checks and reject stale coalesced observations."""
        if (
            not bulk
            and self._monitor
            and isinstance(self._gpu_provider, NvidiaSmiProvider)
        ):
            return self._monitor.scoped(uuids, since)

        readings = self._gpu_provider.probe_all(uuids)
        # Concurrent allocations share the host's nvidia-smi pass. Keep
        # the caller's original barrier when requesting a new one.
        if any(sample.probed_at < since for sample in readings.values()):
            readings = self._gpu_provider.probe_all(uuids)
        return readings

    def _probe_device(self, uuid: str) -> tuple[float, GpuTelemetry | None]:
        since = time.monotonic()
        if self._monitor and isinstance(self._gpu_provider, NvidiaSmiProvider):
            sample = self._monitor.single(
                uuid, self._monitor.policy.probe_timeout_seconds
            )
            return since, sample if sample and sample.probed_at >= since else None
        try:
            sample = self._probe_after([uuid], since).get(uuid)
        except TelemetryError:
            return since, None
        return since, sample if sample and sample.probed_at >= since else None

    def _configure_signals(
        self, gpu: GpuDeviceRecord, epoch: int, lease: LeaseRecord | None
    ) -> bool:
        """Change the two signals under the UUID lock, outside state transactions."""
        u = gpu.uuid
        a = self._admission[u]
        cfg = a.policy
        backend = self._signals.backend
        strict = lease is not None and (
            lease.profile or lease.role == self._reserved_role
        )
        keep_memory = lease is None or not cfg.release_memory
        yielded = gpu.status == "EXTERNAL_BUSY"
        keep_sm = lease is None or (not strict and not cfg.release_sm and not yielded)
        old = backend.snapshot(u)
        try:
            if a.target > a.total:
                raise SignalCapacityError("target exceeds capacity")
            if a.target and not old.vram_bytes:
                backend.set_vram(u, a.target)
            if cfg.sm_target and not old.sm_active and not yielded:
                backend.set_sm(u, cfg.sm_target)
            if not keep_sm and backend.snapshot(u).sm_active:
                backend.set_sm(u, 0)
            if not keep_memory and backend.active_bytes(u):
                backend.set_vram(u, 0)
            current = backend.snapshot(u)
            if (
                current.sm_fault
                or (current.vram_bytes and current.proof is None)
                or bool(current.vram_bytes) != bool(keep_memory and a.target)
                or current.sm_active != bool(keep_sm and cfg.sm_target)
            ):
                raise SignalError("reservation effect unverified")
            with self._transition():
                if not keep_sm and cfg.sm_target and not yielded:
                    # An expiring or withdrawn claim can still leave a
                    # trailing driver sample after the helper has exited.
                    a.settling_until = (
                        time.monotonic() + cfg.health.signal_settle_seconds
                    )
                if self._valid_signal_change(gpu, epoch, lease):
                    self._sync_signal(gpu)
                    a.retry_at = 0
                    a.fault = None
                    if lease is None and self._signal_active(gpu):
                        if gpu.status != "STANDBY" or current.sm_pid != old.sm_pid:
                            gpu.device_epoch += 1
                            self._journal.append(
                                "gpu_standby_armed",
                                gpu_uuid=u,
                                signal_bytes=gpu.signal_bytes,
                                sm_active=a.sm_active,
                            )
                        gpu.status = "STANDBY"
                    return True
        except (RuntimeError, OSError) as error:
            with self._transition():
                if self._valid_signal_change(gpu, epoch, lease):
                    if isinstance(error, SignalCapacityError):
                        self._busy(gpu, "reservation_capacity")
                        a.fault = "reservation_capacity"
                        a.retry_at = self._mono() + self._config.monitor_interval_s
                    else:
                        a.fault = "signal_error"
                        a.retry_at = self._mono() + max(
                            a.policy.health.scan_interval_seconds,
                            a.policy.cooldown_seconds,
                        )
                    self._journal.append(
                        "signal_allocate_error", gpu_uuid=u, reason=a.fault
                    )
        self._drop_signals(gpu)
        with self._transition():
            if WORKAROUND_OWNER in gpu.fences:
                gpu.device_epoch += 1
        return False

    def _valid_signal_change(
        self, gpu: GpuDeviceRecord, epoch: int, lease: LeaseRecord | None
    ) -> bool:
        return (
            not self._handoff
            and gpu.uuid not in self._unverified
            and not self._admission[gpu.uuid].device.blocked
            and not self._bg_stop.is_set()
            and self._lifecycle != "stopped"
            and gpu.device_epoch == epoch
            and not gpu.fences
            and not gpu.lease_id
            and (
                lease is not None
                and gpu.pending_lease_id == lease.lease_id
                and self._can_finish_grant(lease)
                or lease is None
                and gpu.is_available_for_claim()
            )
        )

    def _drop_signals(self, gpu: GpuDeviceRecord) -> bool:
        """Verify cleanup under the per-device lock, retaining faults for retry."""
        u = gpu.uuid
        failed = False
        try:
            self._signals.backend.release(u)
        except (RuntimeError, OSError):
            failed = True
        with self._transition():
            self._sync_signal(gpu)
            a = self._admission[u]
            if failed or self._signal_active(gpu):
                a.reset()
                a.fault = "signal_unverified"
                a.retry_at = self._mono() + a.policy.health.scan_interval_seconds
                self._journal.append("signal_teardown_error", gpu_uuid=u)
                return False
            # Keep the reason for a lost helper visible until a fresh
            # observation. Teardown alone cannot establish admission.
            if gpu.status == "STANDBY":
                gpu.status = "IDLE"
            return True

    def _fleet_standby(self) -> None:
        with self._lock:
            pending = [
                (g, g.device_epoch)
                for g in self._gpus.values()
                if self._valid_signal_change(g, g.device_epoch, None)
                and self._admission[g.uuid].needs_standby(g, self._mono())
            ]
        for gpu, epoch in pending:
            with self._signals.gpu_lock(gpu.uuid):
                with self._lock:
                    if not self._valid_signal_change(gpu, epoch, None):
                        continue
                since, sample = self._probe_device(gpu.uuid)
                with self._transition():
                    if not self._valid_signal_change(gpu, epoch, None):
                        continue
                    ready = self._observe_gpu(gpu, sample, since)
                if ready:
                    self._configure_signals(gpu, epoch, None)
                elif (
                    self._signal_active(gpu)
                    and self._admission[gpu.uuid].fault != "settling"
                ):
                    self._drop_signals(gpu)

    def _fleet_handoff(
        self, lease: LeaseRecord, uuid: str, epoch: int
    ) -> GpuTelemetry | None:
        """Establish capacity and obtain a fresh sample for the selected purpose."""
        gpu = self._gpus[uuid]
        a = self._admission[uuid]
        strict = lease.profile or lease.role == self._reserved_role
        with self._signals.gpu_lock(uuid):
            if self._proc.boot_id() != self._boot_id:
                return None
            if lease.expected_hardware is not None:
                from heming_resource_gpu.host.profiles import check_selected_hardware

                if not check_selected_hardware(
                    uuid,
                    lease.expected_hardware,
                    timeout_s=a.policy.health.probe_timeout_seconds,
                ):
                    with self._lock:
                        if self._valid_signal_change(gpu, epoch, lease):
                            a.retry_at = (
                                self._mono() + a.policy.health.scan_interval_seconds
                            )
                            a.fault = "hardware_unverified"
                    return None
            since, sample = self._probe_device(uuid)
            with self._transition():
                if not self._valid_signal_change(gpu, epoch, lease):
                    return None
                ready = self._observe_gpu(gpu, sample, since, yellow=lease.allow_yellow)
                settle = bool(
                    a.policy.sm_target
                    and (strict or a.policy.release_sm)
                    or a.target
                    and a.policy.release_memory
                )
            if not ready:
                if a.fault != "settling":
                    self._drop_signals(gpu)
                return None
            if not self._configure_signals(gpu, epoch, lease):
                return None
            end = time.monotonic() + a.policy.health.signal_settle_seconds
            while True:
                since, sample = self._probe_device(uuid)
                with self._transition():
                    if not self._valid_signal_change(gpu, epoch, lease):
                        return None
                    residual = (
                        sample
                        and not sample.processes
                        and sample.memory_verified
                        and sample.utilization_pct is not None
                        and (
                            sample.memory_used_mib * _MIB
                            > gpu.signal_bytes + a.policy.health.max_residual_mib * _MIB
                            or sample.utilization_pct
                        )
                    )
                    if not (
                        settle
                        and residual
                        and time.monotonic() < end
                        and not a.sm_active
                    ):
                        ready = self._observe_gpu(
                            gpu, sample, since, yellow=lease.allow_yellow
                        )
                        if ready and a.permits(
                            gpu,
                            time.monotonic(),
                            yellow=lease.allow_yellow,
                            strict=strict,
                        ):
                            return sample
                        break
                time.sleep(a.policy.health.signal_poll_seconds)
            if not ready and a.fault != "settling":
                self._drop_signals(gpu)
            return None

    def _select_dispatch_batch_locked(
        self,
        skipped: dict[str, set[str]],
    ) -> list[tuple[LeaseRecord, list[str], dict[str, int]]]:
        """Select ready queue entries and provisionally reserve their GPUs and slots."""
        if self._fleet_host and self._queue:
            for grant in self._allocated_leases_locked():
                self._expire_worker_locked(grant)
        if self._lifecycle in ("paused", "stopped"):
            self._enforce_single_head_partials_locked()
            return []

        for waiter in list(self._queue):
            if self._elapsed(waiter, queued=True):
                self._remove_from_queue_locked(waiter, final_status="cancelled")
        self._enforce_single_head_partials_locked()
        selected: list[tuple[LeaseRecord, list[str], dict[str, int]]] = []
        blocked_slots: set[str] = set()
        protected_gpu_pools: list[tuple[int, set[str]]] = []

        idx = 0
        while idx < len(self._queue):
            entry = self._queue[idx]
            if entry.recovery_hold or (
                self._lifecycle == "draining" and entry.role != self._reserved_role
            ):
                idx += 1
                continue

            compatible = [
                u
                for u in self._compatible_gpus_locked(entry)
                if u not in skipped.get(entry.lease_id, ())
                and self._schedulable(entry, self._gpus[u])
            ]
            available_gpus = [
                u
                for u in compatible
                if (
                    self._gpus[u].lease_id is None
                    and self._gpus[u].pending_lease_id is None
                    and self._gpus[u].partial_holder_lease_id in (None, entry.lease_id)
                    and not self._gpus[u].fences
                    and self._acceptable_status(entry, self._gpus[u])
                )
            ]
            if not self._fleet_host:
                available_gpus.sort(
                    key=lambda u: self._candidate_order_key_locked(entry, u)
                )

            # Filter out GPUs protected for strictly higher-priority waiters ahead.
            usable_gpus: list[str] = []
            for u in available_gpus:
                if any(
                    prio > entry.priority and u in pool
                    for prio, pool in protected_gpu_pools
                ):
                    continue
                usable_gpus.append(u)

            max_gpus_ok = (
                self._config.max_gpus is None
                or entry.gpus_requested == 0
                or (
                    self._active_gpu_count_locked() + entry.gpus_requested
                    <= self._config.max_gpus
                )
            )

            slots_ok = True
            for sname, scount in entry.slots_requested.items():
                slot = self._slots.get(sname)
                if slot is None or slot.available < scount or sname in blocked_slots:
                    slots_ok = False
                    break

            gpus_ok = len(usable_gpus) >= entry.gpus_requested and max_gpus_ok

            if gpus_ok and slots_ok:
                chosen_uuids = usable_gpus[: entry.gpus_requested]
                target_epochs: dict[str, int] = {}
                # Clear any unused partial holds on this entry first.
                for prev_u in list(entry.partial_gpu_uuids):
                    if prev_u not in chosen_uuids:
                        prev_gpu = self._gpus.get(prev_u)
                        if (
                            prev_gpu is not None
                            and prev_gpu.partial_holder_lease_id == entry.lease_id
                        ):
                            prev_gpu.partial_holder_lease_id = None
                entry.partial_gpu_uuids.clear()

                for u in chosen_uuids:
                    gpu = self._gpus[u]
                    gpu.partial_holder_lease_id = None
                    gpu.pending_lease_id = entry.lease_id
                    gpu.device_epoch += 1
                    target_epochs[u] = gpu.device_epoch

                for sname, scount in entry.slots_requested.items():
                    self._slots[sname].allocations[entry.lease_id] = (
                        entry.holder,
                        scount,
                    )
                entry.slots_held = dict(entry.slots_requested)

                self._queue.pop(idx)
                self._journal.append(
                    "lease_provisional",
                    lease_id=entry.lease_id,
                    gpu_uuids=chosen_uuids,
                    slots=dict(entry.slots_held),
                )
                selected.append((entry, chosen_uuids, target_epochs))
                # Removing head may promote a new head; re-enforce partials on next iteration.
                self._enforce_single_head_partials_locked()
                continue

            # Could not grant completely. If at position 0, allow single-head partial hold!
            if idx == 0 and entry.gpus_requested > 0:
                max_partial = entry.gpus_requested
                if self._config.max_gpus is not None:
                    headroom = max(
                        0, self._config.max_gpus - self._active_gpu_count_locked()
                    )
                    max_partial = min(max_partial, headroom)
                want_partial = usable_gpus[:max_partial]
                if want_partial != entry.partial_gpu_uuids:
                    self._journal.append(
                        "lease_partial", lease_id=entry.lease_id, gpu_uuids=want_partial
                    )
                for u in entry.partial_gpu_uuids:
                    if u not in want_partial:
                        self._gpus[u].partial_holder_lease_id = None
                entry.partial_gpu_uuids = want_partial
                for u in want_partial:
                    gpu = self._gpus[u]
                    gpu.partial_holder_lease_id = entry.lease_id

                deficit = entry.gpus_requested - len(entry.partial_gpu_uuids)
                if deficit > 0:
                    protected_gpu_pools.append((entry.priority, set(compatible)))
            elif entry.gpus_requested > 0:
                protected_gpu_pools.append((entry.priority, set(compatible)))

            for sname, scount in entry.slots_requested.items():
                slot = self._slots.get(sname)
                if slot is None or slot.available < scount:
                    blocked_slots.add(sname)

            idx += 1

        return selected

    def _dispatch_queue(self) -> None:
        """Promote ready queue entries using unlocked telemetry and clean-VRAM handoff."""
        # An unsuccessful verification excludes only that device and only
        # for this pass. A later wake begins again at the first preference.
        skipped: dict[str, set[str]] = {}
        for _ in range(max(4, len(self._gpu_order) + 2)):
            with self._transition():
                batch = self._select_dispatch_batch_locked(skipped)
            if not batch:
                return
            for entry, chosen_uuids, target_epochs in batch:
                self._verify_and_commit_grant(
                    entry,
                    chosen_uuids,
                    target_epochs,
                    skipped.setdefault(entry.lease_id, set()),
                )
            with self._lock:
                if not self._queue:
                    return

    def _rollback_provisional_locked(
        self,
        lease: LeaseRecord,
        chosen_uuids: Sequence[str],
        *,
        busy_uuids: set[str],
        requeue: bool,
    ) -> None:
        now = self._clock()
        for sname in list(lease.slots_held.keys()):
            slot = self._slots.get(sname)
            if slot is not None:
                slot.allocations.pop(lease.lease_id, None)
        lease.slots_held.clear()

        for u in chosen_uuids:
            gpu = self._gpus.get(u)
            if gpu is None:
                continue
            if gpu.pending_lease_id == lease.lease_id:
                gpu.pending_lease_id = None
            if u in busy_uuids:
                gpu.device_epoch += 1
                gpu.signal_bytes = self._signals.backend.active_bytes(u)
                if gpu.fences:
                    gpu.status = "FENCED"
                elif gpu.lease_id is None:
                    gpu.status = "EXTERNAL_BUSY"
                    gpu.external_busy_until = (
                        now + self._config.external_busy_cooldown_s
                    )
                    gpu.recovery_clean_count = 0
                    self._journal.append(
                        "gpu_external_busy",
                        gpu_uuid=u,
                        reason="pre_grant_telemetry_busy",
                        external_busy_until=gpu.external_busy_until,
                    )
            elif gpu.lease_id is None:
                if gpu.fences:
                    gpu.status = "FENCED"
                elif gpu.status != "EXTERNAL_BUSY":
                    sig_bytes = self._signals.backend.active_bytes(u)
                    gpu.signal_bytes = sig_bytes
                    gpu.status = "STANDBY" if self._signal_active(gpu) else "IDLE"

        self._journal.append(
            "lease_handoff_aborted",
            lease_id=lease.lease_id,
            gpu_uuids=list(chosen_uuids),
        )
        if (
            requeue
            and lease.status == "queued"
            and self._lifecycle != "stopped"
            and not self._elapsed(lease, queued=True)
        ):
            if lease not in self._queue:
                self._queue.append(lease)
                self._queue.sort(key=lambda item: item.sort_key())
        elif lease.status == "queued":
            lease.status = "cancelled"
            lease.released_at = now
            self._pending_wakes.append(lease.ready_event)

    def _can_finish_grant(
        self, lease: LeaseRecord, stamp: tuple[float, float] | None = None
    ) -> bool:
        return bool(
            lease.status == "queued"
            and not lease.recovery_hold
            and not self._elapsed(lease, queued=True, stamp=stamp)
            and (
                self._lifecycle == "active"
                or self._lifecycle == "draining"
                and lease.role == self._reserved_role
            )
        )

    def _refresh_expiry(self, lease: LeaseRecord, now: float, mono: float) -> None:
        duration = (
            lease.ttl_s if lease.ttl_s is not None else self._config.heartbeat_timeout_s
        )
        wall = now + duration
        lease.deadline_mono = mono + duration
        if lease.authorized_until is not None and lease.authorization_mono is not None:
            wall = min(wall, lease.authorized_until)
            lease.deadline_mono = min(lease.deadline_mono, lease.authorization_mono)
        if lease.ttl_s is not None:
            lease.expires_at = wall
        else:
            lease.heartbeat_expires_at = wall

    def _grant_locked(self, lease: LeaseRecord, stamp: tuple[float, float]) -> None:
        now, mono = stamp
        lease.status = "granted"
        lease.granted_at = now
        lease.last_heartbeat_at = mono
        self._refresh_expiry(lease, now, mono)
        self._pending_wakes.append(lease.ready_event)
        self._journal.append(
            "lease_granted",
            lease_id=lease.lease_id,
            holder=lease.holder,
            role=lease.role,
            gpu_uuids=list(lease.gpu_uuids),
            gpu_indices=list(lease.gpu_indices),
            slots=dict(lease.slots_held),
        )

    def _local_handoff(
        self, lease: LeaseRecord, chosen_uuids: list[str], target_epochs: dict[str, int]
    ) -> tuple[bool, set[str], dict[str, GpuTelemetry]]:
        busy_uuids: set[str] = set()
        telemetry_map: dict[str, GpuTelemetry] = {}
        # Step 1: Release any active standby signal on chosen GPUs outside the state lock.
        released_signal_uuids: set[str] = set()
        for u in chosen_uuids:
            active = self._signals.backend.active_bytes(u)
            err = self._signals.release_with_lock(u)
            if active or err is not None:
                released_signal_uuids.add(u)
                if err is not None:
                    busy_uuids.add(u)
                    with self._transition():
                        self._journal.append(
                            "signal_teardown_error",
                            gpu_uuid=u,
                            lease_id=lease.lease_id,
                            error=err,
                        )
                with self._lock:
                    gpu = self._gpus[u]
                    if gpu.pending_lease_id == lease.lease_id:
                        gpu.signal_bytes = self._signals.backend.active_bytes(u)
                        if gpu.signal_bytes == 0 and gpu.status == "STANDBY":
                            gpu.status = "IDLE"

        # Step 2: Live telemetry verification strictly outside the state lock.
        invalidated = False
        wait_deadline = (
            self._mono() + self._config.clean_vram_timeout_s
            if (lease.clean_vram and released_signal_uuids)
            else self._mono()
        )

        while True:
            # Fast-check whether any chosen GPU was fenced or lease cancelled mid-probe.
            with self._lock:
                if not self._can_finish_grant(lease):
                    invalidated = True
                    break
                for u in chosen_uuids:
                    gpu = self._gpus[u]
                    if (
                        gpu.fences
                        or gpu.pending_lease_id != lease.lease_id
                        or gpu.device_epoch != target_epochs[u]
                    ):
                        invalidated = True
                        break
                if invalidated:
                    break

            try:
                telemetry_map = self._gpu_provider.probe_all(chosen_uuids)
            except TelemetryError:
                busy_uuids.update(chosen_uuids)
                break

            own_signal_pids = self._signals.backend.worker_pids()
            need_settle = False
            for u in chosen_uuids:
                tel = telemetry_map.get(u)
                if tel is None:
                    busy_uuids.add(u)
                    continue
                foreign_procs = [
                    p for p in tel.processes if p.pid not in own_signal_pids
                ]
                if foreign_procs:
                    busy_uuids.add(u)
                    continue
                clean_ok = is_telemetry_idle(
                    tel,
                    profile=lease.idle_profile,
                    clean_vram=lease.clean_vram,
                    clean_vram_max_mib=self._config.clean_vram_max_mib,
                    normal_idle_max_mib=self._config.normal_idle_max_mib,
                    ignore_pids=own_signal_pids,
                    expected_signal_mib=0,
                )
                if not clean_ok:
                    if u in released_signal_uuids and self._mono() < wait_deadline:
                        need_settle = True
                    else:
                        busy_uuids.add(u)

            if busy_uuids or not need_settle:
                break
            time.sleep(0.05)

        return invalidated, busy_uuids, telemetry_map

    def _verify_and_commit_grant(
        self,
        lease: LeaseRecord,
        chosen_uuids: list[str],
        target_epochs: dict[str, int],
        skipped: set[str],
    ) -> bool:
        """Perform unlocked signal teardown and telemetry verification before committing."""
        if not chosen_uuids:
            # Slot-only lease: commit directly under lock.
            with self._transition():
                stamp = self._clock(), self._mono()
                if not self._can_finish_grant(lease, stamp):
                    self._rollback_provisional_locked(
                        lease, [], busy_uuids=set(), requeue=True
                    )
                    return False
                self._grant_locked(lease, stamp)
                return True

        busy_uuids: set[str] = set()
        telemetry_map: dict[str, GpuTelemetry] = {}
        if self._admission:
            invalidated = False
            for u in chosen_uuids:
                sample = self._fleet_handoff(lease, u, target_epochs[u])
                if sample is None:
                    skipped.add(u)
                    invalidated = True
                    break
                telemetry_map[u] = sample
        else:
            invalidated, busy_uuids, telemetry_map = self._local_handoff(
                lease, chosen_uuids, target_epochs
            )

        # Step 3: Commit grant or roll back cleanly under the state lock.
        with self._transition():
            stamp = self._clock(), self._mono()
            if not invalidated and not busy_uuids:
                if not self._can_finish_grant(lease, stamp):
                    invalidated = True
                else:
                    for u in chosen_uuids:
                        gpu = self._gpus[u]
                        if (
                            gpu.fences
                            or u in self._unverified
                            or gpu.pending_lease_id != lease.lease_id
                            or gpu.device_epoch != target_epochs[u]
                            or u in self._admission
                            and not self._admission[u].permits(
                                gpu,
                                time.monotonic(),
                                yellow=lease.allow_yellow,
                                strict=lease.profile
                                or lease.role == self._reserved_role,
                            )
                        ):
                            skipped.add(u)
                            invalidated = True
                            break

            if invalidated or busy_uuids:
                self._rollback_provisional_locked(
                    lease,
                    chosen_uuids,
                    busy_uuids=busy_uuids,
                    requeue=(lease.status == "queued"),
                )
                self._bg_wake.set()
                return False

            granted_uuids: list[str] = []
            granted_indices: list[int] = []
            ordered = (
                chosen_uuids
                if self._fleet_host
                else sorted(chosen_uuids, key=lambda x: self._gpus[x].index)
            )
            for u in ordered:
                gpu = self._gpus[u]
                gpu.pending_lease_id = None
                gpu.partial_holder_lease_id = None
                if self._admission:
                    lease.grant_health[u] = self._admission[u].classify(
                        gpu, time.monotonic()
                    )[0]
                gpu.status = "LEASED"
                gpu.lease_id = lease.lease_id
                if self._fleet_host:
                    chosen = telemetry_map[u]
                    gpu.lease_evidence = {
                        "boot_id": self._boot_id,
                        "last_lease_id": lease.lease_id,
                        "granted_boot_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME),
                        "idle_baseline": {
                            "utilization": chosen.utilization_pct,
                            "used_mib": chosen.memory_used_mib,
                            "compute_pids": [p.pid for p in chosen.processes],
                        },
                        "ended_boot_ns": None,
                        "cleanup": "active",
                    }
                    if lease.role == self._reserved_role:
                        # The grant and its independent cleanup fence are one
                        # transaction, including for asynchronously queued jobs.
                        gpu.fences["session-" + lease.lease_id] = "execution_cleanup"
                gpu.holder = lease.holder
                gpu.role = lease.role
                if u in self._admission:
                    a = self._admission[u]
                    gpu.lease_evidence["reserved_bytes"] = gpu.signal_bytes
                    gpu.lease_evidence["raw_used_mib"] = chosen.memory_used_mib
                    gpu.lease_evidence["idle_baseline"]["used_mib"] = max(
                        0, chosen.memory_used_mib - gpu.signal_bytes // _MIB
                    )
                    gpu.lease_evidence["policy"] = a.policy.fingerprint
                    overlap = bool(
                        a.foreign or a.busy or a.load not in (None, "cooldown")
                    )
                    if overlap and lease.role == "agent":
                        lease.contended = True
                        lease.quality = "degraded"
                    a.reset()
                    a.leased_load = overlap
                else:
                    gpu.signal_bytes = 0
                gpu.recovery_clean_count = 0
                granted_uuids.append(gpu.uuid)
                granted_indices.append(gpu.index)

            lease.gpu_uuids = granted_uuids
            lease.gpu_indices = granted_indices
            self._grant_locked(lease, stamp)
            return True

    def _lease_descendants(
        self,
        pid: int,
        start: int | None,
        namespace: str | None,
        nspids: tuple[int, ...],
    ) -> dict[int, ProcIdentity]:
        descendants = descendant_pids(pid, start, self._proc)
        if not self._fleet_host:
            return descendants
        root = descendants.get(pid)
        if (
            not root
            or root.uid is None
            or not namespace
            or root.pid_namespace != namespace
            or root.nspids != nspids
        ):
            return {}
        return {
            key: child
            for key, child in descendants.items()
            if child.uid == root.uid
            and child.pid_namespace == namespace
            and len(child.nspids) == len(nspids)
            and child.nspids[0] == child.pid
            and child.start_ticks >= root.start_ticks
        }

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
        """Refresh lease liveness and optionally check mid-run foreign GPU contention."""
        self._settle_worker_deadlines(lease_id)
        with self._transition():
            lease = self._leases.get(lease_id)
            if lease is None:
                raise StateError(404, "not_found", f"Unknown lease: {lease_id}")
            if not from_admin and lease.holder != caller_id:
                raise StateError(
                    403, "forbidden", "Cannot heartbeat another agent's lease"
                )
            if lease.status != "granted" or lease.recovery_hold:
                return {
                    "alive": False,
                    "contended": lease.contended,
                    "foreign_process_count": 0,
                    "foreign_memory_mib": 0,
                    "quality": lease.quality,
                }
            now = self._clock()
            current_contended = lease.contended
            current_quality = lease.quality
            if self._elapsed(lease):
                if not self._expire_worker_locked(lease):
                    self._release_granted_locked(
                        lease, final_status="expired", quality=lease.quality
                    )
                expired = True
            else:
                expired = False
                lease.last_heartbeat_at = self._mono()
                lease.delivery = "confirmed"
                lease.worker_started = lease.role == "agent"
                if lease.ttl_s is None:
                    self._refresh_expiry(lease, now, lease.last_heartbeat_at)
                self._journal.append("lease_heartbeat", lease_id=lease_id)
                if lease.host_pid is None and (peer_host_pid or pid):
                    anchor_pid = (
                        peer_host_pid if (peer_host_pid and peer_host_pid > 0) else pid
                    )
                    if anchor_pid is not None and anchor_pid > 0:
                        info = self._proc.read_process(anchor_pid)
                        if info is not None:
                            lease.host_pid = info.pid
                            lease.host_start_ticks = info.start_ticks
                            lease.pid_namespace = info.pid_namespace
                            lease.nspids = info.nspids
                            lease.boot_id = self._boot_id
                        elif start_ticks is not None:
                            lease.host_pid = anchor_pid
                            lease.host_start_ticks = start_ticks
                            lease.boot_id = self._boot_id
                gpu_uuids = list(lease.gpu_uuids)
                lease_host_pid = lease.host_pid
                lease_start_ticks = lease.host_start_ticks
                lease_pid_ns = lease.pid_namespace
                lease_nspids = lease.nspids
                lease_from_admin = lease.from_admin_socket

        if expired:
            self._dispatch_queue()
            return {
                "alive": False,
                "contended": current_contended,
                "foreign_process_count": 0,
                "foreign_memory_mib": 0,
                "quality": current_quality,
            }

        foreign_pids: list[int] = []
        foreign_memory_mib = 0

        if check_contention and gpu_uuids:
            # Bracketed host /proc descendant snapshots strictly outside the state lock.
            desc_before: dict[int, ProcIdentity] = (
                self._lease_descendants(
                    lease_host_pid, lease_start_ticks, lease_pid_ns, lease_nspids
                )
                if lease_host_pid is not None
                else {}
            )
            try:
                telemetry_map = (
                    self._probe_after(gpu_uuids, time.monotonic())
                    if self._fleet_host
                    else self._gpu_provider.probe_all(gpu_uuids)
                )
            except TelemetryError:
                telemetry_map = {}
            desc_after: dict[int, ProcIdentity] = (
                self._lease_descendants(
                    lease_host_pid, lease_start_ticks, lease_pid_ns, lease_nspids
                )
                if lease_host_pid is not None
                else {}
            )
            reported_known = list(known_pids or ())

            for u in gpu_uuids:
                tel = telemetry_map.get(u)
                if tel is None:
                    continue
                helper = self._signals.backend.snapshot(u).sm_pid
                for proc in tel.processes:
                    if proc.pid == helper:
                        continue
                    owned = is_owned_process(
                        proc.pid,
                        lease_host_pid=lease_host_pid,
                        lease_start_ticks=lease_start_ticks,
                        lease_pid_namespace=lease_pid_ns,
                        lease_nspids=lease_nspids,
                        descendants_before=desc_before,
                        descendants_after=desc_after,
                        known_pids=reported_known,
                        reader=self._proc,
                        allow_admin_host_known_pids=lease_from_admin,
                    )
                    if self._fleet_host and owned and proc.pid in desc_before:
                        prior = desc_before[proc.pid]
                        # A short-lived child may have exited before the
                        # second scan. A reused PID is never its successor.
                        current = desc_after.get(proc.pid) or self._proc.read_process(
                            proc.pid
                        )
                        if current is not None and (
                            current.start_ticks != prior.start_ticks
                            or current.uid != prior.uid
                            or current.pid_namespace != prior.pid_namespace
                            or current.nspids != prior.nspids
                        ):
                            owned = False
                    if not owned:
                        foreign_pids.append(proc.pid)
                        foreign_memory_mib += proc.memory_mib

            if foreign_pids:
                with self._transition():
                    if lease.status == "granted" and not self._expire_worker_locked(
                        lease
                    ):
                        lease.contended = True
                        lease.quality = "degraded"
                        current_contended = True
                        current_quality = "degraded"
                        self._journal.append(
                            "lease_contention_observed",
                            lease_id=lease_id,
                            holder=lease.holder,
                            gpu_uuids=gpu_uuids,
                            foreign_pids=list(foreign_pids),
                            foreign_process_count=len(foreign_pids),
                            foreign_memory_mib=foreign_memory_mib,
                        )

        self._settle_worker_deadlines(lease_id)
        contended_now = bool(foreign_pids) or current_contended
        payload: dict[str, Any] = {
            "alive": lease.status == "granted"
            and not lease.recovery_hold
            and not self._elapsed(lease),
            "heartbeat_expires_at": lease.heartbeat_expires_at,
            "authorized_until": lease.authorized_until,
            "contended": contended_now,
            "foreign_process_count": len(foreign_pids),
            "foreign_memory_mib": foreign_memory_mib,
            "quality": current_quality,
        }
        # Strictly redact raw foreign host PIDs on agent.sock.
        if from_admin:
            payload["foreign_pids"] = foreign_pids
        return payload

    def report_contention(
        self,
        lease_id: str,
        *,
        caller_id: str,
        from_admin: bool,
        gpu_uuids: Sequence[str] | None = None,
        reason: str = "external_contention",
        cooldown_s: float | None = None,
    ) -> dict[str, Any]:
        """Quarantine contested GPU(s) as ``EXTERNAL_BUSY`` and mark the lease degraded."""
        self._settle_worker_deadlines(lease_id)
        if cooldown_s is not None and not math.isfinite(cooldown_s):
            raise StateError(400, "invalid_request", "cooldown_s must be finite")
        effective_cooldown = (
            self._config.external_busy_cooldown_s
            if cooldown_s is None or self._fleet_host
            else max(0.0, float(cooldown_s))
        )
        signal_release_uuids: list[str] = []

        with self._transition():
            lease = self._leases.get(lease_id)
            if lease is None:
                raise StateError(404, "not_found", f"Unknown lease: {lease_id}")
            if not from_admin:
                if lease.holder != caller_id:
                    raise StateError(
                        403, "forbidden", "Cannot report contention on unowned lease"
                    )
                if lease.status != "granted":
                    raise StateError(
                        403,
                        "forbidden",
                        "Contention reporting on agent socket requires an active granted lease",
                    )

            if lease.pending_worker_cleanup is not None:
                raise StateError(409, "lease_expired")
            leased_norms = {normalize_uuid(u): u for u in lease.gpu_uuids}
            targets: list[str] = []
            if gpu_uuids is None:
                targets = list(lease.gpu_uuids)
            else:
                for raw_u in gpu_uuids:
                    norm = normalize_uuid(raw_u)
                    if not from_admin:
                        if norm not in leased_norms:
                            raise StateError(
                                403,
                                "forbidden",
                                f"GPU {raw_u!r} is not actively leased by lease {lease_id}",
                            )
                        canonical = leased_norms[norm]
                    else:
                        canonical_opt = self._resolve_gpu_ref_locked(raw_u)
                        if canonical_opt is None:
                            raise StateError(404, "not_found", f"Unknown GPU: {raw_u}")
                        canonical = canonical_opt
                    if canonical not in targets:
                        targets.append(canonical)

            now = self._clock()
            until = now + effective_cooldown
            lease.contended = True
            lease.quality = "degraded"

            for u in targets:
                gpu = self._gpus[u]
                gpu.device_epoch += 1
                if self._fleet_host:
                    continue
                if gpu.lease_id is not None:
                    # Apply immediately upon lease release so waiters cannot grab it.
                    gpu.pending_external_busy_until = max(
                        until, gpu.pending_external_busy_until or 0.0
                    )
                else:
                    if gpu.signal_bytes > 0:
                        signal_release_uuids.append(u)
                    gpu.external_busy_until = max(until, gpu.external_busy_until or 0.0)
                    gpu.recovery_clean_count = 0
                    if not gpu.fences:
                        gpu.status = "EXTERNAL_BUSY"

            self._journal.append(
                "contention_reported",
                lease_id=lease_id,
                holder=lease.holder,
                gpu_uuids=targets,
                reason=reason,
                cooldown_s=effective_cooldown,
            )

        for u in signal_release_uuids:
            self._signals.release_with_lock(u)
            with self._lock:
                self._gpus[u].signal_bytes = self._signals.backend.active_bytes(u)

        self._bg_wake.set()
        return {"quarantined": targets}

    def _worker_timer(self, lease: LeaseRecord) -> bool:
        """A supervised withdrawal has its own independent cleanup path."""
        return (
            self._fleet_host
            and lease.role == "agent"
            and lease.status == "granted"
            and lease.recovery_hold != "authorization_lost"
        )

    def _expire_worker_locked(self, lease: LeaseRecord) -> bool:
        """Settle only a timed worker grant, independent of device state."""
        if not self._worker_timer(lease) or not self._elapsed(lease):
            return False
        self._release_granted_locked(
            lease,
            final_status="expired",
            quality=lease.quality,
            reason="ttl_expired" if lease.ttl_s is not None else "heartbeat_timeout",
            worker_deadline=True,
        )
        return True

    def _allocated_leases_locked(self) -> list[LeaseRecord]:
        """Find current grants from the small ownership indexes, including slots only."""
        keys = {gpu.lease_id for gpu in self._gpus.values() if gpu.lease_id}
        for slot in self._slots.values():
            keys.update(slot.allocations)
        return [self._leases[key] for key in sorted(keys)]

    def _settle_worker_deadlines(self, lease_id: str | None = None) -> None:
        """Commit due workers before a query or a request that can be refused."""
        if not self._fleet_host:
            return
        with self._lock:
            if self._failed:
                return
            if lease_id is None:
                candidates = self._allocated_leases_locked()
            elif lease_id in self._leases:
                candidates = [self._leases[lease_id]]
            else:
                return
            due = [
                lease
                for lease in candidates
                if self._worker_timer(lease) and self._elapsed(lease)
            ]
        if due:
            with self._transition():
                for lease in due:
                    self._expire_worker_locked(lease)
            self._bg_wake.set()
            if self._queue:
                self._dispatch_queue()

    def _release_granted_locked(
        self,
        lease: LeaseRecord,
        *,
        final_status: str,
        quality: Quality,
        reason: str | None = None,
        worker_deadline: bool = False,
    ) -> None:
        now = self._clock()
        effective_quality: Quality = (
            "degraded"
            if (quality == "degraded" or lease.quality == "degraded")
            else "good"
        )
        already_expired = lease.status == "expired"
        if worker_deadline:
            lease.pending_worker_cleanup = tuple(lease.gpu_uuids)
            if lease.pending_worker_cleanup:
                self._pending_workers[lease.lease_id] = lease
        lease.quality = effective_quality
        lease.end_reason = reason
        lease.recovery_hold = None
        lease.status = final_status  # type: ignore[assignment]
        lease.released_at = now
        self._pending_wakes.append(lease.ready_event)

        for sname in list(lease.slots_held.keys()):
            slot = self._slots.get(sname)
            if slot is not None:
                slot.allocations.pop(lease.lease_id, None)
        lease.slots_held.clear()

        for u in lease.gpu_uuids:
            gpu = self._gpus.get(u)
            if gpu is None or gpu.lease_id != lease.lease_id:
                continue
            gpu.lease_id = None
            gpu.holder = None
            gpu.role = None
            gpu.last_holder = lease.holder
            gpu.last_quality = effective_quality
            if self._fleet_host:
                gpu.lease_evidence = {
                    **gpu.lease_evidence,
                    "ended_boot_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME),
                    "cleanup": "verified"
                    if final_status == "released"
                    and (not lease.contended or lease.role == "agent")
                    and reason != "cleanup_uncertain"
                    else "unverified",
                }
                if (
                    not worker_deadline
                    and gpu.lease_evidence["cleanup"] != "verified"
                    and (
                        lease.role == "agent"
                        or (lease.contended and reason != "cleanup_uncertain")
                    )
                ):
                    gpu.fences["watchdog-return"] = lease.lease_id
                if (
                    lease.role == self._reserved_role
                    and gpu.lease_evidence["cleanup"] == "verified"
                    and gpu.fences.get("watchdog") != "forced:" + lease.lease_id
                ):
                    lease.reserved_return = "returned"
            if u in self._admission:
                self._admission[u].reset()
                if not self._admission[u].sm_active:
                    self._admission[u].settling_until = (
                        time.monotonic()
                        + self._admission[u].policy.health.signal_settle_seconds
                    )
            gpu.device_epoch += 1
            pending_until = gpu.pending_external_busy_until
            gpu.pending_external_busy_until = None
            # A fence takes display precedence while the independent cooldown
            # and the requirement for clean scans remain in force.
            if pending_until is not None and pending_until > now:
                gpu.external_busy_until = max(
                    pending_until, gpu.external_busy_until or 0.0
                )
                gpu.recovery_clean_count = 0
            if gpu.fences:
                gpu.status = "FENCED"
            elif gpu.external_busy_until is not None:
                gpu.status = "EXTERNAL_BUSY"
            else:
                gpu.status = "IDLE"

        self._journal.append(
            "worker_booking_reconciled"
            if worker_deadline and already_expired
            else f"lease_{final_status}",
            lease_id=lease.lease_id,
            holder=lease.holder,
            role=lease.role,
            gpu_uuids=list(lease.gpu_uuids),
            quality=effective_quality,
            reason=reason,
            **(
                {
                    "deadline": lease.expires_at
                    if lease.ttl_s is not None
                    else lease.heartbeat_expires_at
                }
                if worker_deadline
                else {}
            ),
        )

    def _remove_from_queue_locked(
        self, lease: LeaseRecord, *, final_status: str
    ) -> None:
        if lease.end_reason is None and self._elapsed(lease, queued=True):
            lease.end_reason = (
                "authorization_lost"
                if lease.authorized_until is not None
                and lease.authorized_until == lease.queue_expires_at
                else "acquisition_expired"
            )
        self._release_partial_holds_locked(lease)
        self._discard_provisional_locked(lease)
        lease.recovery_hold = None
        if lease in self._queue:
            self._queue.remove(lease)
        lease.status = final_status  # type: ignore[assignment]
        lease.released_at = self._clock()
        self._pending_wakes.append(lease.ready_event)
        self._enforce_single_head_partials_locked()
        self._journal.append(
            f"lease_{final_status}",
            lease_id=lease.lease_id,
            holder=lease.holder,
            role=lease.role,
        )

    def _worker_return(self, lease: LeaseRecord) -> tuple[bool, bool]:
        """Check for surviving GPU children independently of foreign use."""
        if not lease.gpu_uuids:
            return False, False

        def descendants() -> dict[int, ProcIdentity]:
            if not lease.host_pid:
                return {}
            return self._lease_descendants(
                lease.host_pid,
                lease.host_start_ticks,
                lease.pid_namespace,
                lease.nspids,
            )

        before = descendants()
        since = time.monotonic()
        try:
            readings = self._probe_after(lease.gpu_uuids, since)
        except TelemetryError:
            return True, False
        after = descendants()
        foreign = False
        for u in lease.gpu_uuids:
            sample = readings.get(u)
            if (
                sample is None
                or sample.uuid != u
                or sample.index != self._gpus[u].index
                or not sample.memory_verified
                or not since <= sample.probed_at <= time.monotonic()
            ):
                return True, foreign
            helper = self._signals.backend.snapshot(u).sm_pid
            for proc in sample.processes:
                if proc.pid == helper:
                    continue
                if (
                    proc.pid in before
                    or proc.pid in after
                    or (lease.ttl_s is None and (not before or not after))
                ):
                    return True, foreign
                foreign = True
        return False, foreign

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
        """Release a granted lease (idempotent if already released/expired/cancelled)."""
        self._settle_worker_deadlines(lease_id)
        if quality not in ("good", "degraded"):
            raise StateError(
                400, "invalid_request", f"Unsupported quality: {quality!r}"
            )
        # Explicit contention reports already selected a cooldown. For raw
        # heartbeat observations, quarantine only devices still in use.
        with self._lock:
            observed = self._leases.get(lease_id)
            supervised = (
                observed
                if self._fleet_host
                and observed
                and observed.role == "agent"
                and observed.status == "granted"
                and (from_admin or observed.holder == caller_id)
                else None
            )
            verify = (
                [
                    u
                    for u in observed.gpu_uuids
                    if self._gpus[u].pending_external_busy_until is None
                ]
                if observed
                and not self._fleet_host
                and observed.contended
                and observed.status == "granted"
                and (from_admin or observed.holder == caller_id)
                else []
            )
        try:
            current = self._gpu_provider.probe_all(verify) if verify else {}
        except TelemetryError:
            current = {}

        foreign = False
        if supervised:
            uncertain, foreign = self._worker_return(supervised)
            cleanup_uncertain |= uncertain
        effective_quality: Quality = (
            "degraded" if cleanup_uncertain or foreign else quality
        )
        with self._transition():
            lease = self._leases.get(lease_id)
            if lease is None:
                raise StateError(404, "not_found", f"Unknown lease: {lease_id}")
            if not from_admin and lease.holder != caller_id:
                raise StateError(
                    403, "forbidden", "Cannot release another agent's lease"
                )
            self._expire_worker_locked(lease)
            if lease.status == "queued":
                self._remove_from_queue_locked(lease, final_status="released")
                result: dict[str, Any] = {
                    "lease_id": lease.lease_id,
                    "status": "released",
                    "quality": effective_quality,
                }
            elif lease.status == "granted" or lease.recovery_hold:
                if foreign:
                    lease.contended = True
                for uuid in verify:
                    device = self._gpus[uuid]
                    sample = current.get(uuid)
                    if (
                        device.lease_id == lease_id
                        and device.pending_external_busy_until is None
                        and (
                            sample is None
                            or not is_telemetry_idle(
                                sample,
                                profile="normal",
                                clean_vram=False,
                                normal_idle_max_mib=self._config.normal_idle_max_mib,
                            )
                        )
                    ):
                        device.pending_external_busy_until = (
                            self._clock() + self._config.external_busy_cooldown_s
                        )
                self._release_granted_locked(
                    lease,
                    final_status="released",
                    quality=effective_quality,
                    reason="cleanup_uncertain" if cleanup_uncertain else reason,
                )
                result = {
                    "lease_id": lease.lease_id,
                    "status": "released",
                    "quality": lease.quality,
                }
                if cleanup_uncertain:
                    result["cleanup_uncertain"] = True
            else:
                result = {
                    "lease_id": lease.lease_id,
                    "status": lease.status,
                    "quality": lease.quality,
                }
        self._dispatch_queue()
        self._bg_wake.set()
        return result

    @property
    def authoring_amendment(self) -> dict[str, Any] | None:
        """Return the physical pool's latest committed authoring revision."""
        with self._lock:
            return (
                dict(self._authoring_amendment) if self._authoring_amendment else None
            )

    def amend_authoring(self, change: dict[str, Any]) -> None:
        """Persist a verified physical window and revoke stale handoffs atomically.

        Parameters
        ----------
        change
            Validated next wave revision from the registration's scheduler.
        """
        cutoff = change["cutoff"]
        with self._transition():
            now, tick = self._clock(), self._mono()
            if not self._fleet_host or now >= min(cutoff, change["previous_cutoff"]):
                raise StateError(409, "authoring_closed")
            self._authoring_amendment = dict(change)
            limit = tick + (cutoff - now)
            for lease in self._leases.values():
                if lease.status not in ("queued", "granted"):
                    continue
                if lease.role == self._reserved_role:
                    # An old waiting claim must poll as deferred. A granted
                    # attempt and an independent setup probe keep their terms.
                    if lease.status == "queued" and lease.note == "authoring":
                        lease.end_reason = "authorization_lost"
                        self._remove_from_queue_locked(lease, final_status="cancelled")
                    continue
                if lease.authorized_until is None or lease.authorized_until <= cutoff:
                    continue
                # Preserve a shorter explicit TTL, heartbeat or acquisition
                # limit. Extending authoring never renews a running lease.
                lease.authorized_until = cutoff
                lease.authorization_mono = min(lease.authorization_mono or limit, limit)
                if lease.status == "queued":
                    lease.queue_expires_at = min(
                        lease.queue_expires_at or cutoff, cutoff
                    )
                    lease.queue_deadline_mono = min(
                        lease.queue_deadline_mono or limit, limit
                    )
                else:
                    lease.deadline_mono = min(lease.deadline_mono or limit, limit)
                    if lease.expires_at is not None:
                        lease.expires_at = min(lease.expires_at, cutoff)
                    if lease.heartbeat_expires_at is not None:
                        lease.heartbeat_expires_at = min(
                            lease.heartbeat_expires_at, cutoff
                        )
            self._journal.append("authoring_amended", **change)
        self._bg_wake.set()

    def withdraw_workers(
        self, windows: list[str], pending: dict[str, str] | None = None
    ) -> dict[str, Any]:
        """Withdraw stale worker windows together before redispatching any waiters.

        Notes
        -----
        Keep a supervised grant after its first heartbeat until the child
        supervisor confirms cleanup. Withdrawal never applies to reserved leases or
        another generation of the same worker.
        """
        affected = []
        with self._transition():
            # An old POST can arrive after the withdrawal, even after a
            # restart. Only its authenticated physical identity is revoked.
            for key, holder in (pending or {}).items():
                if key.startswith("worker-") and key not in self._leases:
                    self._withdrawn[key] = holder
            for lease in self._leases.values():
                if (
                    lease.role != "agent"
                    or not lease.window_id
                    or lease.window_id not in windows
                ):
                    continue
                if lease.status == "queued":
                    lease.end_reason = "authorization_lost"
                    self._remove_from_queue_locked(lease, final_status="cancelled")
                elif self._expire_worker_locked(lease):
                    # A late withdrawal cannot turn timer expiry into a hold.
                    pass
                elif lease.status == "granted" and not lease.recovery_hold:
                    if lease.ttl_s is not None or not lease.worker_started:
                        self._release_granted_locked(
                            lease,
                            final_status="expired",
                            quality="degraded",
                            reason="authorization_lost",
                        )
                    else:
                        lease.recovery_hold = "authorization_lost"
                        self._journal.append(
                            "worker_withdrawn", lease_id=lease.lease_id
                        )
                else:
                    continue
                affected.append(lease.lease_id)
        if affected:
            self._dispatch_queue()
        return {"withdrawn": affected}

    def cancel_lease(
        self,
        lease_id: str,
        *,
        caller_id: str,
        from_admin: bool,
        reason: str | None = None,
        remember_missing: bool = False,
    ) -> dict[str, Any]:
        """Cancel a queued lease or abort an active granted lease (``DELETE /v1/leases/{id}``)."""
        with self._transition():
            lease = self._leases.get(lease_id)
            if lease is None and remember_missing:
                self._withdrawn[lease_id] = caller_id
                self._journal.append(
                    "claim_withdrawn", lease_id=lease_id, holder=caller_id
                )
                return {"lease_id": lease_id, "status": "cancelled"}
            if lease is None:
                raise StateError(404, "not_found", f"Unknown lease: {lease_id}")
            if not from_admin and lease.holder != caller_id:
                raise StateError(
                    403, "forbidden", "Cannot cancel another agent's lease"
                )
            self._expire_worker_locked(lease)
            if lease.recovery_hold:
                raise StateError(409, "recovery_hold")
            if lease.status == "queued":
                self._remove_from_queue_locked(lease, final_status="cancelled")
                resp_status = "cancelled"
            elif lease.status == "granted" or lease.recovery_hold:
                self._release_granted_locked(
                    lease,
                    final_status="cancelled",
                    quality=lease.quality,
                    reason=reason or "aborted",
                )
                resp_status = "aborted"
            else:
                resp_status = (
                    "expired"
                    if lease.pending_worker_cleanup is not None
                    else "cancelled"
                )
        self._dispatch_queue()
        self._bg_wake.set()
        return {"lease_id": lease_id, "status": resp_status}

    def abort_unacknowledged_grant(self, lease_id: str) -> None:
        """Immediately abort a granted lease whose HTTP response socket broke mid-write."""
        self._settle_worker_deadlines(lease_id)
        with self._transition():
            lease = self._leases.get(lease_id)
            if lease is None or lease.status not in ("queued", "granted"):
                return
            if lease.status == "queued":
                self._remove_from_queue_locked(lease, final_status="cancelled")
            else:
                self._release_granted_locked(
                    lease,
                    final_status="cancelled",
                    quality=lease.quality,
                    reason="broken_pipe_grant_abort",
                )
            self._journal.append("lease_grant_aborted_broken_pipe", lease_id=lease_id)
        self._dispatch_queue()
        self._bg_wake.set()

    # ------------------------------------------------------------------
    # Fencing (Admin Only)
    # ------------------------------------------------------------------

    def fence_gpu(
        self,
        gpu_ref: str,
        owner: str,
        *,
        reason: str = "",
        expected_lease: str | None = None,
        expected_epoch: int | None = None,
    ) -> dict[str, Any]:
        """Place an independent per-owner fence on ``gpu_ref`` and release any standby signal.

        Commits the fence even if native CUDA signal teardown raises a driver error.
        """
        owner_clean = owner.strip()
        if not owner_clean:
            raise StateError(400, "invalid_request", "Fence owner must be non-empty")

        with self._transition():
            uuid = self._resolve_gpu_ref_locked(gpu_ref)
            if uuid is None:
                raise StateError(404, "not_found", f"Unknown GPU: {gpu_ref}")
            gpu = self._gpus[uuid]
            if owner_clean == WORKAROUND_OWNER and (
                not reason
                or uuid != gpu_ref
                or gpu.device_epoch != expected_epoch
                or self._workaround_reason(gpu) != "eligible"
                or gpu.fences.get(WORKAROUND_OWNER, reason) != reason
            ):
                raise StateError(409, "maintenance_owner_changed")
            if expected_lease is not None and (
                gpu.lease_evidence.get("last_lease_id") != expected_lease
                or gpu.fences.get(owner_clean, reason) != reason
                or gpu.lease_id is not None
                or WORKAROUND_OWNER in gpu.fences
            ):
                raise StateError(409, "maintenance_owner_changed")
            gpu.fences[owner_clean] = reason
            gpu.device_epoch += 1
            lease_active = gpu.lease_id is not None
            if uuid in self._admission:
                # No pre-fence observation can advertise a newly unfenced GPU.
                self._admission[uuid].reset()

            # Immediately drop any partial hold referencing this GPU.
            if gpu.partial_holder_lease_id is not None:
                partial_lease = self._leases.get(gpu.partial_holder_lease_id)
                if (
                    partial_lease is not None
                    and uuid in partial_lease.partial_gpu_uuids
                ):
                    partial_lease.partial_gpu_uuids.remove(uuid)
                gpu.partial_holder_lease_id = None

            if not lease_active:
                gpu.status = "FENCED"
                gpu.recovery_clean_count = 0

            self._journal.append(
                "gpu_fenced",
                gpu_uuid=uuid,
                owner=owner_clean,
                reason=reason,
                lease_active=lease_active,
                device_epoch=gpu.device_epoch,
                boot_id=self._boot_id,
            )

        # Tear down any standby signal strictly outside the state lock under per-GPU lock.
        signal_error = self._signals.release_with_lock(uuid)

        with self._transition():
            gpu = self._gpus[uuid]
            self._sync_signal(gpu)
            lease_active = gpu.lease_id is not None
            fences_copy = dict(gpu.fences)
            if signal_error:
                self._journal.append(
                    "signal_teardown_error",
                    gpu_uuid=uuid,
                    owner=owner_clean,
                    error=signal_error,
                )

        return {
            "gpu_uuid": uuid,
            "owner": owner_clean,
            "fenced": True,
            "lease_active": lease_active,
            "fences": fences_copy,
            "signal_error": signal_error,
        }

    def unfence_gpu(
        self,
        gpu_ref: str,
        owner: str,
        *,
        expected_epoch: int | None = None,
        incident_id: str | None = None,
    ) -> dict[str, Any]:
        """Remove a single fence owner from ``gpu_ref``, preserving all other owners."""
        owner_clean = owner.strip()
        if not owner_clean:
            raise StateError(400, "invalid_request", "Fence owner must be non-empty")

        with self._transition():
            uuid = self._resolve_gpu_ref_locked(gpu_ref)
            if uuid is None:
                raise StateError(404, "not_found", f"Unknown GPU: {gpu_ref}")
            gpu = self._gpus[uuid]
            if owner_clean == WORKAROUND_OWNER and (
                not incident_id
                or gpu_ref != uuid
                or gpu.device_epoch != expected_epoch
                or gpu.fences.get(WORKAROUND_OWNER) != incident_id
                or self._workaround_reason(gpu) != "eligible"
            ):
                raise StateError(409, "maintenance_owner_changed")
            gpu.fences.pop(owner_clean, None)
            if owner_clean == WORKAROUND_OWNER and uuid in self._admission:
                a = self._admission[uuid]
                a.reset()
                a.busy = None
                a.fault = None
                gpu.recovery_clean_count = a.policy.health.clean_samples
                if (
                    gpu.external_busy_until is not None
                    and gpu.external_busy_until <= self._clock()
                ):
                    gpu.external_busy_until = None
            gpu.device_epoch += 1
            remaining = sorted(gpu.fences.keys())
            still_fenced = bool(remaining)
            if not still_fenced and gpu.lease_id is None:
                if gpu.external_busy_until is not None:
                    gpu.status = "EXTERNAL_BUSY"
                else:
                    gpu.status = "IDLE"
            self._journal.append(
                "gpu_unfenced",
                gpu_uuid=uuid,
                owner=owner_clean,
                fenced=still_fenced,
                remaining_owners=remaining,
            )

        if not still_fenced:
            self._dispatch_queue()
            self._bg_wake.set()

        return {
            "gpu_uuid": uuid,
            "owner": owner_clean,
            "fenced": still_fenced,
            "remaining_owners": remaining,
        }

    # ------------------------------------------------------------------
    # Lifecycle Transitions (Admin Only)
    # ------------------------------------------------------------------

    def set_lifecycle(self, action: str) -> dict[str, Any]:
        """Execute a lifecycle transition (``pause``, ``resume``, ``drain``, or ``stop``)."""
        if action not in ("pause", "resume", "drain", "stop"):
            raise StateError(404, "not_found", f"Unknown lifecycle action: {action}")

        with self._transition():
            if self._lifecycle == "stopped" and action != "stop":
                raise StateError(409, "service_stopping", "Service is already stopping")

            if action == "pause":
                self._lifecycle = "paused"
                self._enforce_single_head_partials_locked()
            elif action == "resume":
                self._lifecycle = "active"
            elif action == "drain":
                self._lifecycle = "draining"
                self._enforce_single_head_partials_locked()
            elif action == "stop":
                self._lifecycle = "stopped"
                for entry in list(self._queue):
                    self._remove_from_queue_locked(entry, final_status="cancelled")

            new_state = self._lifecycle
            self._journal.append(
                f"lifecycle_{action}", run_id=self._config.run_id, state=new_state
            )

        if self._on_lifecycle_change is not None:
            with contextlib.suppress(Exception):
                self._on_lifecycle_change(new_state)

        if action in ("resume", "drain"):
            self._dispatch_queue()
            self._bg_wake.set()

        return {"state": new_state}

    def shutdown_release_resources(self) -> dict[str, str]:
        """Release all standby signals and append the terminal ``run_stopped`` event."""
        errors = self._signals.release_all()
        try:
            # Only an explicit lifecycle stop is terminal. A supervisor
            # shutdown must preserve durable holds, claims and pause intent.
            with self._transition():
                for gpu in self._gpus.values():
                    self._sync_signal(gpu)
                    if gpu.status == "STANDBY":
                        gpu.status = "IDLE"
                self._journal.append(
                    "run_stopped",
                    run_id=self._config.run_id,
                    signal_errors=errors,
                )
        finally:
            if self._owns_store:
                self._store.close()
                if self._scratch is not None:
                    self._scratch.cleanup()
        return errors

    # ------------------------------------------------------------------
    # Background Maintenance: Expiry, Telemetry Reconciliation, Standby
    # ------------------------------------------------------------------

    def expire_stale_leases(self) -> list[str]:
        """Expire claims against their original queue, heartbeat or reservation budget."""
        expired_ids: list[str] = []
        # A dropped socket can resume. Only confirmed process exit revokes a
        # surviving queue position before its deadline.
        with self._lock:
            pending = [
                lease for lease in self._queue if self._fleet_host and lease.window_id
            ]
        exited = {lease.lease_id for lease in pending if self._worker_exited(lease)}
        with self._transition():
            for lease in list(self._leases.values()):
                if lease.status == "queued" and (
                    lease.lease_id in exited or self._elapsed(lease, queued=True)
                ):
                    if lease.lease_id in exited:
                        lease.end_reason = "worker_exited"
                    self._remove_from_queue_locked(lease, final_status="cancelled")
                    expired_ids.append(lease.lease_id)
                elif self._worker_timer(lease):
                    if self._expire_worker_locked(lease):
                        expired_ids.append(lease.lease_id)
                elif lease.status == "granted" and self._elapsed(lease):
                    if self._fleet_host and lease.role == self._reserved_role:
                        # Guard cleanup includes container removal and clock
                        # restoration. Keep the slot until its receipt arrives.
                        lease.recovery_hold = "execution_cleanup"
                    if lease.recovery_hold:
                        lease.status = "expired"
                        self._journal.append(
                            "lease_expired",
                            lease_id=lease.lease_id,
                            recovery_hold=lease.recovery_hold,
                        )
                    else:
                        self._release_granted_locked(
                            lease,
                            final_status="expired",
                            quality=lease.quality,
                            reason="ttl_expired"
                            if lease.ttl_s is not None
                            else "heartbeat_timeout",
                        )
                    expired_ids.append(lease.lease_id)

        if expired_ids:
            self._dispatch_queue()
            self._bg_wake.set()
        return expired_ids

    def verify_job_cleanup(self, uuid: str, lease_id: str) -> None:
        """Downgrade only matching cleanup holds after host target reconciliation."""
        with self._transition():
            gpu = self._gpus[uuid]
            lease = self._leases.get(lease_id)
            if (
                not self._fleet_host
                or lease is None
                or lease.role != self._reserved_role
                or lease.gpu_uuids != [uuid]
                or gpu.lease_id
                or gpu.lease_evidence.get("last_lease_id") != lease_id
                or gpu.fences.get("watchdog") != "unresolved:" + lease_id
            ):
                raise StateError(409, "cleanup_owner_changed")
            if gpu.fences.get("runner") == "clock_reset:" + lease_id:
                del gpu.fences["runner"]
            lease.reserved_return = "repair_verified"
            gpu.fences["watchdog"] = "forced:" + lease_id
            gpu.device_epoch += 1
            self._journal.append(
                "job_cleanup_verified", gpu_uuid=uuid, lease_id=lease_id
            )
        self.reconcile_returns()

    def reserved_return_verified(
        self, uuid: str, lease_id: str, *, repaired: bool
    ) -> bool:
        """Read the physical return committed for the original reserved lease.

        Parameters
        ----------
        uuid, lease_id
            Exact identifiers from the immutable host settlement.
        repaired
            Require the additional operator repair transition.

        Returns
        -------
        bool
            Whether the matching lease has durable evidence of full return.
        """
        with self._lock:
            lease = self._leases.get(lease_id)
            return bool(
                self._fleet_host
                and lease
                and lease.role == self._reserved_role
                and lease.status in ("released", "expired")
                and lease.gpu_uuids == [uuid]
                and lease.reserved_return == ("repaired" if repaired else "returned")
            )

    def reconcile_worker_cleanup(self, *, limit: int | None = None) -> None:
        """Settle physical obligations without touching reservations or grants.

        Parameters
        ----------
        limit
            Maximum records per background pass. Explicit drain checks visit all.

        Notes
        -----
        Verified container removal proves the original scope is gone. Otherwise
        require both process exit and fresh absence of compute work. An idle
        reading alone cannot establish the end of a running worker.
        """
        with self._lock:
            if not self._pending_workers or self._handoff:
                return
            pending = {
                key: (
                    lease,
                    {
                        u: self._gpus[u].device_epoch
                        for u in lease.pending_worker_cleanup or ()
                    },
                )
                for key, lease in islice(self._pending_workers.items(), limit)
            }
            if limit is not None:
                for key in pending:
                    self._pending_workers.move_to_end(key)
        exited = {
            key for key, (lease, _) in pending.items() if self._worker_exited(lease)
        }
        devices = {u for key in exited for u in pending[key][1]}
        clean: set[str] = set()
        if devices:
            helpers = {u: self._signals.backend.snapshot(u).sm_pid for u in devices}
            since = time.monotonic()
            try:
                samples = self._probe_after(sorted(devices), since)
            except TelemetryError:
                samples = {}
            for u in devices:
                sample = samples.get(u)
                signal = self._signals.backend.snapshot(u)
                helper = (
                    helpers[u]
                    if signal.sm_active
                    and not signal.sm_fault
                    and signal.sm_pid == helpers[u]
                    else None
                )
                if (
                    sample is not None
                    and sample.uuid == u
                    and sample.index == self._gpus[u].index
                    and since <= sample.probed_at <= time.monotonic()
                    and sample.memory_verified
                    and sample.memory_used_mib >= 0
                    and (
                        sample.memory_total_mib is None
                        or sample.memory_used_mib <= sample.memory_total_mib
                    )
                    and sample.utilization_pct is not None
                    and 0 <= sample.utilization_pct <= 100
                    and all(p.pid == helper for p in sample.processes)
                ):
                    clean.add(u)
        removed: dict[str, bool] = {}
        resolved: dict[str, set[str]] = {}
        for key, (lease, epochs) in pending.items():
            ready = clean.intersection(epochs) if key in exited else set()
            scope = lease.worker_scope
            if scope and self._worker_scope_gone and len(ready) != len(epochs):
                container = scope["attachment"]["container_id"]
                if container not in removed:
                    try:
                        removed[container] = self._worker_scope_gone(scope)
                    except (OSError, ValueError, RuntimeError):
                        removed[container] = False
                if removed[container]:
                    ready = set(epochs)
            if ready:
                resolved[key] = ready
        if not resolved:
            return
        with self._transition():
            for key, uuids in resolved.items():
                lease, epochs = pending[key]
                if self._pending_workers.get(key) is not lease:
                    continue
                for u in sorted(uuids):
                    gpu = self._gpus[u]
                    if gpu.device_epoch != epochs[u] or u not in (
                        lease.pending_worker_cleanup or ()
                    ):
                        continue
                    lease.pending_worker_cleanup = tuple(
                        v for v in lease.pending_worker_cleanup or () if v != u
                    )
                    if not lease.pending_worker_cleanup:
                        del self._pending_workers[key]
                    if (
                        not gpu.lease_id
                        and gpu.lease_evidence.get("last_lease_id") == key
                    ):
                        gpu.lease_evidence = {
                            **gpu.lease_evidence,
                            "cleanup": "verified",
                        }
                    self._journal.append(
                        "worker_cleanup_verified", gpu_uuid=u, lease_id=key
                    )

    def reconcile_returns(self) -> None:
        """Reconcile worker evidence and verify independent physical holds.

        Notes
        -----
        This host-only operation cannot clear unresolved job cleanup, clock,
        maintenance or operator fences. Only a positively identified ending
        is eligible for automatic clearance.
        """
        self.reconcile_worker_cleanup(limit=16)
        with self._lock:
            if not self._fleet_host:
                return
            pending = {
                u: (
                    gpu.device_epoch,
                    gpu.lease_evidence.get("last_lease_id"),
                    gpu.index,
                )
                for u, gpu in self._gpus.items()
                if WORKAROUND_OWNER not in gpu.fences
                and (
                    "watchdog-return" in gpu.fences
                    or (
                        "watchdog" in gpu.fences
                        and gpu.fences["watchdog"].startswith("forced:")
                    )
                    or (
                        gpu.lease_id
                        and gpu.role == "agent"
                        and self._leases[gpu.lease_id].status == "expired"
                    )
                )
            }
            attached = {u for u in pending if self._gpus[u].lease_id}
            expired_workers = {
                u: lease
                for u, (_, lease_id, _) in pending.items()
                if lease_id
                and (lease := self._leases.get(lease_id)) is not None
                and lease.role == "agent"
                and lease.status == "expired"
                and u in lease.gpu_uuids
                and (
                    self._gpus[u].lease_id == lease_id
                    if u in attached
                    else self._gpus[u].fences.get("watchdog-return") == lease_id
                )
            }
        # Check process identity outside the lock. Attached grants require
        # exit for any return. Detached grants keep the strict fallback.
        exited = {
            u for u, lease in expired_workers.items() if self._worker_exited(lease)
        }
        eligible = (pending.keys() - attached) | exited
        if not eligible:
            return
        # A competing return can finish and allow a new grant while we
        # check process identities. Never release the new owner's signals.
        for u in tuple(eligible):
            with self._signals.gpu_lock(u):
                with self._lock:
                    gpu = self._gpus[u]
                    if gpu.device_epoch != pending[u][0]:
                        eligible.remove(u)
                        continue
                if not self._drop_signals(gpu):
                    eligible.remove(u)
        if not eligible:
            return
        for _ in range(2):
            since = time.monotonic()
            samples = self._probe_after(list(eligible), since)
            eligible = {
                u
                for u in eligible
                if fleet_idle(samples.get(u), u, pending[u][2], since)
            }
            if not eligible:
                return
        with self._transition():
            current = {
                u for u in eligible if self._gpus[u].device_epoch == pending[u][0]
            }
            for u in current:
                gpu = self._gpus[u]
                lease_id = pending[u][1]
                if not lease_id or gpu.lease_evidence.get("last_lease_id") != lease_id:
                    continue
                if gpu.lease_id:
                    lease = self._leases[gpu.lease_id]
                    if (
                        lease.status != "expired"
                        or lease.role != "agent"
                        or set(lease.gpu_uuids) - current
                    ):
                        continue
                    self._release_granted_locked(
                        lease, final_status="expired", quality="degraded"
                    )
                if gpu.fences.get("watchdog-return") == lease_id:
                    del gpu.fences["watchdog-return"]
                elif gpu.fences.get("watchdog") == "forced:" + lease_id:
                    del gpu.fences["watchdog"]
                else:
                    continue
                gpu.lease_evidence = {**gpu.lease_evidence, "cleanup": "verified"}
                original = self._leases.get(lease_id)
                if (
                    original
                    and original.role == self._reserved_role
                    and not any(
                        gpu.fences.get(k) == v
                        for k, v in (
                            ("watchdog-return", lease_id),
                            ("watchdog", "forced:" + lease_id),
                            ("watchdog", "unresolved:" + lease_id),
                            ("runner", "clock_reset:" + lease_id),
                        )
                    )
                ):
                    original.reserved_return = (
                        "repaired"
                        if original.reserved_return == "repair_verified"
                        else "returned"
                    )
                gpu.device_epoch += 1
                if not gpu.fences:
                    gpu.status = (
                        "EXTERNAL_BUSY"
                        if gpu.external_busy_until is not None
                        else "IDLE"
                    )
                self._journal.append(
                    "physical_return_verified", gpu_uuid=u, lease_id=lease_id
                )
        self._dispatch_queue()

    def reconcile_telemetry(self) -> None:
        """Probe GPU telemetry outside the state lock with stale-probe epoch guards."""
        with self._lock:
            if self._lifecycle == "stopped" or not self._gpu_order:
                return
            snapshots: dict[str, tuple[int, str, int]] = {
                u: (
                    self._gpus[u].device_epoch,
                    self._gpus[u].status,
                    self._gpus[u].signal_bytes,
                )
                for u in self._gpu_order
            }
            uuids = list(self._gpu_order)
            indices = {u: self._gpus[u].index for u in uuids}
            held = [u for u in uuids if WORKAROUND_OWNER in self._gpus[u].fences]
            owners = {
                u: self._leases[g.lease_id]
                for u, g in self._gpus.items()
                if self._fleet_host and g.lease_id and g.role == "agent"
            }

        inventory = None
        isolated: set[str] = set()
        started = time.monotonic()
        barriers = dict.fromkeys(uuids, started)
        if self._monitor:
            telemetry_map, inventory, isolated = self._monitor.read(
                uuids,
                lambda: self._probe_after(uuids, started, bulk=True),
                {u: snapshots[u][0] for u in uuids},
                barriers,
                indices,
            )
        else:
            try:
                telemetry_map = self._gpu_provider.probe_all(uuids)
            except TelemetryError:
                telemetry_map = {}
        # Never count a verified worker or its descendants as competitors.
        foreign = set()
        for u, owner in owners.items():
            sample = telemetry_map.get(u)
            if sample and sample.processes and owner.host_pid:
                allowed = self._lease_descendants(
                    owner.host_pid,
                    owner.host_start_ticks,
                    owner.pid_namespace,
                    owner.nspids,
                )
                helper = self._signals.backend.snapshot(u).sm_pid
                if any(
                    p.pid != helper and p.pid not in allowed for p in sample.processes
                ):
                    foreign.add(u)

        # Match independent activity to the ordinary monitoring pass. A
        # persistent high reading never schedules additional driver queries.
        inactive = {
            u
            for u in held
            if self._inactive is not None
            and (sample := telemetry_map.get(u)) is not None
            and sample.uuid == u
            and sample.utilization_pct == 0
            and not sample.processes
            and self._inactive(u)
        }
        own_signal_pids = self._signals.backend.worker_pids()
        boot_matches = not self._fleet_host or self._proc.boot_id() == self._boot_id
        now = self._clock()
        signals_to_yield: list[str] = []
        yield_epochs: dict[str, int] = {}
        feedback: dict[str, float | None] = {}
        any_recovered = False

        with self._transition():
            for u in uuids:
                tel = telemetry_map.get(u)
                since = barriers[u]
                gpu = self._gpus.get(u)
                if gpu is None:
                    continue
                if self._policy:
                    if (
                        self._handoff
                        or gpu.device_epoch != snapshots[u][0]
                        or u in self._unverified
                    ):
                        continue
                    if not boot_matches:
                        a = self._admission[u]
                        a.reset()
                        a.fault = "boot_unverified"
                        continue
                    a = self._admission[u]
                    if u in self._recovering or (
                        a.observed is not None and a.observed > since
                    ):
                        continue
                    if (
                        tel
                        and tel.uuid == u
                        and tel.index != gpu.index
                        and since <= tel.probed_at
                        and tel.index >= 0
                        and (
                            inventory is not None
                            and inventory.get(u) == tel.index
                            or inventory is None
                            and gpu.index < 0
                            and tel.index not in self._uuid_by_index
                            and sum(
                                s.index == tel.index for s in telemetry_map.values()
                            )
                            == 1
                        )
                        and not gpu.lease_id
                        and not gpu.pending_lease_id
                    ):
                        # UUIDs remain authoritative when a device returns
                        # under a different host index.
                        if self._uuid_by_index.get(gpu.index) == u:
                            self._uuid_by_index.pop(gpu.index)
                        gpu.index = tel.index
                        self._uuid_by_index[tel.index] = u
                    if tel is None and inventory is not None and u not in inventory:
                        if self._uuid_by_index.get(gpu.index) == u:
                            self._uuid_by_index.pop(gpu.index)
                        if a.device.missing < a.policy.health.missing_confirmations:
                            a.device.missing += 1
                        if (
                            a.device.missing >= a.policy.health.missing_confirmations
                            and a.device.blocked != "device_missing"
                        ):
                            self._fault_locked(
                                u, "absent:" + str(gpu.device_epoch), "device_missing"
                            )
                    else:
                        a.device.missing = 0
                        if (
                            u in isolated
                            and inventory is not None
                            and u in inventory
                            and not a.device.red
                        ):
                            self._fault_locked(
                                u, f"probe:{since}", "device_probe_failed"
                            )
                    if (
                        a.device.blocked
                        and not gpu.lease_id
                        and not gpu.pending_lease_id
                        and self._signal_active(gpu)
                    ):
                        signals_to_yield.append(u)
                        yield_epochs[u] = gpu.device_epoch
                if (
                    tel is None
                    or tel.uuid != u
                    or tel.index != gpu.index
                    or (
                        self._fleet_host
                        and (
                            not tel.memory_verified
                            or not since <= tel.probed_at <= time.monotonic()
                            or time.monotonic() - tel.probed_at
                            > self._admission[u].policy.health.sample_max_age_seconds
                        )
                    )
                ):
                    if self._fleet_host and gpu.device_epoch == snapshots[u][0]:
                        self._admission[u].reset()
                        self._admission[u].fault = "telemetry_unavailable"
                        gpu.recovery_clean_count = 0
                        gpu.utilization_pct = None
                        gpu.memory_used_mib = None
                    continue

                if self._fleet_host:
                    # Absence removes the old index alias even if the device
                    # returns to the same slot before the next cold start.
                    self._uuid_by_index.setdefault(tel.index, u)
                    self._ordinary[u] = (snapshots[u][0], tel.probed_at, u in inactive)
                    if gpu.lease_id or gpu.fences or self._admission[u].device.blocked:
                        a = self._admission[u]
                        a.observed = tel.probed_at
                        if (
                            a.fault == "telemetry_unavailable"
                            and tel.utilization_pct is not None
                        ):
                            a.fault = None
                        if gpu.lease_id:
                            a.leased_load = u in foreign or (
                                self._leases[gpu.lease_id].grant_health.get(u)
                                == "yellow"
                                and a.leased_load
                                and bool(tel.processes or tel.utilization_pct)
                            )
                # Always refresh read-only display telemetry.
                gpu.utilization_pct = tel.utilization_pct
                gpu.memory_used_mib = tel.memory_used_mib
                gpu.process_count = len(tel.processes)
                gpu.signal_process_count = sum(
                    p.pid in own_signal_pids for p in tel.processes
                )

                snap_epoch, _, snap_sig_bytes = snapshots[u]
                # Stale-probe guard: never touch a GPU whose epoch changed or that is active/pending.
                if (
                    gpu.device_epoch != snap_epoch
                    or gpu.status == "LEASED"
                    or gpu.lease_id is not None
                    or gpu.pending_lease_id is not None
                ):
                    continue

                if gpu.fences:
                    gpu.status = "FENCED"
                    continue

                if self._admission:
                    a = self._admission[u]
                    if self._handoff or a.device.blocked:
                        continue
                    if a.fault == "signal_unverified" and self._signal_active(gpu):
                        signals_to_yield.append(u)
                        yield_epochs[u] = gpu.device_epoch
                        continue
                    active = a.sm_active
                    ok = self._observe_gpu(gpu, tel, since)
                    if not ok:
                        if self._queue and a.busy in SHAREABLE:
                            any_recovered = True
                        if self._signal_active(gpu) and a.fault != "settling":
                            signals_to_yield.append(u)
                            yield_epochs[u] = gpu.device_epoch
                        continue
                    if active and not a.sm_active:
                        gpu.status = "IDLE"
                        a.fault = "signal_error"
                        a.retry_at = (
                            self._mono() + a.policy.health.scan_interval_seconds
                        )
                        continue
                    if a.sm_active:
                        feedback[u] = tel.utilization_pct if not a.foreign else None
                    if gpu.status == "EXTERNAL_BUSY":
                        gpu.recovery_clean_count += 1
                        if gpu.external_busy_until and now < gpu.external_busy_until:
                            continue
                        if gpu.recovery_clean_count < a.policy.health.clean_samples:
                            continue
                        gpu.status = "IDLE"
                        gpu.external_busy_until = None
                        gpu.recovery_clean_count = 0
                        gpu.device_epoch += 1
                        self._journal.append("gpu_recovered_idle", gpu_uuid=u)
                    if self._queue:
                        any_recovered = True
                    continue
                expected_sig_mib = (
                    (snap_sig_bytes + _MIB - 1) // _MIB if snap_sig_bytes > 0 else 0
                )
                idle = is_telemetry_idle(
                    tel,
                    profile="normal",
                    clean_vram=False,
                    clean_vram_max_mib=self._config.clean_vram_max_mib,
                    normal_idle_max_mib=self._config.normal_idle_max_mib,
                    ignore_pids=own_signal_pids,
                    expected_signal_mib=expected_sig_mib,
                )

                if gpu.status in ("IDLE", "STANDBY"):
                    if not idle:
                        # External user occupied an unleased GPU! Yield standby signal & cooldown.
                        gpu.device_epoch += 1
                        if gpu.partial_holder_lease_id is not None:
                            partial_lease = self._leases.get(
                                gpu.partial_holder_lease_id
                            )
                            if (
                                partial_lease is not None
                                and u in partial_lease.partial_gpu_uuids
                            ):
                                partial_lease.partial_gpu_uuids.remove(u)
                            gpu.partial_holder_lease_id = None
                        if gpu.signal_bytes > 0:
                            signals_to_yield.append(u)
                        gpu.status = "EXTERNAL_BUSY"
                        gpu.external_busy_until = (
                            now + self._config.external_busy_cooldown_s
                        )
                        gpu.recovery_clean_count = 0
                        self._journal.append(
                            "gpu_external_busy",
                            gpu_uuid=u,
                            reason="monitor_detected_external_usage",
                            external_busy_until=gpu.external_busy_until,
                        )
                elif gpu.status == "EXTERNAL_BUSY" and (
                    gpu.external_busy_until is None or now >= gpu.external_busy_until
                ):
                    strict_clean = is_telemetry_idle(
                        tel,
                        profile="normal",
                        clean_vram=False,
                        clean_vram_max_mib=self._config.clean_vram_max_mib,
                        normal_idle_max_mib=self._config.normal_idle_max_mib,
                        ignore_pids=own_signal_pids,
                        expected_signal_mib=0,
                    )
                    if strict_clean:
                        gpu.recovery_clean_count += 1
                        required = max(
                            2 if self._fleet_host else 1,
                            self._config.recovery_clean_scans,
                        )
                        if gpu.recovery_clean_count >= required:
                            gpu.status = "IDLE"
                            gpu.external_busy_until = None
                            gpu.recovery_clean_count = 0
                            gpu.device_epoch += 1
                            any_recovered = True
                            self._journal.append("gpu_recovered_idle", gpu_uuid=u)
                    else:
                        gpu.recovery_clean_count = 0
                        gpu.external_busy_until = (
                            now + self._config.external_busy_cooldown_s
                        )

        for u, value in feedback.items():
            self._signals.backend.feedback(u, value)
        for u in signals_to_yield:
            if self._admission:
                with self._signals.gpu_lock(u):
                    with self._lock:
                        gpu = self._gpus[u]
                        if (
                            gpu.lease_id
                            or gpu.pending_lease_id
                            or gpu.device_epoch != yield_epochs[u]
                        ):
                            continue
                    self._drop_signals(gpu)
                continue
            self._signals.release_with_lock(u)
            with self._lock:
                self._gpus[u].signal_bytes = self._signals.backend.active_bytes(u)

        if signals_to_yield:
            self._bg_wake.set()
        if any_recovered:
            self._dispatch_queue()

    def reconcile_standby_signals(self) -> None:
        """Maintain configured ``standby_gpus`` VRAM/SM-pulse signals with epoch guards."""
        if self._admission:
            self._fleet_standby()
            return
        target = self._config.standby_gpus
        mib = self._config.signal_vram_mib
        if mib <= 0:
            return

        to_arm: list[tuple[str, int]] = []
        to_release: list[str] = []

        with self._lock:
            if self._lifecycle == "stopped" or self._handoff:
                return
            standby_uuids = [
                u for u in self._gpu_order if self._gpus[u].status == "STANDBY"
            ]
            if len(standby_uuids) < target:
                need = target - len(standby_uuids)
                candidates = [
                    u
                    for u in self._gpu_order
                    if (
                        self._gpus[u].status == "IDLE"
                        and self._gpus[u].lease_id is None
                        and self._gpus[u].pending_lease_id is None
                        and self._gpus[u].partial_holder_lease_id is None
                        and not self._gpus[u].fences
                    )
                ]

                # Prefer reserved-pinned GPUs first for standby protection.
                def _standby_sort_key(uuid_key: str) -> tuple[int, int]:
                    dev = self._gpus[uuid_key]
                    is_reserved_pin = (
                        0
                        if (dev.pin is not None and dev.pin.role == self._reserved_role)
                        else 1
                    )
                    return (is_reserved_pin, dev.index)

                candidates.sort(key=_standby_sort_key)
                for u in candidates[:need]:
                    to_arm.append((u, self._gpus[u].device_epoch))
            elif len(standby_uuids) > target:
                to_release = standby_uuids[target:]

        for u in to_release:
            with self._signals.gpu_lock(u):
                with contextlib.suppress(Exception):
                    self._signals.backend.release(u)
                with self._lock:
                    gpu = self._gpus[u]
                    gpu.signal_bytes = self._signals.backend.active_bytes(u)
                    if gpu.status == "STANDBY" and gpu.signal_bytes == 0:
                        gpu.status = "IDLE"

        for u, expected_epoch in to_arm:
            with self._signals.gpu_lock(u):
                with self._lock:
                    gpu = self._gpus[u]
                    if (
                        self._current_lifecycle_locked() == "stopped"
                        or self._handoff
                        or gpu.device_epoch != expected_epoch
                        or gpu.status != "IDLE"
                        or gpu.fences
                        or gpu.lease_id is not None
                        or gpu.pending_lease_id is not None
                        or gpu.partial_holder_lease_id is not None
                    ):
                        continue
                try:
                    alloc = self._signals.backend.allocate(
                        u, mib, self._config.signal_mode
                    )
                except (SignalError, OSError, RuntimeError) as exc:
                    with self._transition():
                        self._journal.append(
                            "signal_allocate_error", gpu_uuid=u, error=str(exc)
                        )
                    continue

                # Re-verify epoch after unlocked allocation; immediately release if invalidated!
                invalidated = False
                with self._transition():
                    gpu = self._gpus[u]
                    if (
                        self._current_lifecycle_locked() == "stopped"
                        or self._handoff
                        or gpu.device_epoch != expected_epoch
                        or gpu.status != "IDLE"
                        or gpu.fences
                        or gpu.lease_id is not None
                        or gpu.pending_lease_id is not None
                        or gpu.partial_holder_lease_id is not None
                    ):
                        invalidated = True
                    else:
                        gpu.status = "STANDBY"
                        gpu.signal_bytes = alloc.allocated_bytes
                        gpu.device_epoch += 1
                        self._journal.append(
                            "gpu_standby_armed",
                            gpu_uuid=u,
                            signal_bytes=alloc.allocated_bytes,
                            mode=alloc.mode,
                        )
                if invalidated:
                    with contextlib.suppress(Exception):
                        self._signals.backend.release(u)
                    with self._transition():
                        gpu = self._gpus[u]
                        gpu.signal_bytes = self._signals.backend.active_bytes(u)
                        if WORKAROUND_OWNER in gpu.fences:
                            # The standby effect occurred after the observation.
                            # Keep the hold but invalidate the confirmation.
                            gpu.device_epoch += 1
