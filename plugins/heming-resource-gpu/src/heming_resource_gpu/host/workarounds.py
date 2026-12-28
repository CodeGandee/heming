"""Host-wide coordination of registered, allocation-scoped workarounds."""

from __future__ import annotations

import contextlib
import logging
import subprocess
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from heming.mgr.state import StateError

from ..telemetry import NvidiaSmiProvider
from ..watchdog.gpu_telemetry import NvidiaTelemetry
from ..watchdog.ledger import NS
from .contracts import Document
from .scheduler import Pool
from .workaround_gpu import CUDA, MIB, driver_events, effective_bytes
from .workaround_history import History, Instant, cooling, incident, now, resolved
from .workaround_policy import WorkaroundSettings
from .workaround_recovery import Observer, Recovery, observe, outstanding

if TYPE_CHECKING:
    from .authority import Authority

_LOG = logging.getLogger(__name__)
_FAILURES = (ValueError, OSError, RuntimeError, StateError, subprocess.SubprocessError)


@dataclass
class _Window:
    """Transient confirmation never survives a transfer or restart."""

    identity: tuple[object, ...] = ()
    last_lease: str | None = None
    active: bool = False
    periodic_ns: int = 0
    next_ns: int = 0
    samples: list[Document] = field(default_factory=list)
    idle_ns: int | None = None
    idle_sample_at: float | None = None
    intent: set[str] = field(default_factory=set)


class Coordinator:
    """Coalesce GPU events and serialize the slow work per physical UUID.

    Parameters
    ----------
    authority
        The sole writer of host allocations and ownership transfers.
    clock
        Boot-relative and operator-visible time source.
    """

    def __init__(self, authority: Authority, clock: Callable[[], Instant] = now):
        self.authority = authority
        self.policy = authority.policy
        self.history = History(authority.store)
        self.clock = clock
        self.recovery = Recovery(self.policy, self.history, clock)
        # Simulated providers must never fall through to a real GPU.
        self.sensor: Observer | None = (
            NvidiaTelemetry()
            if isinstance(authority.provider, NvidiaSmiProvider)
            else None
        )
        self._windows: dict[tuple[str, str], _Window] = {}
        self._pending: dict[Pool, set[str]] = {}
        self._events_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._loop, name="host-workarounds", daemon=True
        )
        self._workers = ThreadPoolExecutor(
            max_workers=8, thread_name_prefix="workaround"
        )
        self._running: dict[str, Future[None]] = {}
        self._faults: dict[str, set[int]] = {}
        self._since = self.clock().utc
        self._pending_device: dict[str, set[str]] = {}

    def start(self) -> None:
        """Start background sweeps after the host endpoint is ready."""
        if self.sensor is not None:
            self._thread.start()

    def close(self) -> None:
        """Stop new dispatch and wait for bounded outstanding actions."""
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join()
        self._workers.shutdown(wait=True, cancel_futures=True)

    def notify(self, pool: Pool, trigger: str) -> None:
        """Record demand without holding up the request waiting for capacity."""
        if self.sensor is not None:
            with self._events_lock:
                self._pending.setdefault(pool, set()).add(trigger)

    def _loop(self) -> None:
        while not self._stop.wait(self.history.poll_delay(self.clock())):
            try:
                self._scan()
            except _FAILURES:
                _LOG.exception("Workaround scheduling failed")

    def _scan(self) -> None:
        if self.clock().utc - self._since >= 5:
            until = self.clock().utc
            if any(
                self.policy.settings(k).mode != "disabled"
                and self.policy.settings(k).triggers.driver_fault
                for k in self.policy.registry
            ):
                with contextlib.suppress(*_FAILURES, KeyError):
                    for device, codes in driver_events(self._since).items():
                        self._faults.setdefault(device, set()).update(codes)
            self._since = until
        for uuid, future in list(self._running.items()):
            if future.done():
                self._running.pop(uuid)
                if future.exception():
                    _LOG.error(
                        "Workaround observation deferred for %s",
                        uuid,
                        exc_info=future.exception(),
                    )
        with self._events_lock:
            pending, self._pending = self._pending, {}
        scopes: list[tuple[Pool, str, int]] = []
        with self.authority.lock:
            if self.authority.draining:
                return
            for pool in self.authority.pools.values():
                r = self.authority.scope(pool)
                if r is not None:
                    scopes.extend(
                        (pool, u, r["generation"]) for u in r["allocation"]["uuids"]
                    )
        owned = {u for _, u, _ in scopes}
        for uuid in (self._faults.keys() | self._pending_device.keys()) - owned:
            self._faults.pop(uuid, None)
            self._pending_device.pop(uuid, None)
        for pool, uuid, generation in scopes:
            if pool in pending:
                self._pending_device.setdefault(uuid, set()).update(pending[pool])
            if uuid not in self._running:
                self._running[uuid] = self._workers.submit(
                    self.step,
                    pool,
                    uuid,
                    generation,
                    self._pending_device.pop(uuid, set()),
                    self._faults.pop(uuid, set()),
                )

    @contextlib.contextmanager
    def _pinned(self, pool: Pool, generation: int) -> Iterator[Document | None]:
        # Pin under the same lock as release and canary handoff. Do not
        # perform telemetry or external reservation RPCs under that lock.
        with self.authority.lock:
            r = self.authority.scope(pool)
            if (
                r is not None
                and not self.authority.draining
                and self.authority.pools.get(pool.name) is pool
                and r["generation"] == generation
                and r["allocation_id"] == pool.allocation
                and r["allocation_generation"] == pool.generation
            ):
                pool.enter()
            else:
                r = None
        try:
            yield r
        finally:
            if r is not None:
                pool.leave()

    def step(
        self, pool: Pool, uuid: str, generation: int, events: set[str], faults: set[int]
    ) -> None:
        """Advance one device once, never sleeping through the confirmation window.

        Parameters
        ----------
        pool, uuid, generation
            Current scheduler, physical device and attachment generation.
        events, faults
            Coalesced admission or lifecycle triggers and optional native Xids.
        """
        if self.sensor is None or self._stop.is_set():
            return
        for name, descriptor in self.policy.registry.items():
            with self.policy.lock:
                cfg = self.policy.settings(name)
                revision = self.policy.revision
            if (
                descriptor.detection != CUDA
                or descriptor.verification != "utilization_cleared"
            ):
                continue
            snap = pool.workaround_snapshot(uuid)
            if not snap:
                return
            window = self._windows.setdefault((uuid, name), _Window())
            at = self.clock()
            triggers = set(events)
            if snap["queue_depth"]:
                triggers.add("lease_request")
            if faults:
                triggers.add("driver_fault")
            lease = snap["last_lease_id"]
            if not snap["active_leases"] and (
                window.active or lease and lease != window.last_lease
            ):
                triggers.add("workload_exit")
            window.last_lease, window.active = lease, bool(snap["active_leases"])
            identity = (
                pool.name,
                pool.allocation,
                pool.generation,
                generation,
                snap["membership_generation"],
                snap["device_epoch"],
                snap["signal_generation"],
                snap["pool_generation"],
                lease,
                revision,
                at.boot,
            )
            if window.identity != identity:
                window.identity = identity
                window.samples.clear()
                window.idle_ns = None
                window.idle_sample_at = None
                window.next_ns = window.periodic_ns = 0
                window.intent.clear()
            if at.elapsed_ns >= window.periodic_ns:
                triggers.add("periodic")
                window.periodic_ns = at.elapsed_ns + int(cfg.scan_interval_s * NS)
            triggers = {k for k in triggers if getattr(cfg.triggers, k, False)}
            row = self.history.current(uuid, name)
            if row and outstanding(row):
                verifying = row["attempts"][-1].get("verification") == "pending"
                if verifying or (
                    row["incident_id"] == snap["incident_id"]
                    and at.elapsed_ns >= window.next_ns
                ):
                    with self._pinned(pool, generation) as owner:
                        if owner:
                            row["triggers"] = sorted(set(row["triggers"]) | triggers)
                            if verifying:
                                self.recovery.verify(
                                    pool,
                                    {**snap, "attachment_generation": generation},
                                    row,
                                    self.sensor,
                                    lambda: self._authorized(owner),
                                )
                            else:
                                window.next_ns = at.elapsed_ns + 10 * NS
                                self.recovery.reconcile(row)
                return
            if snap["incident_id"] and (
                not row or snap["incident_id"] != row["incident_id"]
            ):
                return
            suspect = self._candidate(snap, cfg)
            if row is None:
                if cfg.mode == "disabled" or not triggers or not suspect:
                    continue
                row = incident(uuid, name, at)
            row.update(
                registration=snap["registration"],
                membership_generation=snap["membership_generation"],
                allocation_id=pool.allocation,
                allocation_generation=pool.generation,
                attachment_generation=generation,
                lease_id=lease,
                policy_revision=revision,
                handler_version=descriptor.version,
                held=bool(snap["incident_id"]),
            )
            passive = {
                key: snap[key]
                for key in (
                    "utilization_pct",
                    "memory_used_mib",
                    "process_count",
                    "signal_bytes",
                    "signal_verified",
                    "sm_active",
                    "reason",
                )
            }
            passive["effective_vram_bytes"] = effective_bytes(snap)
            passive["vram_threshold_mib"] = cfg.detection.vram_threshold_mib
            if row.get("passive") != passive:
                row.update(passive=passive, passive_at=at.utc)
            row["triggers"] = sorted(set(row["triggers"]) | triggers)
            if faults and cfg.triggers.driver_fault:
                row["xids"] = sorted(set(row.get("xids", [])) | faults)
            if not snap["eligible"] or not suspect:
                window.samples.clear()
                window.intent.clear()
                self._passive(row, pool, snap, window, at, cfg)
                self.history.publish(row, at)
                continue
            window.idle_ns = None
            window.intent.update(triggers)
            if cooling(row, at):
                window.samples.clear()
                row.update(disposition="backoff")
                self.history.publish(row, at)
                continue
            if cfg.mode == "disabled":
                row.update(disposition="disabled", reason="policy_disabled")
                self.history.publish(row, at)
                continue
            if (
                not (window.intent or window.samples or row["failures"] or row["held"])
                or at.elapsed_ns < window.next_ns
            ):
                self.history.publish(row, at)
                continue
            window.intent.clear()
            window.next_ns = at.elapsed_ns + int(
                min(2.0, cfg.confirmation_window_s / 2) * NS
            )
            if snap["signal_active"]:
                window.samples.clear()
                row["screening"] = passive
                if cfg.mode == "automatic":
                    self._intervene(row, pool, snap, generation, False)
                else:
                    row.update(disposition="deferred", reason="standby_signal")
                    self.history.publish(row, at)
                continue
            verdict, sample = observe(self.sensor, uuid, cfg)
            completed = self.clock()
            if sample and (
                not at.elapsed_ns <= sample["boot_ns"] <= completed.elapsed_ns
                or completed.boot != snap["boot_id"]
                or at.boot != completed.boot
            ):
                verdict = "stale_confirmation"
            row["observation"] = sample
            if verdict != "suspect":
                window.samples.clear()
                row.update(disposition="deferred", reason=verdict)
                window.next_ns = at.elapsed_ns + int(cfg.scan_interval_s * NS)
            else:
                if window.samples and (
                    window.samples[-1]["pci"] != sample["pci"]
                    or window.samples[-1]["boot_ns"] >= sample["boot_ns"]
                    or sample["boot_ns"] - window.samples[-1]["boot_ns"]
                    > max(6 * NS, cfg.confirmation_window_s * NS)
                ):
                    window.samples.clear()
                window.samples.append(sample)
                row.update(disposition="confirming", reason="suspect")
                if (
                    len(window.samples) >= 3
                    and sample["boot_ns"] - window.samples[0]["boot_ns"]
                    >= cfg.confirmation_window_s * NS
                ):
                    row["confirmation"] = [
                        window.samples[0],
                        window.samples[-2],
                        sample,
                    ]
                    window.samples.clear()
                    window.next_ns = at.elapsed_ns + int(cfg.scan_interval_s * NS)
                    row["disposition"] = "observed"
                    if cfg.mode == "automatic":
                        self._intervene(row, pool, snap, generation, True)
                        continue
            self.history.publish(row, self.clock())

    @staticmethod
    def _candidate(snap: Document, cfg: WorkaroundSettings) -> bool:
        net = effective_bytes(snap)
        utilization = snap["utilization_pct"]
        return bool(
            utilization is not None
            and cfg.detection.utilization_pct <= utilization <= 100
            and net is not None
            and net < cfg.detection.vram_threshold_mib * MIB
            and snap["process_count"] == 0
        )

    def _passive(
        self,
        row: Document,
        pool: Pool,
        snap: Document,
        window: _Window,
        at: Instant,
        cfg: WorkaroundSettings,
    ) -> None:
        """Use ordinary scheduling evidence during cooldown, without extra CUDA probes."""
        backoff = cooling(row, at)
        used = snap["memory_used_mib"]
        sample_at = snap["ordinary_sample_at"]
        if (
            not snap["eligible"]
            or sample_at is None
            or snap["boot_id"] != at.boot
            or snap["signal_active"]
            or row["held"]
            and not snap["ordinary_inactive"]
            or snap["utilization_pct"] != 0
            or snap["process_count"] != 0
            or used is None
            or not 0 <= used < cfg.detection.vram_threshold_mib
        ):
            window.idle_ns = None
            window.idle_sample_at = None
            row.update(
                disposition="backoff" if backoff else "deferred",
                reason=snap["reason"] if not snap["eligible"] else "ordinary_activity",
            )
            return
        if window.idle_ns is None:
            window.idle_ns = at.elapsed_ns
            window.idle_sample_at = sample_at
        elif (
            window.idle_sample_at is not None
            and sample_at > window.idle_sample_at
            and at.elapsed_ns - window.idle_ns >= NS
        ):
            window.idle_ns = at.elapsed_ns
            window.idle_sample_at = sample_at
            with self._pinned(pool, row["attachment_generation"]) as owner:
                if (
                    owner is None
                    or not self._authorized(owner)
                    or self.policy.revision != row["policy_revision"]
                ):
                    return
                if row["held"]:
                    safe = pool.workaround_release(
                        snap,
                        vram_threshold_mib=cfg.detection.vram_threshold_mib,
                        passive=True,
                    )
                else:
                    safe = True
                if safe:
                    resolved(row, "spontaneous", at)

    def _authorized(self, record: Document) -> bool:
        if self._stop.is_set() or self.authority.draining:
            return False
        try:
            self.authority._reserve("verify", record)
        except _FAILURES:
            return False
        return True

    def _intervene(
        self, row: Document, pool: Pool, snap: Document, generation: int, dispatch: bool
    ) -> None:
        assert self.sensor is not None
        with self._pinned(pool, generation) as owner:
            if (
                owner is None
                or not self._authorized(owner)
                or self.policy.revision != row["policy_revision"]
            ):
                row.update(disposition="deferred", reason="authority_changed")
                self.history.publish(row, self.clock())
                return
            row.update(disposition="fencing", reason="suspect")
            self.history.publish(row, self.clock())
            hold = pool.workaround_hold(snap, row["incident_id"])
            if not hold:
                row.update(disposition="deferred", reason="hold_unverified")
                self.history.publish(row, self.clock())
                return
            row.update(held=True, disposition="held")
            self.history.publish(row, self.clock())
            if dispatch:
                self.recovery.dispatch(
                    pool, hold, row, self.sensor, lambda: self._authorized(owner)
                )
