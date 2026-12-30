"""Host-only instantiation of resource queues and supervised execution."""

from __future__ import annotations

import contextlib
import logging
import math
import os
import re
import select
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

from heming.mgr.proc import LinuxProcReader, ProcIdentity
from heming.mgr.state import StateError
from heming.mgr.storage import ManagerStore

from ..admission import AdmissionPolicy
from ..gpu_state import ClaimRequest, GpuRunState, GpuServeConfig
from ..models import RESERVED_ROLE, RESERVED_SLOT_NAME, WORKAROUND_OWNER
from ..scheduling import validate_grant
from ..signaling import (
    CudaSignalBackend,
    FakeSignalBackend,
    SignalBackend,
    SignalSnapshot,
    verify_proof,
)
from ..telemetry import (
    DEFAULT_RECOVERY_VRAM_THRESHOLD_MIB,
    FakeGPUProvider,
    GPUProvider,
    NvidiaSmiProvider,
    fleet_idle,
)
from ..watchdog.gpu_telemetry import NvidiaTelemetry
from .contracts import (
    Allocation,
    Attachment,
    Document,
    Request,
    fingerprint,
    parse_contract,
)
from .execution import ExecutionService
from .gpu_policy import GpuPolicy
from .identity import Runtime, cgroup
from .jobs import TERMINAL, execution_closure, read

_LOG = logging.getLogger(__name__)
_GUARD_CHECK_INTERVAL_S = 5.0
_RESERVED_PREFIX = f"{RESERVED_ROLE}-"


class _HostProcesses(LinuxProcReader):
    """Preserve Docker namespace evidence when cross-UID readlink is denied."""

    def confirmed_exit(self, pid: int) -> bool:
        """Check for an absent PID or a zombie via a stable kernel handle."""
        from ..watchdog.targets import pidfd_open

        try:
            fd = pidfd_open(pid)
        except ProcessLookupError:
            return True
        try:
            poll = select.poll()
            poll.register(fd, select.POLLIN)
            return any(events & select.POLLIN for _, events in poll.poll(0))
        finally:
            os.close(fd)

    def read_process(self, pid: int) -> ProcIdentity | None:
        process = super().read_process(pid)
        if not process or len(process.nspids) != 2:
            return process
        # Runtime.resolve has already checked the complete cgroup against
        # the live init. Preserve that identity for restart comparisons.
        with contextlib.suppress(OSError):
            match = re.search(
                r"/(?:docker-)?([a-f0-9]{64})(?:\.scope)?(?:/|$)", cgroup(pid)
            )
            if match:
                hint = "docker:" + match[1]
                if process.pid_namespace:
                    hint = process.pid_namespace + "@" + hint
                return replace(process, pid_namespace=hint)
        return process

    def _children(self, pid: int) -> set[int]:
        # Linux lists children under the thread that created them.
        tasks = self._proc_root / str(pid) / "task"
        children: set[int] = set()
        threads = list(tasks.iterdir())
        if tasks / str(pid) not in threads:
            raise ValueError("incomplete thread listing")
        for task in threads:
            for value in (task / "children").read_bytes().split():
                if not re.fullmatch(rb"[1-9][0-9]{0,9}", value):
                    raise ValueError("invalid child PID")
                children.add(int(value))
        return children

    def tree_snapshot(
        self, root_pid: int, root_start_ticks: int | None
    ) -> dict[int, ProcIdentity]:
        """Inspect the leased Docker worker's subtree independently on each probe.

        Parameters
        ----------
        root_pid, root_start_ticks
            Host process identity verified at admission.
        """
        root = self.read_process(root_pid)
        if root is None or root.pid != root_pid:
            return {}
        if root_start_ticks is None or len(root.nspids) != 2:
            return self.list_processes()
        if root.start_ticks != root_start_ticks or root.nspids[0] != root_pid:
            return {}
        found = {root_pid: root}
        pending = [root]
        try:
            while pending:
                parent = pending.pop()
                for pid in self._children(parent.pid):
                    if pid in found:
                        continue
                    child = self.read_process(pid)
                    if (
                        child is None
                        or child.pid != pid
                        or child.ppid != parent.pid
                        or child.start_ticks < parent.start_ticks
                    ):
                        continue
                    found[pid] = child
                    pending.append(child)
        except (OSError, ValueError):
            # Unsupported kernel, restricted procfs, or a thread exited.
            # Discard partial evidence and rebuild from the process table.
            return self.list_processes()
        # A parent can exit or be replaced during traversal. Recheck the
        # anchor last. The common ancestry walk drops disconnected branches.
        return {
            pid: found[pid]
            for pid in reversed(found)
            if self.read_process(pid) == found[pid]
        }


class Pool:
    """One physical queue per allocation, shared by reserved runners and workers."""

    def __init__(
        self,
        root: Path,
        name: str,
        record: Document,
        provider: GPUProvider,
        runtime: Runtime,
        helper_image: str | None,
        gpu_policy: GpuPolicy | None = None,
        backend: SignalBackend | None = None,
        checkpoints: dict[str, Document] | None = None,
        unverified: set[str] | None = None,
        verify_membership: Callable[[dict[str, int]], None] | None = None,
    ) -> None:
        self.root = root
        self.name = name
        self.runtime = runtime
        self.provider = provider
        self.helper_image = helper_image
        self.allocation = record["allocation_id"]
        self.generation = record["allocation_generation"]
        self.unbound = bool(record.get("unbound"))
        self.member_generations = record.get("member_generations", {})
        self._verify_membership = verify_membership
        self.lock = threading.RLock()
        # Acquired by the authority while pinning a request. Never perform
        # settlement, storage or device I/O while holding this condition.
        self._lifetime = threading.Condition()
        self._inflight = 0
        self._transferring = False
        self._sessions: set[str] = set()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._monitor = threading.Thread(
            target=self._watch, name=f"host-jobs-{name}", daemon=True
        )
        alloc = parse_contract(Allocation, record["allocation"])
        self._worker_permissions = alloc.worker_allow_yellow
        self._qualifying = bool(record.get("qualification_parent"))
        self._intervention = {uuid: threading.Lock() for uuid in alloc.uuids}
        self.gpu_policy = gpu_policy or GpuPolicy()
        policy = AdmissionPolicy.from_host(self.gpu_policy)
        config = GpuServeConfig.from_mapping(
            {
                **alloc.model_dump(),
                "eligible_gpus": alloc.uuids,
                "run_id": self.allocation,
                "max_reserve_ttl_s": 86400,
                "monitor_interval_s": self.gpu_policy.gpu_health.scan_interval_seconds,
                "recovery_clean_scans": self.gpu_policy.gpu_health.clean_samples,
                "external_busy_cooldown_s": self.gpu_policy.gpu_busyness.cooldown_seconds,
            }
        )
        self.store = ManagerStore(
            root, config.to_core_serve_config(), pool_documents=True
        )
        try:
            self.state = GpuRunState(
                config,
                provider,
                store=self.store,
                fleet_host=True,
                unverified=unverified,
                inactive=(lambda _: True)
                if isinstance(provider, FakeGPUProvider)
                else NvidiaTelemetry().inactive,
                proc_reader=_HostProcesses(),
                gpu_policy=policy,
                worker_pool=(self.name, self.allocation, self.generation),
                worker_scope_gone=self._worker_scope_gone,
                signal_backend=backend
                or (
                    FakeSignalBackend(provider)
                    if isinstance(provider, FakeGPUProvider)
                    else CudaSignalBackend()
                ),
            )
            if {gpu["uuid"] for gpu in self.state.get_status()["gpus"]} != set(
                alloc.uuids
            ):
                raise ValueError("allocated hardware unavailable")
            if checkpoints:
                self.state.inherit_physical(checkpoints)
            self.jobs = ExecutionService(root, authorize=self._authorize_session)
            self._restore_sessions()
            self.reconcile(check_guards=True)
            self.state.start_background()
            self._monitor.start()
        except BaseException:
            self.store.close()
            raise

    def _worker_scope_gone(self, scope: Document) -> bool:
        """Verify removal of the original container even after a replacement."""
        if (
            scope.get("registration") != self.name
            or scope.get("allocation_id") != self.allocation
            or scope.get("allocation_generation") != self.generation
        ):
            return False
        try:
            original = parse_contract(Attachment, scope["attachment"])
            # Avoid a Docker inspection per monitor pass while the original
            # init is alive. Losing sight of that PID never proves removal.
            init = self.runtime.proc.read_process(original.init_pid)
            if (
                init is not None
                and init.start_ticks == original.start_ticks
                and self.runtime.proc.boot_id() == original.boot_id
            ):
                return False
            return self.runtime.gone(original) is True
        except (KeyError, ValueError, OSError, subprocess.SubprocessError):
            # An unavailable runtime cannot certify that the old scope is gone.
            return False

    @property
    def inflight(self) -> int:
        """Count request pins independently of the settlement lock."""
        with self._lifetime:
            return self._inflight

    def enter(self) -> None:
        """Protect the allocation through an in-flight operation."""
        with self._lifetime:
            if self._stop.is_set():
                raise StateError(503, "host_draining")
            if self._transferring:
                raise StateError(409, "transfer_pending")
            self._inflight += 1

    def leave(self) -> None:
        """Drop the request pin without releasing resources."""
        with self._lifetime:
            self._inflight -= 1
            if not self._inflight:
                self._lifetime.notify_all()

    def interrupt(self) -> None:
        """Wake queued requests without cancelling admission or extending a deadline."""
        with self._lifetime:
            self._stop.set()
        self._wake.set()

    def close(self, *, retire: bool = True) -> None:
        """Release native signal handles while preserving the lease journal."""
        self.interrupt()
        with self._lifetime:
            self._lifetime.wait_for(lambda: self._inflight == 0)
        self._monitor.join()
        self.state.stop_background()
        if retire:
            for uuid in self._intervention:
                self.state.signal_controller.release_with_lock(uuid)
        self.store.close()

    @contextlib.contextmanager
    def handoff(self, *, force: bool = False, retire: bool = True) -> Iterator[None]:
        """Exclude new maintenance and standby during release or qualification.

        Notes
        -----
        The authority serializes new RPCs and admission during this operation.
        A failed transfer resumes signal management on the existing pool.
        """
        with self._lifetime:
            if self._inflight or self._transferring or self._stop.is_set():
                raise StateError(409, "active_requests")
            self._transferring = True
        try:
            # Qualification may arrive under the authority lock. Never let
            # a blocked settlement pin the other allocations in that case.
            if not self.lock.acquire(blocking=False):
                raise StateError(409, "outstanding_jobs")
            self.lock.release()
            with self.state.handoff(retire=retire, settle=not force):
                if retire and any(
                    self.state.signal_controller.backend.snapshot(u).active
                    for u in self._intervention
                ):
                    raise StateError(409, "signal_unverified")
                yield
        finally:
            with self._lifetime:
                self._transferring = False
            self._wake.set()

    def workaround_snapshot(self, uuid: str) -> Document | None:
        """Read the scheduler's current authority for one physical device.

        Returns
        -------
        dict or None
            A point-in-time observation. Unallocated devices have no snapshot.
            Eligibility indicates workload drain, independent of GPU idleness.
        """
        if self._stop.is_set() or uuid not in self._intervention:
            return None
        snapshot = self.state.workaround_snapshot(uuid)
        if snapshot is None:
            return None
        return {
            **snapshot,
            "registration": None if self.unbound else self.name,
            "membership_generation": self.member_generations.get(uuid, self.generation),
            "allocation_id": self.allocation,
            "allocation_generation": self.generation,
            "pool_generation": self.store.generation,
        }

    def _matches(self, saved: Document) -> bool:
        current = self.workaround_snapshot(saved["gpu_uuid"])
        if (
            current is None
            or not current["eligible"]
            or saved.get("eligible") is not True
        ):
            return False
        return all(
            key in saved
            and type(saved[key]) is type(current[key])
            and saved[key] == current[key]
            for key in (
                "registration",
                "membership_generation",
                "allocation_id",
                "allocation_generation",
                "pool_generation",
                "gpu_uuid",
                "index",
                "boot_id",
                "device_epoch",
                "incident_id",
                "fences",
                "last_lease_id",
                "signal_bytes",
                "signal_verified",
                "signal_generation",
                "signal_active",
            )
        )

    def workaround_hold(self, snapshot: Document, incident_id: str) -> Document | None:
        """Reserve the observed epoch for one incident and quiesce standby.

        Returns
        -------
        dict or None
            The committed hold or None when the authority changed, a stronger
            repair won, or signal cleanup could not be verified. A failed
            teardown keeps the fence observable until reconciled.
        """
        uuid = snapshot.get("gpu_uuid")
        if (
            not isinstance(uuid, str)
            or not isinstance(incident_id, str)
            or not incident_id
        ):
            return None
        gate = self._intervention.get(uuid)
        if gate is None or not gate.acquire(blocking=False):
            return None
        try:
            if not self._matches(snapshot):
                return None
            if snapshot["incident_id"] is not None:
                return (
                    self.workaround_snapshot(uuid)
                    if self.workaround_valid(snapshot)
                    and snapshot["incident_id"] == incident_id
                    else None
                )
            result = self.state.fence_gpu(
                uuid,
                WORKAROUND_OWNER,
                reason=incident_id,
                expected_epoch=snapshot["device_epoch"],
            )
            held = self.workaround_snapshot(uuid)
            if (
                result["signal_error"] is not None
                or not held
                or held["incident_id"] != incident_id
                or held["device_epoch"] != snapshot["device_epoch"] + 1
                or not held["eligible"]
            ):
                return None
            return held
        except StateError:
            return None
        finally:
            gate.release()

    def workaround_valid(self, hold: Document) -> bool:
        """Verify that this exact incident still owns its quiesced device."""
        return bool(
            isinstance(hold.get("gpu_uuid"), str)
            and hold.get("incident_id")
            and not hold.get("signal_active")
            and self._matches(hold)
        )

    def workaround_release(
        self,
        hold: Document,
        *,
        vram_threshold_mib: int = DEFAULT_RECOVERY_VRAM_THRESHOLD_MIB,
        passive: bool = False,
        in_time: Callable[[], bool] | None = None,
        on_verified: Callable[[], None] | None = None,
    ) -> bool:
        """Clear one incident after fresh, unsignaled recovery observations.

        Parameters
        ----------
        hold
            The sole workaround fence and current scheduler epoch.
        vram_threshold_mib
            Exclusive raw memory limit from this incident's handler.
        passive
            Require an ordinary monitor observation with independent inactivity.
        in_time
            Last deadline check for a bounded post-exit verification.
        on_verified
            Record the verified return before committing the separate scheduler ledger.

        Returns
        -------
        bool
            True only after removing this incident's own fence. The coordinator
            supplies independent post-exit evidence before requesting release.
        """
        if not self.workaround_valid(hold):
            return False
        uuid = hold["gpu_uuid"]
        if passive:
            current = self.workaround_snapshot(uuid)
            if (
                current is None
                or not current["ordinary_inactive"]
                or current["ordinary_sample_at"] < hold["ordinary_sample_at"]
                or current["process_count"]
                or current["utilization_pct"] != 0
                or current["memory_used_mib"] is None
                or not 0 <= current["memory_used_mib"] < vram_threshold_mib
            ):
                return False
        else:
            for _ in range(2):
                if in_time and not in_time():
                    return False
                since, sample = self.state._probe_device(uuid)
                if (
                    not sample
                    or sample.uuid != uuid
                    or sample.index != hold["index"]
                    or not since <= sample.probed_at <= time.monotonic()
                    or sample.processes
                    or sample.utilization_pct != 0
                    or not sample.memory_verified
                    or not 0 <= sample.memory_used_mib < vram_threshold_mib
                ):
                    return False
        if not self.workaround_valid(hold) or (in_time and not in_time()):
            return False
        if on_verified:
            on_verified()
        try:
            self.state.unfence_gpu(
                uuid,
                WORKAROUND_OWNER,
                incident_id=hold["incident_id"],
                expected_epoch=hold["device_epoch"],
            )
        except StateError:
            return False
        return True

    def verify_drained(self, *, physical: bool = True) -> None:
        """Reject explicit release with outstanding work or ambiguous cleanup."""
        with self.lock:
            self.reconcile()
            s = self.state.get_status()
            if self.inflight:
                raise StateError(409, "active_requests")
            if s["leases"] or s["queue_depth"]:
                raise StateError(409, "outstanding_claims")
            if any(
                set(g["fences"]) - (set() if physical else {WORKAROUND_OWNER})
                for g in s["gpus"]
            ):
                raise StateError(409, "allocation_fenced")
            self.store.audit_documents()
            if self._sessions or any(
                j["status"] not in TERMINAL for j in self.jobs.receipts(self.name)
            ):
                raise StateError(409, "outstanding_jobs")
            for item in self.state.physical_evidence().values():
                if item["pending_worker_cleanup"] or (
                    item.get("last_lease_id") and item.get("cleanup") != "verified"
                ):
                    raise StateError(409, "cleanup_unverified")

    def _binding(self, job: Document, lease: str, uuid: str) -> Document:
        session = fingerprint([self.name, job["job_id"], job["attempt"]])
        binding = {
            "session_id": session,
            "lease_id": lease,
            "allocation_id": self.allocation,
            "allocation_generation": self.generation,
            "gpu_uuid": uuid,
        }
        if (
            lease != _RESERVED_PREFIX + session
            or uuid not in self._intervention
            or any(job[k] != v for k, v in binding.items())
        ):
            raise ValueError("Host session outside this allocation")
        return binding

    def _authorize_session(self, job: Document, created: bool) -> None:
        # The session writer lock excludes changes to this active job.
        # Never take the pool lock here, since open takes those in reverse.
        lease, uuid = job["lease_id"], job["gpu_uuid"]
        binding = self._binding(job, lease, uuid)
        if not self._owns(self.state.physical_evidence()[uuid], lease):
            raise StateError(409, "recovery_hold")
        if not created:
            if lease not in self._sessions:
                raise StateError(409, "recovery_hold")
            return
        # The durable marker distinguishes a lost session from a grant that
        # expired before the first session write, including across restart.
        self.store.put_documents(
            {("session", lease): binding}, "session_created", lease_id=lease
        )
        self._sessions.add(lease)
        self._wake.set()

    def _restore_sessions(self) -> None:
        """Join the verified history once and retain only live obligations."""
        settled = self.store.documents("settled")
        created = self.store.documents("session")
        evidence = self.state.physical_evidence()
        for job in self.jobs.receipts(self.name):
            lease, uuid = job["lease_id"], job["gpu_uuid"]
            binding = self._binding(job, lease, uuid)
            marker = created.pop(lease, None)
            if marker is not None and binding != marker:
                raise ValueError("Changed session binding")
            saved = settled.pop(lease, None)
            if saved is not None:
                # A replacement may have resumed an existing terminal receipt.
                if job["status"] not in TERMINAL or job != {
                    **saved,
                    "owner_generation": job["owner_generation"],
                }:
                    raise ValueError("Changed terminal session")
                continue
            if not self._owns(evidence[uuid], lease):
                raise ValueError("Unfenced session")
            if marker is None:
                # The file committed before the marker, or predates markers.
                self._authorize_session(job, True)
            else:
                self._sessions.add(lease)
        if settled or created:
            raise ValueError("Missing host session")

    def recovery_authorized(self, uuid: str) -> bool:
        """Recheck the pinned device's external reservation before recovery.

        Parameters
        ----------
        uuid
            Target in this pool's current membership generation.
        """
        if self._stop.is_set():
            return False
        if self._verify_membership is None:
            return isinstance(self.provider, FakeGPUProvider)
        if uuid not in self.member_generations:
            return False
        try:
            self._verify_membership({uuid: self.member_generations[uuid]})
        except StateError:
            return False
        return not self._stop.is_set()

    def _recover_device(self, uuid: str) -> None:
        from .health_probe import verify_health

        try:
            verify_health(self, uuid)
        except (OSError, ValueError, RuntimeError, StateError):
            _LOG.warning(
                "Health check deferred registration=%s device=%s", self.name, uuid
            )
        finally:
            self._intervention[uuid].release()
            self.leave()

    def _schedule_health_checks(self) -> None:
        for uuid in self.state.pending_health_probes():
            gate = self._intervention[uuid]
            if not gate.acquire(blocking=False):
                continue
            try:
                self.enter()
            except StateError:
                gate.release()
                return
            threading.Thread(
                target=self._recover_device,
                args=(uuid,),
                name=f"gpu-recovery-{uuid}",
                daemon=True,
            ).start()

    def _watch(self) -> None:
        next_check = time.monotonic() + _GUARD_CHECK_INTERVAL_S
        while not self._stop.is_set():
            # Long observation periods must not delay execution settlement.
            self._wake.wait(min(0.5, self.gpu_policy.gpu_health.scan_interval_seconds))
            self._wake.clear()
            check = time.monotonic() >= next_check
            # One failed observation cannot authorize a return. Retry pending
            # effects on the next pass while detached guards keep time.
            try:
                self._schedule_health_checks()
                self.reconcile(check_guards=check)
            except (OSError, KeyError, TypeError, ValueError, RuntimeError, StateError):
                _LOG.warning("Settlement deferred registration=%s", self.name)
            if check:
                next_check = time.monotonic() + _GUARD_CHECK_INTERVAL_S

    @staticmethod
    def _owns(item: Document, lease: str) -> bool:
        return (
            item.get("last_lease_id") == lease
            and item["fences"].get("session-" + lease) == "execution_cleanup"
        )

    def reconcile(self, *, only: str | None = None, check_guards: bool = False) -> None:
        """Settle current session fences and retain independent holds.

        Parameters
        ----------
        only
            Limit completion processing to a single lease.
        check_guards
            Also check detached guards on original nonterminal sessions.
        """
        start = time.monotonic()
        # Idle monitors must not contend with a handoff. A grant, including
        # one issued to a queued request, atomically installs the session fence.
        candidates = {
            uuid: lease
            for uuid, item in self.state.physical_evidence().items()
            if (lease := item.get("last_lease_id"))
            and (only is None or lease == only)
            and self._owns(item, lease)
        }
        count = guards = settled = 0
        waited = 0.0
        if candidates:
            before = time.monotonic()
            with self.lock:
                waited = time.monotonic() - before
                if self._stop.is_set() or (
                    self._transferring and threading.current_thread() is self._monitor
                ):
                    return
                for uuid, lease in candidates.items():
                    if not self._owns(self.state.physical_evidence()[uuid], lease):
                        continue
                    count += 1
                    session = lease.removeprefix(_RESERVED_PREFIX)
                    job = self.jobs.lookup(self.name, session)
                    if job is not None:
                        self._binding(job, lease, uuid)
                    # Never act on a stale device observation after external I/O.
                    current = self.state.physical_evidence()[uuid]
                    if self._stop.is_set() or not self._owns(current, lease):
                        continue
                    if job is None:
                        self._without_session(uuid, lease)
                        continue
                    if job["status"] not in TERMINAL:
                        if lease not in self._sessions:
                            raise ValueError("Unknown guard obligation")
                        if check_guards:
                            self.jobs.rearm(session)
                            guards += 1
                        continue
                    self._settle(uuid, lease, job)
                    settled += 1
        _LOG.log(
            logging.INFO if count else logging.DEBUG,
            "Settlement registration=%s lease=%s lock_wait_s=%.6f "
            "elapsed_s=%.6f session_lookups=%d guard_checks=%d "
            "terminal=%d outstanding=%d",
            self.name,
            only or "sweep",
            waited,
            time.monotonic() - start,
            count,
            guards,
            settled,
            len(self._sessions),
        )

    def _without_session(self, uuid: str, lease: str) -> None:
        # A missing file alone cannot prove a safe return. Require the SQL
        # claim, no known launch and an expired or withdrawn authorization.
        claim = self.store.document("claims", lease)
        if (
            lease in self._sessions
            or not claim
            or self.store.document("session", lease) is not None
            or self.store.document("settled", lease) is not None
        ):
            raise ValueError("Missing host session")
        cancellation = self.store.document("reserved_cancel", lease)
        resource = self.state.get_lease(lease, caller_id=RESERVED_ROLE, from_admin=True)
        current = self.state.physical_evidence()[uuid]
        if not self._owns(current, lease):
            return
        if resource["role"] != RESERVED_ROLE or resource["gpu_uuids"] != [uuid]:
            raise ValueError("Conflicting physical grant")
        if resource["status"] == "expired" or (
            resource["status"] == "granted"
            and cancellation
            and cancellation["digest"] == claim["digest"]
        ):
            self.state.release_lease(
                lease, caller_id=RESERVED_ROLE, from_admin=True, quality="degraded"
            )
        elif resource["status"] != "released" or current.get("cleanup") != "verified":
            return
        if self._owns(self.state.physical_evidence()[uuid], lease):
            self.state.unfence_gpu(uuid, "session-" + lease)

    def _confirmed_loss(self, uuid: str, *, recheck: bool = True) -> str | None:
        for device in self.state.get_status()["gpus"]:
            if device["uuid"] != uuid:
                continue
            admission = device.get("admission", {})
            reason = admission.get("health_reason")
            if admission.get("health") == "red" and reason in (
                "device_missing",
                "device_unavailable",
            ):
                return str(reason)
        return self.state.confirm_device_loss(uuid) if recheck else None

    def _prevent_missing_open(
        self, req: Request, lease: str, session: str, *, recheck: bool = True
    ) -> Document | None:
        """Retire a verified granted claim before any session can start.

        The pool lock serializes this cancellation with every session creator.
        A committed launch marker always wins, even if a file has disappeared.
        """
        payload = req.payload
        if "attempt_id" not in payload:
            return None
        prior = self.store.document("claims", lease)
        if not prior or prior["digest"] != fingerprint(payload):
            return None
        try:
            resource = self.state.get_lease(
                lease, caller_id=RESERVED_ROLE, from_admin=True
            )
        except StateError as exc:
            if exc.error_code != "not_found":
                raise
            return None
        if (
            resource["status"] != "granted"
            or resource["role"] != RESERVED_ROLE
            or resource.get("recovery_hold") not in (None, "telemetry_unavailable")
            or len(resource["gpu_uuids"]) != 1
        ):
            return None
        uuid = resource["gpu_uuids"][0]
        reason = self._confirmed_loss(uuid, recheck=recheck)
        if not reason:
            return None
        if (
            not self._owns(self.state.physical_evidence()[uuid], lease)
            or lease in self._sessions
            or self.store.document("session", lease) is not None
            or self.store.document("settled", lease) is not None
            or self.jobs.lookup(self.name, session) is not None
        ):
            raise StateError(409, "recovery_hold")
        acquired = resource["granted_at"]
        result = {
            "version": 1,
            **{
                k: payload[k]
                for k in ("job_id", "attempt", "purpose", "profile", "profile_digest")
            },
            "generation": prior["generation"],
            "owner_generation": req.generation,
            "session_id": session,
            "gpu_uuid": uuid,
            "gpu_index": resource["gpu_indices"][0],
            "allocation_id": self.allocation,
            "allocation_generation": self.generation,
            "lease_id": lease,
            "slots": 1,
            "acquired_at": acquired,
            "opened_at": acquired,
            "deadline_unix_s": min(
                resource["expires_at"], payload["grant_authority"]["execution_end_utc"]
            ),
            "finished_at": time.time(),
            "status": "failed",
            "failure_kind": "infrastructure",
            "device_fault": reason,
            "phases": {},
            "forced": False,
            "clock_verified": False,
            "clock_reset_failed": False,
            "clock_restored": True,
            "clock_compliant": False,
            "cleanup_uncertain": False,
        }
        result["execution_closure"] = execution_closure(
            self.name, payload, result, prevented=True
        )
        self.store.put_documents(
            {
                ("reserved_cancel", lease): {
                    "digest": prior["digest"],
                    "prevented": result,
                }
            },
            "reserved_session_prevented",
            lease_id=lease,
        )
        self._without_session(uuid, lease)
        return result

    def _settle(self, uuid: str, lease: str, job: Document) -> None:
        saved = self.store.document("settled", lease)
        current = self.state.physical_evidence()[uuid]
        if not self._owns(current, lease):
            return
        if saved is None:
            uncertain = job["cleanup_uncertain"]
            if fault := job.get("device_fault"):
                private = read(self.jobs.root / job["session_id"])
                self.state.report_device_fault(
                    uuid,
                    incident=lease,
                    reason=fault,
                    clocks=private["profile"]["clocks"],
                )
            settlement = {("settled", lease): job}
            # A telemetry failure alone cannot establish a device fault.
            # Correlate against this lease while it still owns the session
            # fence and preserve that decision for future lookups.
            if (
                job.get("observation_failed")
                and not job.get("device_fault")
                and (loss := self._confirmed_loss(uuid))
            ):
                settlement["device_loss", lease] = {"reason": loss}
            if uncertain or job["forced"]:
                self.state.fence_gpu(
                    uuid,
                    "watchdog",
                    reason=("unresolved:" if uncertain else "forced:") + lease,
                )
            if job["clock_reset_failed"]:
                self.state.fence_gpu(uuid, "runner", reason="clock_reset:" + lease)
            if current["active_leases"]:
                if job["failure_kind"] == "contention":
                    self.state.report_contention(
                        lease, caller_id=RESERVED_ROLE, from_admin=True
                    )
                self.state.release_lease(
                    lease,
                    caller_id=RESERVED_ROLE,
                    from_admin=True,
                    cleanup_uncertain=uncertain,
                    quality="good"
                    if job["status"] == "complete" and job["clock_compliant"]
                    else "degraded",
                )
            self.store.put_documents(settlement, "session_settled", lease_id=lease)
        elif job != {**saved, "owner_generation": job["owner_generation"]}:
            raise ValueError("Changed terminal session")
        self._sessions.discard(lease)
        if self._owns(self.state.physical_evidence()[uuid], lease):
            self.state.unfence_gpu(uuid, "session-" + lease)

    def _claim(
        self,
        key: str,
        digest: str,
        req: ClaimRequest,
        *,
        queue_deadline: float | None = None,
        reconcile_only: bool = False,
        generation: int | None = None,
        worker_scope: Document | None = None,
    ) -> Document:
        with self.lock:
            old = self.store.document("claims", key)
            if old and old["digest"] != digest:
                raise ValueError("conflicting lease intent")
            if not old:
                if reconcile_only or (
                    queue_deadline is not None and queue_deadline <= time.time()
                ):
                    raise StateError(409, "busy")
                if req.queue_timeout_s:
                    until = time.time() + req.queue_timeout_s
                    queue_deadline = (
                        min(queue_deadline, until)
                        if queue_deadline is not None
                        else until
                    )
                intent = {
                    "digest": digest,
                    **({"generation": generation} if generation is not None else {}),
                    "wait_until": queue_deadline,
                    "wait_mono": time.monotonic() + (queue_deadline - time.time())
                    if queue_deadline is not None
                    else None,
                    "boot_id": self.runtime.proc.boot_id(),
                    "control_epoch": req.control_epoch,
                    "window_id": req.window_id,
                }
                self.store.put_documents(
                    {("claims", key): intent}, "claim_intent", lease_id=key
                )
            elif old.get("wait_until") is not None:
                queue_deadline = old["wait_until"]
                if old["boot_id"] != self.runtime.proc.boot_id():
                    raise StateError(409, "stale_claim")
                budget = min(
                    old["wait_until"] - time.time(), old["wait_mono"] - time.monotonic()
                )
                if budget <= 0 or reconcile_only:
                    try:
                        existing = self.state.get_lease(
                            key, caller_id=req.holder, from_admin=req.from_admin_socket
                        )
                    except StateError as exc:
                        # An interrupted open can persist its intent before SQL
                        # contains a lease. Absence at expiry proves no grant.
                        if req.role == RESERVED_ROLE and exc.error_code == "not_found":
                            raise StateError(409, "busy") from None
                        raise
                    if existing.get("recovery_hold"):
                        raise StateError(409, "recovery_hold")
                    if existing["status"] == "queued" and req.role == RESERVED_ROLE:
                        self.state.release_lease(
                            key,
                            caller_id=RESERVED_ROLE,
                            from_admin=True,
                            quality="degraded",
                        )
                        self._wake.set()
                    if existing["status"] != "granted":
                        raise StateError(409, "busy")
                    return {"code": 200, "data": existing}
                req = replace(req, queue_timeout_s=budget)
        code, value = self.state.claim_lease(
            replace(req, stable_id=key, wait_s=0, track_delivery=False),
            queue_deadline=queue_deadline,
            worker_scope=worker_scope,
        )
        return {"code": code, "data": value}

    def _amend_window(self, data: Document, registration: Document) -> Document:
        """Revise one live registration under the same lock as physical handoff."""
        if (
            data.keys() != {"wave_id", "previous_cutoff", "cutoff", "revision"}
            or data["wave_id"] != "authoring-cohort-" + registration["run_id"]
            or type(data["revision"]) is not int
            or data["revision"] < 1
            or any(
                type(data[k]) not in (int, float) or not 0 < data[k] < 253402300800
                for k in ("cutoff", "previous_cutoff")
            )
            or data["cutoff"] == data["previous_cutoff"]
        ):
            raise ValueError("invalid authoring amendment")
        with self.lock:
            current = self.state.authoring_amendment
            if current == data:
                return data
            window = self.store.document("reserved_window", self.name)
            if (
                data["revision"] != (current["revision"] + 1 if current else 1)
                or (current and data["previous_cutoff"] != current["cutoff"])
                or (
                    window
                    and (
                        window.get("drain")
                        or window["revision"] != registration.get("schedule_revision")
                        or (not current and data["previous_cutoff"] != window["cutoff"])
                    )
                )
            ):
                raise StateError(409, "stale_control")
            self.state.amend_authoring(data)
            return data

    def _bind_grant_window(self, authority: Document) -> bool:
        """Bind the cutoff and drain. Return whether only replay is still allowed."""
        if authority["phase"] == "setup":
            return False
        cutoff = authority["cutoff_utc"]
        recorded = self.store.document("reserved_window", self.name)
        if recorded:
            # Before amendments, the original grant window had no revision
            # of its own. Preserve its cutoff, policy and frozen drain.
            recorded.setdefault("deadline_revision", 0)
        change = self.state.authoring_amendment
        revision = authority.get("deadline_revision", 0)
        expected = change["revision"] if change else 0
        if type(revision) is not int or revision < 0 or revision > expected:
            raise ValueError("unverified deadline revision")
        if revision < expected:
            # A lost job.open reply may describe an already acquired GPU.
            # Resolve its existing identity only. New work needs a fresh grant.
            return True
        if change and change["cutoff"] != cutoff:
            raise ValueError("registered reserved cutoff changed")
        if recorded and recorded.get("deadline_revision", 0) < revision:
            if (
                recorded.get("drain")
                or recorded["revision"] != authority["schedule_revision"]
            ):
                raise ValueError("registered drain or policy changed")
            # This projection tracks the last observed grant. The amendment
            # itself committed atomically with queue revocation in GpuRunState.
            recorded = None
        window = {
            "cutoff": cutoff,
            "revision": authority["schedule_revision"],
            "deadline_revision": revision,
        }
        if recorded and any(recorded[k] != v for k, v in window.items()):
            raise ValueError("registered reserved cutoff changed")
        if authority["phase"] == "authoring" and recorded and recorded.get("drain"):
            # Another lane already crossed cutoff. The prior call may have won
            # a grant. Reconcile that identity without reopening authoring.
            return True
        if authority["phase"] == "drain":
            if time.time() < cutoff:
                raise ValueError("drain authority before cutoff")
            window["drain"] = fingerprint(authority["drain"])
        if recorded and recorded.get("drain") and recorded != window:
            raise ValueError("registered drain membership changed")
        if window != recorded:
            self.store.put_documents(
                {("reserved_window", self.name): window}, "reserved_window_bound"
            )
        return False

    def _cleanup_observation(self, req: Request) -> Document:
        """Join a single immutable settlement to the original lease's return."""
        data = req.payload
        session = data.get("session_id")
        if req.registration != self.name or not isinstance(session, str):
            raise ValueError("Invalid cleanup identity")
        job = self.jobs.lookup(self.name, session)
        if job is None or job["owner_generation"] > req.generation:
            raise ValueError("Unknown cleanup identity")
        lease, uuid = job["lease_id"], job["gpu_uuid"]
        identity = {
            **self._binding(job, lease, uuid),
            "job_id": job["job_id"],
            "generation": job["generation"],
        }
        if fingerprint(data) != fingerprint(identity):
            raise ValueError("Invalid cleanup identity")
        pending = {"cleanup_state": "pending"}
        if job["status"] not in TERMINAL:
            return pending
        saved = self.store.document("settled", lease)
        if saved is None:
            return pending
        if fingerprint(job) != fingerprint(
            {**saved, "owner_generation": job["owner_generation"]}
        ):
            raise ValueError("Conflicting settlement evidence")
        repaired = job["cleanup_uncertain"] is True
        if not self.state.reserved_return_verified(uuid, lease, repaired=repaired):
            return pending
        if not repaired and (
            job["clock_restored"] is not True
            or job["clock_reset_failed"]
            or any(
                p["container_id"] and not p["removed"] for p in job["phases"].values()
            )
        ):
            return pending
        return {
            "cleanup_state": "verified",
            "cleanup_confirmation": {
                **identity,
                "version": 1,
                "registration_id": self.name,
                "removed": True,
                "clock_restored": True,
                "physical_return": True,
            },
        }

    def _job(
        self, action: str, req: Request, record: Document, *, defer_open: bool
    ) -> Document:
        if action == "cleanup":
            return self._cleanup_observation(req)
        raw = record["registration"]
        payload = req.payload
        grant = None
        if action in {"poll", "inspect"} and set(payload) == {"session_id"}:
            session = payload["session_id"]
            if isinstance(session, str):
                cancelled = self.store.document(
                    "reserved_cancel", _RESERVED_PREFIX + session
                )
                if cancelled and (prevented := cancelled.get("prevented")):
                    if (
                        prevented["owner_generation"] > req.generation
                        or self.jobs.lookup(self.name, session) is not None
                    ):
                        raise ValueError("Conflicting prevented session")
                    return dict(prevented)
        if action in {"open", "cancel_pending"}:
            self.jobs.validate_open(
                self.name,
                req.generation,
                raw["profiles"],
                payload,
                cancelling=action == "cancel_pending",
            )
            if raw.get("schedule_revision"):
                auth = payload.get("grant_authority", {})
                validate_grant(
                    auth,
                    registration_id=self.name,
                    run_id=self.name if raw.get("service_role") else raw["run_id"],
                    operation_id=payload.get("operation_id", ""),
                    purpose=payload["purpose"],
                    schedule_revision=raw["schedule_revision"],
                    reserved_width=len(raw["eligible_uuids"]),
                    execution_timeout_seconds=raw["execution_timeout_seconds"],
                )
                if (
                    payload["timeout_s"] > raw["execution_timeout_seconds"]
                    or (
                        auth["phase"] != "setup"
                        and payload["timeout_s"] != raw["execution_timeout_seconds"]
                    )
                    or payload.get("queue_deadline") != auth["acquire_before_utc"]
                    or auth["acquire_before_utc"] > time.time() + 86400
                ):
                    raise ValueError("unregistered grant limits")
            elif "grant_authority" in payload or "operation_id" in payload:
                raise ValueError("missing schedule registration")
            key = fingerprint([self.name, payload["job_id"], payload["attempt"]])
            lease_id = _RESERVED_PREFIX + key
            with self.lock:
                if self._stop.is_set():
                    raise StateError(503, "host_draining")
                opened = self.jobs.lookup(self.name, key)
                if opened is not None:
                    self._binding(opened, lease_id, opened["gpu_uuid"])
                elif (
                    lease_id in self._sessions
                    or self.store.document("session", lease_id) is not None
                    or self.store.document("settled", lease_id) is not None
                ):
                    raise StateError(409, "recovery_hold")
                cancelled = self.store.document("reserved_cancel", lease_id)
                if action == "cancel_pending":
                    if opened:
                        return {"cancelled": False}
                    prior = self.store.document("claims", lease_id)
                    if any(
                        entry and entry["digest"] != fingerprint(payload)
                        for entry in (prior, cancelled)
                    ):
                        raise ValueError("conflicting reserved cancellation")
                    if prior:
                        try:
                            saved_lease = self.state.get_lease(
                                lease_id, caller_id=RESERVED_ROLE, from_admin=True
                            )
                        except StateError as exc:
                            if exc.error_code != "not_found":
                                raise
                        else:
                            if saved_lease.get("recovery_hold"):
                                raise StateError(409, "recovery_hold")
                    # Persist before returning even if cancellation beat job.open.
                    if not cancelled:
                        self.store.put_documents(
                            {
                                ("reserved_cancel", lease_id): {
                                    "digest": fingerprint(payload)
                                }
                            },
                            "reserved_cancel_pending",
                            lease_id=lease_id,
                        )
                    if prior:
                        try:
                            # A queued request can become granted as cancellation
                            # commits. The same verified return covers both states.
                            self.state.release_lease(
                                lease_id,
                                caller_id=RESERVED_ROLE,
                                from_admin=True,
                                quality="degraded",
                            )
                            self._wake.set()
                        except StateError as exc:
                            if exc.error_code != "not_found":
                                raise
                    return {"cancelled": True}
                if cancelled:
                    if result := cancelled.get("prevented"):
                        if cancelled["digest"] != fingerprint(payload) or opened:
                            raise ValueError("Conflicting prevented session")
                        self._without_session(result["gpu_uuid"], lease_id)
                        return dict(result)
                    raise StateError(409, "busy")
                if not opened:
                    if prevented := self._prevent_missing_open(req, lease_id, key):
                        return prevented
                    replay_only = bool(
                        raw.get("schedule_revision")
                    ) and self._bind_grant_window(payload["grant_authority"])
                    wait = payload.get("wait_s", 0)
                    reply = self._claim(
                        lease_id,
                        fingerprint(payload),
                        ClaimRequest(
                            holder=RESERVED_ROLE,
                            gpus=1,
                            role=RESERVED_ROLE,
                            expected_hardware=tuple(raw["expected_hardware"])
                            if raw.get("expected_hardware")
                            else None,
                            from_admin_socket=True,
                            slots={RESERVED_SLOT_NAME: 1},
                            idle_profile="strict",
                            clean_vram=True,
                            note="authoring"
                            if payload.get("grant_authority", {}).get("phase")
                            == "authoring"
                            else None,
                            ttl_s=payload["timeout_s"],
                            nonblock=not wait and not defer_open,
                            queue_timeout_s=None
                            if payload.get("queue_deadline")
                            else (wait or None),
                        ),
                        queue_deadline=payload.get("queue_deadline"),
                        reconcile_only=replay_only,
                        generation=req.generation,
                    )
            if not opened:
                claim = reply["data"]
                while claim["status"] == "queued":
                    if defer_open:
                        # Keep the stable claim in the scheduler, including its
                        # priority and absolute deadline, while releasing the RPC.
                        raise StateError(409, "deferred")
                    if self._stop.wait(0.1):
                        # The original stable ID remains in SQL. The same
                        # operation can resume only on its original budget.
                        raise StateError(503, "host_draining")
                    claim = self.state.get_lease(
                        lease_id, caller_id=RESERVED_ROLE, from_admin=True
                    )
                if claim.get("recovery_hold"):
                    raise StateError(409, "recovery_hold")
                if claim["status"] != "granted":
                    raise StateError(409, "busy")
                uuid = claim["gpu_uuids"][0]
                grant = {
                    "gpu_uuid": uuid,
                    "gpu_index": claim["gpu_indices"][0],
                    "expected_hardware": raw.get("expected_hardware"),
                    "reservation_proof": self.state.signal_controller.backend.snapshot(
                        uuid
                    ).proof,
                    "allocation_id": self.allocation,
                    "allocation_generation": self.generation,
                    "lease_id": lease_id,
                    "slots": 1,
                    "acquired_at": claim.get("granted_at")
                    or claim["expires_at"] - payload["timeout_s"],
                    "deadline_unix_s": min(
                        claim["expires_at"],
                        payload.get("grant_authority", {}).get(
                            "execution_end_utc", claim["expires_at"]
                        ),
                    ),
                }
        with self.lock if action == "open" else contextlib.nullcontext():
            if self._stop.is_set():
                raise StateError(503, "host_draining")
            if grant:
                if self.store.document("reserved_cancel", grant["lease_id"]):
                    raise StateError(409, "busy")
                current = self.state.get_lease(
                    grant["lease_id"], caller_id=RESERVED_ROLE, from_admin=True
                )
                if current.get("recovery_hold"):
                    raise StateError(409, "recovery_hold")
                if (
                    current["status"] != "granted"
                    or current["gpu_uuids"] != [grant["gpu_uuid"]]
                    or not self._owns(
                        self.state.physical_evidence()[grant["gpu_uuid"]],
                        grant["lease_id"],
                    )
                    or time.time() >= grant["deadline_unix_s"]
                ):
                    raise ValueError("expired grant")
                if prevented := self._prevent_missing_open(
                    req, grant["lease_id"], key, recheck=False
                ):
                    return prevented
            receipt = self.jobs.handle(
                self.name,
                req.generation,
                raw.get("profiles", {}),
                Path(raw["exchange"]),
                action,
                payload,
                grant=grant,
            )
        if receipt["status"] in TERMINAL:
            self.reconcile(only=receipt["lease_id"])
            if receipt.get("execution_closure") and (
                receipt["forced"] or receipt["failure_kind"] == "contention"
            ):
                # A verified target exit can still require the scheduler's
                # separate return checks. Keep the original disposition on
                # replay and report later verification through job.cleanup.
                receipt["physical_return_pending"] = True
            if receipt.get("observation_failed") and (
                evidence := self.store.document("device_loss", receipt["lease_id"])
            ):
                receipt["device_fault"] = evidence["reason"]
        elif action in {"complete", "cancel"}:
            self._wake.set()
        return receipt

    def _scheduler_idle(
        self, device: str, *, audit_signal: SignalSnapshot | None = None
    ) -> bool | None:
        try:
            observed = self.workaround_snapshot(device)
            if not observed:
                return None
            backend = self.state.signal_controller.backend
            signal = audit_signal or SignalSnapshot()
            if (
                signal.sm_active
                or signal.sm_fault
                or observed["signal_bytes"] != signal.vram_bytes
                or observed["signal_active"] != signal.active
                or backend.snapshot(device) != signal
            ):
                return False
            for _ in range(2):
                since = time.monotonic()
                sample = (
                    self.provider.probe_device(
                        device, self.gpu_policy.gpu_health.probe_timeout_seconds
                    )
                    if isinstance(self.provider, NvidiaSmiProvider)
                    else self.provider.probe_all([device]).get(device)
                )
                # A concurrent background pass may have started before this
                # barrier. Discard it and ask once for a fresh observation.
                if sample is not None and sample.probed_at < since:
                    sample = self.provider.probe_all([device]).get(device)
                if not sample or sample.uuid != device or not sample.memory_verified:
                    return None
                if signal.vram_bytes:
                    # Only the read-only workload audit can credit this
                    # generation. Every physical handoff requires raw idle.
                    if (
                        not signal.proof
                        or signal.proof.get("vram_bytes") != signal.vram_bytes
                        or not verify_proof(signal.proof, device)
                    ):
                        return None
                    sample = replace(
                        sample,
                        memory_used_mib=sample.memory_used_mib
                        - signal.vram_bytes // (1 << 20),
                    )
                if not fleet_idle(sample, device, observed["index"], since):
                    return False
            current = self.workaround_snapshot(device)
            return (
                current is not None
                and current["device_epoch"] == observed["device_epoch"]
                and backend.snapshot(device) == signal
            )
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            return None

    def _maintenance(self, action: str, data: Document) -> Document:
        # Serialize the transition from observation to a durable hold with
        # explicit operator repair. No scheduler lock spans the driver calls.
        if action != "repair":
            return self._execute_maintenance(action, data)
        uuid = data.get("uuid")
        if not isinstance(uuid, str) or uuid not in self._intervention:
            raise ValueError("Outside the allocation")
        self.state.reconcile_worker_cleanup()
        gate = self._intervention[uuid]
        if not gate.acquire(blocking=False):
            raise StateError(409, "maintenance_busy")
        try:
            if WORKAROUND_OWNER in self.state.physical_evidence()[uuid]["fences"]:
                raise StateError(409, "workaround_held")
            return self._execute_maintenance(action, data)
        finally:
            gate.release()

    def _execute_maintenance(self, action: str, data: Document) -> Document:
        from .maintenance import Maintenance

        devices = {
            uuid: {
                **item,
                "allocation_generation": self.generation,
                "registration": self.name,
                "allocation_id": self.allocation,
            }
            for uuid, item in self.state.physical_evidence().items()
        }

        def fence(uuid: str, enabled: bool) -> bool:
            lease = devices[uuid].get("last_lease_id")
            if not lease:
                return False
            if enabled:
                try:
                    result = self.state.fence_gpu(
                        uuid,
                        "watchdog",
                        reason="maintenance:" + lease,
                        expected_lease=lease,
                    )
                except StateError:
                    return False
                return (
                    not result["lease_active"]
                    and not result["signal_error"]
                    and not self.state.signal_controller.backend.snapshot(uuid).active
                )
            now = self.state.physical_evidence()[uuid]
            if (
                now["active_leases"]
                or now["pending_worker_cleanup"]
                or now["last_lease_id"] != lease
                or now["fences"].get("watchdog") != "maintenance:" + lease
                or self._scheduler_idle(uuid) is not True
            ):
                return False
            self.state.unfence_gpu(uuid, "watchdog")
            return True

        m = Maintenance(self.root, fence, helper_image=self.helper_image)
        if action == "audit" and not data:
            reservations = {
                u: self.state.signal_controller.backend.snapshot(u) for u in devices
            }
            report = m.audit(devices, reservations=reservations)
            for device, row in report["devices"].items():
                row.update(
                    membership_generation=self.member_generations.get(
                        device, self.generation
                    ),
                    membership_retained=True,
                    binding_retained=not self.unbound,
                )
                row["scheduler_idle"] = self._scheduler_idle(
                    device, audit_signal=reservations[device]
                )
                if row["scheduler_idle"] is not True and row["workload"] == "released":
                    row.update(
                        workload="unresolved", reason="scheduler_idle_unverified"
                    )
            for device, current in self.state.physical_evidence().items():
                if any(
                    devices[device].get(key) != value for key, value in current.items()
                ):
                    report["devices"][device].update(
                        workload="unresolved",
                        reason="owner_changed",
                        scheduler_idle=None,
                        lease_disposition="changed",
                    )
            return report
        if action == "repair" and set(data) == {"uuid"} and data["uuid"] in devices:
            uuid = data["uuid"]
            evidence = devices[uuid]
            if evidence["pending_worker_cleanup"]:
                return m.repair(devices, uuid)
            lease = evidence.get("last_lease_id")
            if lease and evidence["fences"].get("watchdog") == "unresolved:" + lease:
                from .guard import Guard
                from .jobs import exclusive

                result = {
                    "gpu_uuid": uuid,
                    "allocation_id": self.allocation,
                    "allocation_generation": self.generation,
                    "lease_id": lease,
                    "outcome": "scope_unresolved",
                    "held": True,
                }
                with exclusive(m.root / f"{uuid}.lock"):
                    current = self.state.physical_evidence()[uuid]
                    job = self.store.document("settled", lease)
                    if (
                        not job
                        or current["active_leases"]
                        or current["pending_worker_cleanup"]
                        or current["fences"].get("watchdog") != "unresolved:" + lease
                        or current["last_lease_id"] != lease
                        or not Guard(
                            self.jobs.root / job["session_id"]
                        ).reconcile_cleanup(
                            registration=self.name,
                            gpu_uuid=uuid,
                            lease_id=lease,
                            allocation_id=self.allocation,
                            allocation_generation=self.generation,
                        )
                    ):
                        return result
                    self.state.verify_job_cleanup(uuid, lease)
                    if not self.state.physical_evidence()[uuid]["fences"].get(
                        "watchdog"
                    ):
                        result.update(outcome="cleanup_verified", held=False)
                    return result
            from .health_probe import verify_health

            recovered = verify_health(self, uuid, operator=True)
            if recovered is not None:
                return {
                    "gpu_uuid": uuid,
                    "allocation_id": self.allocation,
                    "allocation_generation": self.generation,
                    "outcome": "health_verified" if recovered else "health_pending",
                    "held": not recovered,
                }
            if self.state.signal_controller.backend.snapshot(uuid).active:
                return m.repair(devices, uuid, quiesce=True)
            return m.repair(devices, uuid)
        raise ValueError("unknown recovery operation")

    def handle(
        self, req: Request, record: Document, *, admin: bool, defer_open: bool = False
    ) -> Document:
        """Dispatch only permitted operations under a verified registration."""
        if self._stop.is_set():
            raise StateError(503, "host_draining")
        group, _, action = req.operation.partition(".")
        if group == "job":
            return self._job(action, req, record, defer_open=defer_open)
        if group == "maintenance" and admin:
            return self._maintenance(action, req.payload)
        if group != "resource":
            raise PermissionError
        data = dict(req.payload)
        if action == "amend_window":
            return self._amend_window(data, record["registration"])
        peer = data.pop("peer", None)
        if action == "resolve":
            lease = "worker-" + fingerprint([data["generation"], data["claim_id"]])
            if consumer := record.get("consumer"):
                lease = "worker-" + fingerprint([consumer, lease])
            return {
                "data": self.state.get_lease(
                    lease, caller_id="recovery", from_admin=True
                )
            }
        if action == "claim":
            if not isinstance(peer, dict) or "worker_scope" in data:
                raise PermissionError
            queue_deadline = data.pop("queue_deadline", None)
            claim = ClaimRequest(**data)
            if (
                claim.role != "agent"
                or type(claim.profile) is not bool
                or type(claim.allow_yellow) is not bool
                or claim.expected_hardware is not None
                or (
                    self._worker_permissions
                    and claim.holder not in self._worker_permissions
                    and not (self._qualifying and claim.holder == "canary-01")
                )
                or claim.allow_yellow
                and (
                    self._qualifying
                    or claim.profile
                    or not self._worker_permissions.get(claim.holder, True)
                )
                or claim.from_admin_socket
                or claim.stable_id
                or RESERVED_SLOT_NAME in (claim.slots or {})
                or not isinstance(claim.window_id, str)
                or not claim.window_id
                or type(claim.control_epoch) is not int
                or claim.control_epoch < 0
                or claim.control_epoch % 2
                or claim.authorized_until is None
                or type(claim.authorized_until) not in (int, float)
                or not math.isfinite(claim.authorized_until)
                or type(queue_deadline) not in (int, float)
                or not math.isfinite(queue_deadline)
                or queue_deadline > claim.authorized_until
            ):
                raise PermissionError
            attachment = parse_contract(Attachment, record["attachment"])
            if attachment.generation != req.generation:
                raise PermissionError
            pid = self.runtime.resolve(
                attachment, record["registration"]["worker_uid"], peer
            )
            physical_id = "worker-" + fingerprint([req.generation, req.request_id])
            if consumer := record.get("consumer"):
                physical_id = "worker-" + fingerprint([consumer, physical_id])
            return self._claim(
                physical_id,
                fingerprint(req.payload),
                replace(
                    claim,
                    peer_host_pid=pid,
                    pid=None,
                    boot_id=peer["boot_id"],
                    start_ticks=peer["start_ticks"],
                    clean_vram=claim.profile,
                    idle_profile="strict" if claim.profile else "normal",
                ),
                queue_deadline=queue_deadline,
                worker_scope={
                    "registration": self.name,
                    "allocation_id": self.allocation,
                    "allocation_generation": self.generation,
                    "attachment": attachment.model_dump(mode="json"),
                },
            )
        if action == "heartbeat":
            data["check_contention"] = True
            for k in ("known_pids", "pid", "peer_host_pid", "start_ticks", "boot_id"):
                data.pop(k, None)
        if action in ("fence", "unfence") and (
            data.get("owner") != ("operator" if admin else "runner")
            or set(data) - {"owner", "gpu_ref", "reason"}
        ):
            raise PermissionError
        if action in (
            "lease",
            "release",
            "cancel",
            "contention",
            "heartbeat",
        ) and (
            data.get("from_admin")
            or not str(data.get("lease_id")).startswith("worker-")
        ):
            raise PermissionError
        methods: dict[str, Any] = {
            "status": self.state.get_status,
            "audit": self.state.get_audit,
            "queue": self.state.get_queue,
            "slots": self.state.get_slots,
            "slot": self.state.get_slot,
            "set_slot": self.state.set_slot,
            "delete_slot": self.state.delete_slot,
            "fence": self.state.fence_gpu,
            "unfence": self.state.unfence_gpu,
            "heartbeat": self.state.heartbeat_lease,
            "lease": self.state.get_lease,
            "release": self.state.release_lease,
            "cancel": self.state.cancel_lease,
            "withdraw": self.state.withdraw_workers,
            "contention": self.state.report_contention,
        }
        if action not in methods:
            raise PermissionError
        result: Document = methods[action](**data)
        return result
