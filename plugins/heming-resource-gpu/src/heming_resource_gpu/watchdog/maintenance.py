"""Schedule bounded, journaled host maintenance independently of job guards."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict
from pathlib import Path
from typing import cast

from . import canhazgpu, mgr_client
from .gpu_repair import CudaHelper, HelperResult, helper_deadline
from .gpu_telemetry import (
    DriverFault,
    GpuSample,
    NvidiaTelemetry,
    ObservationUnavailable,
)
from .holds import DeviceHold, DeviceLock, ScopeHold
from .lease_journal import LeaseGrant, check_gpu_uuid, initialize_lease_journal
from .ledger import (
    NS,
    JsonObject,
    Ledger,
    WatchdogError,
    boot_ns,
    canonical,
    digest,
    utc_now,
)
from .policy import HostPolicy, MaintenancePolicy, StaleCudaParameters, validate_policy

_RECHECK = frozenset(
    {
        "observing",
        "observation_only",
        "device_held",
        "scope_unresolved",
        "scheduler_reservation",
        "external_booking",
        "booking_authority_unavailable",
        "project_lease_busy",
        "incomplete_visibility",
        "telemetry_unavailable",
        "incomplete_counters",
        "temporarily_ineligible",
        "authority_changed",
        "repair_dispatched",
        "worker_timeout",
        "worker_interrupted",
        "scope_running",
        "arbiter_lease_active",
        "arbiter_fence_unavailable",
        "arbiter_unfence_unavailable",
    }
)
_VERIFIED = frozenset({"healthy", "recovered", "manually_reconciled"})
_UNFENCE_PENDING = frozenset({"arbiter_unfence_pending", "arbiter_unfence_unavailable"})
_HELPER_ERRORS = (
    OSError,
    ValueError,
    subprocess.SubprocessError,
    ObservationUnavailable,
)


_MGR_LOCKS_GUARD = threading.Lock()
_MGR_GPU_LOCKS: dict[str, threading.Lock] = {}


def _gpu_repair_lock(gpu_uuid: str) -> threading.Lock:
    key = gpu_uuid.lower()
    with _MGR_LOCKS_GUARD:
        lock = _MGR_GPU_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _MGR_GPU_LOCKS[key] = lock
        return lock


def _initialize(db: sqlite3.Connection) -> None:
    initialize_lease_journal(db)
    db.execute("""
        CREATE TABLE IF NOT EXISTS maintenance_incidents (
            id TEXT PRIMARY KEY, handler TEXT NOT NULL, host TEXT NOT NULL,
            boot_id TEXT NOT NULL, gpu_uuid TEXT NOT NULL, lease_id INTEGER,
            trigger TEXT NOT NULL, revision TEXT NOT NULL, disposition TEXT NOT NULL,
            lock_dir TEXT NOT NULL, hold_token TEXT, before_samples TEXT NOT NULL DEFAULT '[]',
            after_samples TEXT NOT NULL DEFAULT '[]', faults TEXT NOT NULL DEFAULT '[]',
            observed_at TEXT, FOREIGN KEY (lease_id) REFERENCES lease_grants(id)
        )
        """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS maintenance_attempts (
            token TEXT PRIMARY KEY, incident_id TEXT NOT NULL,
            revision TEXT NOT NULL, image TEXT NOT NULL, target TEXT,
            dispatched_at TEXT NOT NULL, disposition TEXT NOT NULL,
            exited INTEGER NOT NULL DEFAULT 0, exit_code INTEGER,
            FOREIGN KEY (incident_id) REFERENCES maintenance_incidents(id)
        )
        """)
    db.execute("""
        CREATE INDEX IF NOT EXISTS maintenance_incidents_lease
        ON maintenance_incidents (host, gpu_uuid, lease_id)
        """)
    columns = {
        row["name"] for row in db.execute("PRAGMA table_info(maintenance_incidents)")
    }
    for column in (
        "fence_socket",
        "fence_error",
        "recovery_disposition",
        "fence_backend",
    ):
        if column not in columns:
            db.execute(f"ALTER TABLE maintenance_incidents ADD COLUMN {column} TEXT")


def _selection(ledger: Ledger) -> tuple[str, HostPolicy]:
    active = ledger.active()
    return active["revision"], validate_policy(active["settings"])


def _latest(db: sqlite3.Connection, host: str, gpu_uuid: str) -> LeaseGrant | None:
    row = db.execute(
        """
        SELECT * FROM lease_grants WHERE host = ? AND gpu_uuid = ?
        ORDER BY id DESC LIMIT 1
        """,
        (host, gpu_uuid),
    ).fetchone()
    return LeaseGrant.from_row(row) if row is not None else None


def _incident_id(
    handler: str, host: str, boot: str, gpu: str, grant: LeaseGrant | None
) -> str:
    return digest([handler, host, boot, gpu, grant.id if grant else None])


def _incident(db: sqlite3.Connection, incident_id: str) -> JsonObject:
    row = db.execute(
        "SELECT * FROM maintenance_incidents WHERE id = ?", (incident_id,)
    ).fetchone()
    if row is None:
        raise WatchdogError("not_found", "Maintenance incident does not exist")
    return dict(row)


def _attempt_rows(db: sqlite3.Connection, incident_id: str) -> list[JsonObject]:
    return [
        dict(row)
        for row in db.execute(
            "SELECT * FROM maintenance_attempts WHERE incident_id = ? ORDER BY rowid",
            (incident_id,),
        )
    ]


def _status(db: sqlite3.Connection, incident_id: str, disposition: str) -> None:
    db.execute(
        "UPDATE maintenance_incidents SET disposition = ?, observed_at = ? WHERE id = ?",
        (disposition, utc_now(), incident_id),
    )


def _idle(sample: GpuSample, parameters: StaleCudaParameters) -> bool:
    return (
        sample.occupants == frozenset()
        and sample.utilization == 0
        and 0 <= sample.used_mib <= min(4, parameters.memory_limit_mib)
        and _quiet(sample, parameters)
    )


def _quiet(sample: GpuSample, parameters: StaleCudaParameters) -> bool:
    return (
        sample.graphics_pct is not None
        and sample.sm_pct is not None
        and 0 <= sample.graphics_pct <= parameters.independent_activity_pct
        and 0 <= sample.sm_pct <= parameters.independent_activity_pct
    )


def _attribution(
    grant: LeaseGrant | None,
    sample: GpuSample,
    faults: tuple[DriverFault, ...],
    boot: str,
    parameters: StaleCudaParameters,
) -> str:
    if sample.occupants is None:
        return "incomplete_visibility"
    if sample.occupants:
        return "foreign_work"
    if _idle(sample, parameters):
        return "healthy"
    if sample.graphics_pct is None or sample.sm_pct is None:
        return "incomplete_counters"
    if not _quiet(sample, parameters):
        return "foreign_hardware_activity"
    if grant is None or grant.boot_id != boot:
        return "no_current_lease_evidence"
    if grant.cleanup != "verified" or grant.ended_boot_ns is None:
        return "scope_unresolved"
    if (
        not grant.granted_boot_ns <= grant.ended_boot_ns <= sample.observed_boot_ns
        or sample.observed_boot_ns - grant.ended_boot_ns
        > parameters.max_grant_age_s * NS
    ):
        return "stale_lease_evidence"
    baseline = grant.idle_baseline
    used = baseline.get("used_mib")
    if (
        baseline.get("utilization") != 0
        or baseline.get("compute_pids") != []
        or type(used) is not int
        or not 0 <= used <= parameters.memory_limit_mib
    ):
        return "unverified_baseline"
    if sample.utilization < parameters.reported_utilization_pct or not (
        0 <= sample.used_mib <= used
    ):
        return "temporarily_ineligible"
    attributable = tuple(
        fault
        for fault in faults
        if fault.boot_id == boot
        and fault.gpu_uuid == grant.gpu_uuid
        and fault.pci == sample.pci
        and grant.granted_boot_ns <= fault.boot_ns <= grant.ended_boot_ns
    )
    if not any(fault.xid in parameters.allowed_xids for fault in attributable):
        return "unattributed_gpu_activity"
    if any(fault.xid not in parameters.allowed_xids for fault in attributable):
        return "conflicting_driver_fault"
    return "suspect"


class StaleCudaHandler:
    """Observe, attribute and repair one stale CUDA incident within a worker.

    Parameters
    ----------
    ledger
        Host ledger. No SQLite transaction spans an external action.
    telemetry
        Host observer. Tests can replay the same typed evidence contract.
    helper_factory
        Construct the trusted helper from its recorded immutable identity.
    """

    def __init__(
        self,
        ledger: Ledger,
        telemetry: NvidiaTelemetry,
        helper_factory: Callable[[str, str, str, str], CudaHelper] | None = None,
    ) -> None:
        self.ledger = ledger
        self.telemetry = telemetry
        self.helper_factory = helper_factory or self._helper

    def _helper(self, token: str, host: str, gpu_uuid: str, image: str) -> CudaHelper:
        _, policy = _selection(self.ledger)
        return CudaHelper(token, host, gpu_uuid, image, policy.executor.docker_socket)

    def _samples(
        self, gpu_uuid: str, parameters: StaleCudaParameters, first: GpuSample
    ) -> list[GpuSample]:
        samples = [first]
        for _ in range(parameters.samples - 1):
            time.sleep(parameters.sample_interval_s)
            samples.append(self.telemetry.sample(gpu_uuid))
        return samples

    def _update(self, incident_id: str, status: str) -> None:
        with self.ledger.transaction() as db:
            _status(db, incident_id, status)

    def _fence_error(self, incident_id: str, error: str | None) -> None:
        with self.ledger.transaction() as db:
            db.execute(
                "UPDATE maintenance_incidents SET fence_error = ? WHERE id = ?",
                (error, incident_id),
            )

    def _sync_fence(
        self,
        hold: DeviceHold,
        configured_socket: str | None,
        *,
        backend: str = "canhazgpu",
    ) -> str | None:
        # Keep the endpoint with the durable intent, including when a reply is
        # lost after the arbiter committed a fence.
        with self.ledger.transaction() as db:
            row = _incident(db, hold.incident_id)
            socket_path = row["fence_socket"]
            stored_backend = row.get("fence_backend")
            if socket_path is None and configured_socket is not None:
                socket_path = configured_socket
                stored_backend = backend
                db.execute(
                    "UPDATE maintenance_incidents "
                    "SET fence_socket = ?, fence_backend = ? WHERE id = ?",
                    (socket_path, stored_backend, hold.incident_id),
                )
        if socket_path is None:
            return None
        active_backend = stored_backend or backend
        if active_backend == "heming_mgr":
            try:
                active = mgr_client.fence_gpu(
                    socket_path,
                    hold.gpu_uuid,
                    f"Watchdog maintenance incident {hold.incident_id}",
                )
            except mgr_client.HemingMgrAdminError as exc:
                error_code = (
                    "arbiter_fence_rejected"
                    if exc.is_permanent
                    else "arbiter_fence_unavailable"
                )
                self._fence_error(hold.incident_id, error_code)
                return error_code
        else:
            try:
                active = canhazgpu.fence_gpu(
                    socket_path,
                    hold.gpu_uuid,
                    f"Watchdog maintenance incident {hold.incident_id}",
                )
            except canhazgpu.CanhazgpuError:
                self._fence_error(hold.incident_id, "arbiter_fence_unavailable")
                return "arbiter_fence_unavailable"
        self._fence_error(hold.incident_id, None)
        return "arbiter_lease_active" if active else None

    def _settled_scope(
        self, lock: DeviceLock, incident: JsonObject
    ) -> ScopeHold | None:
        """Identify an exited, fenced scope eligible for maintenance under its marker."""
        scope = lock.read_scope()
        if scope is None or (scope.host, scope.gpu_uuid, scope.boot_id) != (
            incident["host"],
            incident["gpu_uuid"],
            self.ledger.boot_id,
        ):
            return None
        with self.ledger.transaction(write=False) as db:
            lease = _latest(db, scope.host, scope.gpu_uuid)
            if lease is None or (lease.id, lease.job_id, lease.generation) != (
                incident["lease_id"],
                scope.job_id,
                scope.generation,
            ):
                return None
            try:
                job = Ledger._job(db, (scope.job_id, scope.generation))
            except WatchdogError:
                return None
            active_socket = Ledger._revision(db)["settings"]["host"].get(
                "canhazgpu_admin_socket"
            )
        if (
            job["cleanup"] == "verified"
            and job["lease_disposition"] == "withheld"
            and job.get("cleanup_fence_required")
            and active_socket is not None
            and job.get("canhazgpu_admin_socket") == active_socket
            and (job.get("start") or {}).get("canhazgpu_grant_digest")
        ):
            return scope
        return None

    def _scope_blocks(self, lock: DeviceLock, incident: JsonObject) -> bool:
        return lock.scope_reserved and self._settled_scope(lock, incident) is None

    def _evidence(
        self,
        incident_id: str,
        samples: list[GpuSample],
        faults: tuple[DriverFault, ...],
    ) -> None:
        with self.ledger.transaction() as db:
            db.execute(
                "UPDATE maintenance_incidents SET before_samples = ?, faults = ? WHERE id = ?",
                (
                    canonical([asdict(s) for s in samples]),
                    canonical([asdict(f) for f in faults]),
                    incident_id,
                ),
            )

    def _latest(self, host: str, gpu_uuid: str) -> LeaseGrant | None:
        with self.ledger.transaction() as db:
            return _latest(db, host, gpu_uuid)

    def _read_faults(
        self, grant: LeaseGrant | None, sample: GpuSample
    ) -> tuple[DriverFault, ...]:
        if (
            grant is None
            or grant.boot_id != self.ledger.boot_id
            or grant.ended_boot_ns is None
            or grant.cleanup != "verified"
        ):
            return ()
        return self.telemetry.faults(
            grant.gpu_uuid,
            sample.pci,
            grant.boot_id,
            grant.granted_boot_ns,
            grant.ended_boot_ns,
        )

    def run(self, name: str, gpu_uuid: str, incident_id: str) -> str:
        """Evaluate the same durable incident after an event or periodic sweep."""
        _, policy = _selection(self.ledger)
        incident: JsonObject
        with self.ledger.transaction() as db:
            incident = _incident(db, incident_id)
        host = incident["host"]
        lock = DeviceLock(Path(incident["lock_dir"]), gpu_uuid)
        selected = policy.maintenance.get(name)
        if (
            selected is None
            or selected.handler != incident["handler"]
            or policy.host.name != host
            or (
                policy.host.mgr_admin_socket is None
                and policy.host.lock_dir != incident["lock_dir"]
            )
            or (policy.host.gpu_uuids and gpu_uuid not in policy.host.gpu_uuids)
        ):
            return "authority_changed"
        if policy.host.mgr_admin_socket is not None:
            try:
                return self._run_mgr(
                    name,
                    gpu_uuid,
                    incident,
                    policy,
                    selected,
                    policy.host.mgr_admin_socket,
                )
            except _HELPER_ERRORS:
                return "telemetry_unavailable"
        try:
            if incident["fence_error"] in _UNFENCE_PENDING:
                with lock.try_lock() as descriptor:
                    if descriptor is None:
                        return "project_lease_busy"
                    return self._finish_unfence(lock, incident_id)
            hold = lock.read_hold()
            if hold is not None and hold.incident_id == incident_id:
                with lock.try_lock() as descriptor:
                    if descriptor is None:
                        return "project_lease_busy"
                    reason = lock.booking_reservation(policy.host.gpu_booking_owner_uid)
                    if reason is not None:
                        return reason
                    return self._under_hold(
                        name,
                        lock,
                        hold,
                        incident,
                        selected,
                        policy.host.canhazgpu_admin_socket,
                    )
            return self._observe(
                name, incident, lock, selected, policy.host.gpu_booking_owner_uid
            )
        except _HELPER_ERRORS:
            return "telemetry_unavailable"

    def _run_mgr(
        self,
        name: str,
        gpu_uuid: str,
        incident: JsonObject,
        policy: HostPolicy,
        selected: MaintenancePolicy,
        admin_socket: str,
    ) -> str:
        """Evaluate and repair an incident via ``heming-run-mgr`` without physical flocks."""
        incident_id: str = incident["id"]
        host: str = incident["host"]
        with _gpu_repair_lock(gpu_uuid):
            with self.ledger.transaction(write=False) as db:
                incident = _incident(db, incident_id)
            if incident["fence_error"] in _UNFENCE_PENDING:
                return self._finish_unfence_mgr(incident_id)
            if incident["hold_token"] is not None:
                hold = DeviceHold(host, gpu_uuid, incident_id, incident["hold_token"])
                return self._under_hold_mgr(
                    name, hold, incident, selected, admin_socket
                )
            grant = self._latest(host, gpu_uuid)
            if (grant.id if grant else None) != incident["lease_id"]:
                return "intervening_lease"
            if (
                grant is not None
                and grant.boot_id == self.ledger.boot_id
                and grant.verdict is None
            ):
                return "scope_running"
            parameters = selected.parameters
            first = self.telemetry.sample(gpu_uuid)
            if _idle(first, parameters):
                self._evidence(incident_id, [first], ())
                return "healthy"
            preliminary = _attribution(
                grant, first, (), self.ledger.boot_id, parameters
            )
            if preliminary != "unattributed_gpu_activity":
                self._evidence(incident_id, [first], ())
                return preliminary
            samples = self._samples(gpu_uuid, parameters, first)
            faults = self._read_faults(grant, first)
            self._evidence(incident_id, samples, faults)
            if any(
                s.pci != first.pci or s.gpu_uuid.lower() != gpu_uuid.lower()
                for s in samples
            ):
                return "device_mapping_changed"
            for sample in samples:
                status = _attribution(
                    grant, sample, faults, self.ledger.boot_id, parameters
                )
                if status != "suspect":
                    return status if status != "healthy" else "temporarily_ineligible"
            if selected.mode != "repair":
                return "observation_only"
            if self._latest(host, gpu_uuid) != grant:
                return "intervening_lease"
            _, current = _selection(self.ledger)
            if not self._authorized_mgr(current, name, incident, selected):
                return "authority_changed"
            final = self.telemetry.sample(gpu_uuid)
            if final.pci != first.pci:
                return "device_mapping_changed"
            status = _attribution(grant, final, faults, self.ledger.boot_id, parameters)
            if status != "suspect":
                return status
            with self.ledger.transaction() as db:
                existing = _incident(db, incident_id)
                token: str = existing["hold_token"] or uuid.uuid4().hex
                db.execute(
                    "UPDATE maintenance_incidents "
                    "SET hold_token = ?, fence_socket = ?, fence_backend = 'heming_mgr' "
                    "WHERE id = ?",
                    (token, admin_socket, incident_id),
                )
            hold = DeviceHold(host, gpu_uuid, incident_id, token)
            pending = self._sync_fence(hold, admin_socket, backend="heming_mgr")
            if pending is not None:
                return pending
            return self._attempt_mgr(name, hold, incident, selected, admin_socket)

    @staticmethod
    def _authorized_mgr(
        policy: HostPolicy,
        name: str,
        incident: Mapping[str, object],
        selected: MaintenancePolicy,
    ) -> bool:
        return (
            selected.mode == "repair"
            and policy.maintenance.get(name) == selected
            and policy.host.name == incident["host"]
            and (
                not policy.host.gpu_uuids
                or incident["gpu_uuid"] in policy.host.gpu_uuids
            )
        )

    def _under_hold_mgr(
        self,
        name: str,
        hold: DeviceHold,
        incident: JsonObject,
        selected: MaintenancePolicy,
        admin_socket: str,
    ) -> str:
        if incident["boot_id"] != self.ledger.boot_id:
            return "hold_identity_unverified"
        pending = self._sync_fence(hold, admin_socket, backend="heming_mgr")
        if pending is not None:
            return pending
        verified = incident["recovery_disposition"] or incident["disposition"]
        if verified in _VERIFIED:
            return self._verify_release_mgr(
                hold,
                selected.parameters,
                manual=verified == "manually_reconciled",
            )
        with self.ledger.transaction() as db:
            attempts = _attempt_rows(db, hold.incident_id)
        if not attempts:
            if selected.mode != "repair":
                return "observation_only"
            latest = self._latest(hold.host, hold.gpu_uuid)
            sample = self.telemetry.sample(hold.gpu_uuid)
            if _idle(sample, selected.parameters):
                return self._verify_release_mgr(hold, selected.parameters)
            status = _attribution(
                latest,
                sample,
                self._read_faults(latest, sample),
                self.ledger.boot_id,
                selected.parameters,
            )
            if (
                status != "suspect"
                or latest is None
                or latest.id != incident["lease_id"]
            ):
                return "pending_hold_needs_reconciliation"
            return self._attempt_mgr(name, hold, incident, selected, admin_socket)
        last = attempts[-1]
        if last["disposition"] == "calculation_verified" and last["exited"]:
            return self._verify_release_mgr(hold, selected.parameters)
        helper = self.helper_factory(
            last["token"], hold.host, hold.gpu_uuid, last["image"]
        )
        if not last["exited"]:
            result = helper.recover(last["target"])
            self._record_attempt(last["token"], result)
            if result.outcome == "calculation_verified" and result.exited:
                return self._verify_release_mgr(hold, selected.parameters)
            if not result.exited:
                return "helper_cleanup_unresolved"
        if last["disposition"] in {
            "foreign_work_during_helper",
            "helper_visibility_lost",
            "eligibility_changed_before_helper",
            "reservation_changed_before_helper",
        }:
            return "operator_reconciliation_required"
        if selected.mode != "repair":
            return "observation_only"
        if len(attempts) >= selected.max_attempts:
            return "attempts_exhausted"
        latest = self._latest(hold.host, hold.gpu_uuid)
        sample = self.telemetry.sample(hold.gpu_uuid)
        status = _attribution(
            latest,
            sample,
            self._read_faults(latest, sample),
            self.ledger.boot_id,
            selected.parameters,
        )
        if status != "suspect" or latest is None or latest.id != incident["lease_id"]:
            return "pending_hold_needs_reconciliation"
        return self._attempt_mgr(name, hold, incident, selected, admin_socket)

    def _attempt_mgr(
        self,
        name: str,
        hold: DeviceHold,
        incident: JsonObject,
        selected: MaintenancePolicy,
        admin_socket: str,
    ) -> str:
        incident_id = hold.incident_id
        image = selected.parameters.helper_image
        assert image is not None
        token = uuid.uuid4().hex
        revision, current = _selection(self.ledger)
        if (
            not self._authorized_mgr(current, name, incident, selected)
            or current.host.mgr_admin_socket != admin_socket
        ):
            return "authority_changed"
        with self.ledger.transaction() as db:
            if len(_attempt_rows(db, incident_id)) >= selected.max_attempts:
                return "attempts_exhausted"
            db.execute(
                """
                INSERT INTO maintenance_attempts (
                    token, incident_id, revision, image, dispatched_at, disposition
                ) VALUES (?, ?, ?, ?, ?, 'preparing')
                """,
                (token, incident_id, revision, image, utc_now()),
            )
            _status(db, incident_id, "repair_dispatched")
        helper = self.helper_factory(token, hold.host, hold.gpu_uuid, image)
        target: str | None = None
        try:
            deadline = helper_deadline(selected.timeout_s)
            target = helper.prepare(selected.timeout_s)
            with self.ledger.transaction() as db:
                db.execute(
                    "UPDATE maintenance_attempts SET target = ? WHERE token = ?",
                    (target, token),
                )
            _, current = _selection(self.ledger)
            latest = self._latest(hold.host, hold.gpu_uuid)
            sample = self.telemetry.sample(hold.gpu_uuid)
            faults = self._read_faults(latest, sample)
            eligibility = _attribution(
                latest, sample, faults, self.ledger.boot_id, selected.parameters
            )
            if not self._authorized_mgr(current, name, incident, selected):
                result = helper.stop(target, "authority_changed")
            elif eligibility != "suspect" or (
                latest is None or latest.id != incident["lease_id"]
            ):
                result = helper.stop(target, "eligibility_changed_before_helper")
            elif boot_ns() >= deadline:
                result = helper.stop(target, "helper_timeout")
            else:
                with self.ledger.transaction() as db:
                    active = Ledger._revision(db)
                    live = validate_policy(active["settings"])
                    authorized = (
                        self._authorized_mgr(live, name, incident, selected)
                        and live.host.mgr_admin_socket == admin_socket
                    )
                    if authorized:
                        db.execute(
                            "UPDATE maintenance_attempts SET revision = ?, disposition = 'starting' WHERE token = ?",
                            (active["revision"], token),
                        )
                if authorized:
                    result = helper.run(target, self.telemetry, deadline)
                else:
                    result = helper.stop(target, "authority_changed")
        except _HELPER_ERRORS:
            result = helper.stop(target, "helper_probe_failed")
        self._record_attempt(token, result)
        if result.outcome == "authority_changed":
            return result.outcome
        if result.outcome != "calculation_verified" or not result.exited:
            return (
                result.outcome
                if not result.exited
                else (
                    "attempts_exhausted"
                    if selected.max_attempts == 1
                    else "repair_retry_pending"
                )
            )
        status = self._verify_release_mgr(hold, selected.parameters)
        if (
            status in {"recovered", "arbiter_unfence_unavailable"}
            and target is not None
        ):
            try:
                helper.remove(target)
            except _HELPER_ERRORS:
                pass
        return status

    def _verify_release_mgr(
        self,
        hold: DeviceHold,
        parameters: StaleCudaParameters,
        *,
        manual: bool = False,
    ) -> str:
        gpu_uuid = hold.gpu_uuid
        samples = self._samples(gpu_uuid, parameters, self.telemetry.sample(gpu_uuid))
        disposition = "manually_reconciled" if manual else "recovered"
        if any(
            s.gpu_uuid.lower() != gpu_uuid.lower()
            or s.pci != samples[0].pci
            or not _idle(s, parameters)
            for s in samples
        ):
            disposition = "return_to_service_unverified"
        with self.ledger.transaction() as db:
            db.execute(
                "UPDATE maintenance_incidents SET after_samples = ? WHERE id = ?",
                (canonical([asdict(s) for s in samples]), hold.incident_id),
            )
            if disposition in _VERIFIED:
                db.execute(
                    "UPDATE maintenance_incidents SET recovery_disposition = ?, "
                    "fence_error = 'arbiter_unfence_pending' WHERE id = ?",
                    (disposition, hold.incident_id),
                )
            _status(db, hold.incident_id, disposition)
        if disposition in _VERIFIED:
            return self._finish_unfence_mgr(hold.incident_id)
        return disposition

    def _finish_unfence_mgr(self, incident_id: str) -> str:
        with self.ledger.transaction(write=False) as db:
            incident = _incident(db, incident_id)
        if incident["fence_error"] not in _UNFENCE_PENDING:
            return str(incident["disposition"])
        if incident["boot_id"] != self.ledger.boot_id:
            return "hold_identity_unverified"
        socket_path = incident["fence_socket"]
        if socket_path is not None:
            try:
                mgr_client.unfence_gpu(socket_path, incident["gpu_uuid"])
            except mgr_client.HemingMgrAdminError as exc:
                error_code = (
                    "arbiter_unfence_rejected"
                    if exc.is_permanent
                    else "arbiter_unfence_unavailable"
                )
                self._fence_error(incident_id, error_code)
                return error_code
        self._fence_error(incident_id, None)
        return str(incident["recovery_disposition"])

    def _observe(
        self,
        name: str,
        incident: JsonObject,
        lock: DeviceLock,
        selected: MaintenancePolicy,
        booking_owner_uid: int | None,
    ) -> str:
        incident_id: str = incident["id"]
        host: str = incident["host"]
        gpu_uuid: str = incident["gpu_uuid"]
        if booking_owner_uid is not None:
            with lock.try_lock() as descriptor:
                if descriptor is None:
                    return "project_lease_busy"
                reason = lock.booking_reservation(booking_owner_uid)
                if reason is not None:
                    return reason
        if self._scope_blocks(lock, incident):
            return "scope_unresolved"
        if lock.scheduler_reserved:
            return "scheduler_reservation"
        if lock.held:
            return "device_held"
        grant = self._latest(host, gpu_uuid)
        if (grant.id if grant else None) != incident["lease_id"]:
            return "intervening_lease"
        if (
            grant is not None
            and grant.boot_id == self.ledger.boot_id
            and grant.verdict is None
        ):
            return "scope_running"
        parameters = selected.parameters
        first = self.telemetry.sample(gpu_uuid)
        # Healthy exits are common; a driver fault by itself never dispatches.
        if _idle(first, parameters):
            self._evidence(incident_id, [first], ())
            return "healthy"
        preliminary = _attribution(grant, first, (), self.ledger.boot_id, parameters)
        if preliminary != "unattributed_gpu_activity":
            self._evidence(incident_id, [first], ())
            return preliminary
        samples = self._samples(gpu_uuid, parameters, first)
        faults = self._read_faults(grant, first)
        self._evidence(incident_id, samples, faults)
        if any(s.pci != first.pci or s.gpu_uuid != gpu_uuid for s in samples):
            return "device_mapping_changed"
        for sample in samples:
            status = _attribution(
                grant, sample, faults, self.ledger.boot_id, parameters
            )
            if status != "suspect":
                return status if status != "healthy" else "temporarily_ineligible"
        if selected.mode != "repair":
            return "observation_only"
        with lock.try_lock() as fd:
            if fd is None:
                return "project_lease_busy"
            if lock.scheduler_reserved:
                return "scheduler_reservation"
            if self._scope_blocks(lock, incident):
                return "scope_unresolved"
            if lock.held:
                return "device_held"
            if self._latest(host, gpu_uuid) != grant:
                return "intervening_lease"
            _, current = _selection(self.ledger)
            if not self._authorized(current, name, incident, selected):
                return "authority_changed"
            reason = lock.booking_reservation(current.host.gpu_booking_owner_uid)
            if reason is not None:
                return reason
            final = self.telemetry.sample(gpu_uuid)
            if final.pci != first.pci:
                return "device_mapping_changed"
            status = _attribution(grant, final, faults, self.ledger.boot_id, parameters)
            if status != "suspect":
                return status
            # Persist intent, then publish the hold. Either side of a crash
            # can be reconciled by the same incident and a fresh lock check.
            with self.ledger.transaction() as db:
                existing = _incident(db, incident_id)
                token: str = existing["hold_token"] or uuid.uuid4().hex
                db.execute(
                    "UPDATE maintenance_incidents SET hold_token = ? WHERE id = ?",
                    (token, incident_id),
                )
            hold = DeviceHold(host, gpu_uuid, incident_id, token)
            lock.publish(hold)
            pending = self._sync_fence(hold, current.host.canhazgpu_admin_socket)
            if pending is not None:
                return pending
            return self._attempt(name, lock, hold, incident, selected)

    @staticmethod
    def _authorized(
        policy: HostPolicy,
        name: str,
        incident: Mapping[str, object],
        selected: MaintenancePolicy,
    ) -> bool:
        return (
            selected.mode == "repair"
            and policy.maintenance.get(name) == selected
            and policy.host.name == incident["host"]
            and policy.host.lock_dir == incident["lock_dir"]
            and incident["gpu_uuid"] in policy.host.gpu_uuids
        )

    def _attempt(
        self,
        name: str,
        lock: DeviceLock,
        hold: DeviceHold,
        incident: JsonObject,
        selected: MaintenancePolicy,
    ) -> str:
        incident_id = hold.incident_id
        image = selected.parameters.helper_image
        assert image is not None
        token = uuid.uuid4().hex
        # Serialize the authorization sample with preparation. The settings
        # are checked again after Docker create and before docker start.
        revision, current = _selection(self.ledger)
        if not self._authorized(current, name, incident, selected):
            return "authority_changed"
        with self.ledger.transaction(write=False) as db:
            fence_socket = _incident(db, incident_id)["fence_socket"]
        if fence_socket != current.host.canhazgpu_admin_socket:
            return "authority_changed"
        reason = lock.booking_reservation(current.host.gpu_booking_owner_uid)
        if reason is not None:
            return reason
        with self.ledger.transaction() as db:
            if len(_attempt_rows(db, incident_id)) >= selected.max_attempts:
                return "attempts_exhausted"
            db.execute(
                """
                INSERT INTO maintenance_attempts (
                    token, incident_id, revision, image, dispatched_at, disposition
                ) VALUES (?, ?, ?, ?, ?, 'preparing')
                """,
                (token, incident_id, revision, image, utc_now()),
            )
            _status(db, incident_id, "repair_dispatched")
        helper = self.helper_factory(token, hold.host, hold.gpu_uuid, image)
        target: str | None = None
        try:
            deadline = helper_deadline(selected.timeout_s)
            target = helper.prepare(selected.timeout_s)
            with self.ledger.transaction() as db:
                db.execute(
                    "UPDATE maintenance_attempts SET target = ? WHERE token = ?",
                    (target, token),
                )
            _, current = _selection(self.ledger)
            latest = self._latest(hold.host, hold.gpu_uuid)
            sample = self.telemetry.sample(hold.gpu_uuid)
            faults = self._read_faults(latest, sample)
            eligibility = _attribution(
                latest, sample, faults, self.ledger.boot_id, selected.parameters
            )
            if not self._authorized(current, name, incident, selected):
                result = helper.stop(target, "authority_changed")
            elif eligibility != "suspect" or (
                latest is None or latest.id != incident["lease_id"]
            ):
                result = helper.stop(target, "eligibility_changed_before_helper")
            elif lock.scheduler_reserved or self._scope_blocks(lock, incident):
                result = helper.stop(target, "reservation_changed_before_helper")
            elif boot_ns() >= deadline:
                result = helper.stop(target, "helper_timeout")
            else:
                # Apply and action dispatch have one durable ordering.
                # No external operation runs while the ledger is locked.
                with self.ledger.transaction() as db:
                    active = Ledger._revision(db)
                    live = validate_policy(active["settings"])
                    reason = lock.booking_reservation(live.host.gpu_booking_owner_uid)
                    authorized = (
                        self._authorized(live, name, incident, selected)
                        and live.host.canhazgpu_admin_socket == fence_socket
                        and reason is None
                    )
                    if authorized:
                        db.execute(
                            "UPDATE maintenance_attempts SET revision = ?, disposition = 'starting' WHERE token = ?",
                            (active["revision"], token),
                        )
                if authorized:
                    result = helper.run(target, self.telemetry, deadline)
                else:
                    result = helper.stop(target, reason or "authority_changed")
        except _HELPER_ERRORS:
            result = helper.stop(target, "helper_probe_failed")
        self._record_attempt(token, result)
        if result.outcome in {
            "authority_changed",
            "external_booking",
            "booking_authority_unavailable",
        }:
            return result.outcome
        if result.outcome != "calculation_verified" or not result.exited:
            return (
                result.outcome
                if not result.exited
                else (
                    "attempts_exhausted"
                    if selected.max_attempts == 1
                    else "repair_retry_pending"
                )
            )
        status = self._verify_release(lock, hold, selected.parameters)
        if (
            status in {"recovered", "arbiter_unfence_unavailable"}
            and target is not None
        ):
            try:
                helper.remove(target)
            except _HELPER_ERRORS:
                pass  # Exited helper housekeeping cannot change the receipt.
        return status

    def _record_attempt(self, token: str, result: HelperResult) -> None:
        with self.ledger.transaction() as db:
            db.execute(
                "UPDATE maintenance_attempts SET disposition = ?, exited = ?, exit_code = ? WHERE token = ?",
                (result.outcome, int(result.exited), result.exit_code, token),
            )

    def _under_hold(
        self,
        name: str,
        lock: DeviceLock,
        hold: DeviceHold,
        incident: JsonObject,
        selected: MaintenancePolicy,
        configured_socket: str | None,
    ) -> str:
        if (
            hold.token != incident["hold_token"]
            or hold.host != incident["host"]
            or hold.gpu_uuid != incident["gpu_uuid"]
            or incident["boot_id"] != self.ledger.boot_id
            or lock.read_hold() != hold
        ):
            return "hold_identity_unverified"
        if lock.scheduler_reserved or self._scope_blocks(lock, incident):
            return "device_held"
        pending = self._sync_fence(hold, configured_socket)
        if pending is not None:
            return pending
        coordinated = (
            incident["fence_socket"] is not None or configured_socket is not None
        )
        verified = incident["recovery_disposition"] or incident["disposition"]
        if verified in _VERIFIED:
            if coordinated:
                return self._verify_release(
                    lock,
                    hold,
                    selected.parameters,
                    manual=verified == "manually_reconciled",
                )
            lock.remove(hold)
            return str(verified)
        with self.ledger.transaction() as db:
            attempts = _attempt_rows(db, hold.incident_id)
        if not attempts:
            if selected.mode != "repair":
                return "observation_only"
            # The last worker published the hold but never prepared a helper.
            latest = self._latest(hold.host, hold.gpu_uuid)
            sample = self.telemetry.sample(hold.gpu_uuid)
            if coordinated and _idle(sample, selected.parameters):
                return self._verify_release(lock, hold, selected.parameters)
            status = _attribution(
                latest,
                sample,
                self._read_faults(latest, sample),
                self.ledger.boot_id,
                selected.parameters,
            )
            if (
                status != "suspect"
                or latest is None
                or latest.id != incident["lease_id"]
            ):
                return "pending_hold_needs_reconciliation"
            return self._attempt(name, lock, hold, incident, selected)
        last = attempts[-1]
        if last["disposition"] == "calculation_verified" and last["exited"]:
            return self._verify_release(lock, hold, selected.parameters)
        helper = self.helper_factory(
            last["token"], hold.host, hold.gpu_uuid, last["image"]
        )
        if not last["exited"]:
            result = helper.recover(last["target"])
            self._record_attempt(last["token"], result)
            if result.outcome == "calculation_verified" and result.exited:
                return self._verify_release(lock, hold, selected.parameters)
            if not result.exited:
                return "helper_cleanup_unresolved"
        if last["disposition"] in {
            "foreign_work_during_helper",
            "helper_visibility_lost",
            "eligibility_changed_before_helper",
            "reservation_changed_before_helper",
        }:
            return "operator_reconciliation_required"
        if selected.mode != "repair":
            return "observation_only"
        if len(attempts) >= selected.max_attempts:
            return "attempts_exhausted"
        latest = self._latest(hold.host, hold.gpu_uuid)
        sample = self.telemetry.sample(hold.gpu_uuid)
        status = _attribution(
            latest,
            sample,
            self._read_faults(latest, sample),
            self.ledger.boot_id,
            selected.parameters,
        )
        if status != "suspect" or latest is None or latest.id != incident["lease_id"]:
            return "pending_hold_needs_reconciliation"
        return self._attempt(name, lock, hold, incident, selected)

    def _verify_release(
        self,
        lock: DeviceLock,
        hold: DeviceHold,
        parameters: StaleCudaParameters,
        *,
        manual: bool = False,
    ) -> str:
        gpu_uuid = hold.gpu_uuid
        with self.ledger.transaction(write=False) as db:
            incident = _incident(db, hold.incident_id)
        settled_scope = (
            self._settled_scope(lock, incident) if lock.scope_reserved else None
        )
        samples = self._samples(gpu_uuid, parameters, self.telemetry.sample(gpu_uuid))
        disposition = "manually_reconciled" if manual else "recovered"
        if (
            lock.scheduler_reserved
            or (lock.scope_reserved and settled_scope is None)
            or lock.read_hold() != hold
            or any(
                s.gpu_uuid != gpu_uuid
                or s.pci != samples[0].pci
                or not _idle(s, parameters)
                for s in samples
            )
        ):
            disposition = "return_to_service_unverified"
        with self.ledger.transaction() as db:
            fence_socket = _incident(db, hold.incident_id)["fence_socket"]
            db.execute(
                "UPDATE maintenance_incidents SET after_samples = ? WHERE id = ?",
                (canonical([asdict(s) for s in samples]), hold.incident_id),
            )
            if disposition in _VERIFIED:
                db.execute(
                    "UPDATE maintenance_incidents SET recovery_disposition = ?, "
                    "fence_error = ? WHERE id = ?",
                    (
                        disposition,
                        "arbiter_unfence_pending"
                        if fence_socket is not None and settled_scope is None
                        else None,
                        hold.incident_id,
                    ),
                )
            _status(db, hold.incident_id, disposition)
        if disposition in _VERIFIED:
            # The exited scope still owns the same watchdog fence. Its guard
            # will prove scope recovery before removing the shared owner.
            if fence_socket is not None and settled_scope is None:
                return self._finish_unfence(lock, hold.incident_id)
            lock.remove(hold)
        return disposition

    def _finish_unfence(self, lock: DeviceLock, incident_id: str) -> str:
        with self.ledger.transaction(write=False) as db:
            incident = _incident(db, incident_id)
        if incident["fence_error"] not in _UNFENCE_PENDING:
            return str(incident["disposition"])
        if incident["boot_id"] != self.ledger.boot_id:
            return "hold_identity_unverified"
        hold = DeviceHold(
            incident["host"], incident["gpu_uuid"], incident_id, incident["hold_token"]
        )
        if lock.read_hold() == hold:
            lock.remove(hold)
        # If the reply was lost and a newer hold appeared, leave its fence
        # under that hold's ownership.
        if not lock.held and not lock.scope_reserved:
            try:
                canhazgpu.unfence_gpu(incident["fence_socket"], hold.gpu_uuid)
            except canhazgpu.CanhazgpuError:
                self._fence_error(incident_id, "arbiter_unfence_unavailable")
                return "arbiter_unfence_unavailable"
        self._fence_error(incident_id, None)
        return str(incident["recovery_disposition"])

    def reconcile(self, gpu_uuid: str, incident_id: str) -> str:
        """Release an owned hold only after all helpers exit and fresh idle checks."""
        with self.ledger.transaction() as db:
            incident = _incident(db, incident_id)
            attempts = _attempt_rows(db, incident_id)
        if incident["gpu_uuid"] != gpu_uuid:
            raise WatchdogError("invalid", "Incident belongs to a different device")
        lock = DeviceLock(Path(incident["lock_dir"]), gpu_uuid)
        expected = DeviceHold(
            incident["host"], gpu_uuid, incident_id, incident["hold_token"]
        )
        with lock.try_lock() as fd:
            if (
                fd is None
                or lock.scheduler_reserved
                or self._scope_blocks(lock, incident)
            ):
                raise WatchdogError("conflict", "Device has another active owner")
            _, policy = _selection(self.ledger)
            reason = lock.booking_reservation(policy.host.gpu_booking_owner_uid)
            if reason is not None:
                raise WatchdogError("conflict", reason)
            if incident["fence_error"] in _UNFENCE_PENDING:
                return self._finish_unfence(lock, incident_id)
            if lock.read_hold() != expected:
                raise WatchdogError(
                    "conflict", "Device hold is missing or has different ownership"
                )
            pending = self._sync_fence(expected, policy.host.canhazgpu_admin_socket)
            if pending is not None:
                return pending
            for last in attempts:
                if last["exited"]:
                    continue
                helper = self.helper_factory(
                    last["token"], expected.host, gpu_uuid, last["image"]
                )
                result = helper.recover(last["target"])
                self._record_attempt(last["token"], result)
                if not result.exited:
                    raise WatchdogError("conflict", "Helper exit cannot be verified")
            original = validate_policy(
                self.ledger.active(incident["revision"])["settings"]
            )
            parameters = next(
                item.parameters
                for item in original.maintenance.values()
                if item.handler == incident["handler"]
            )
            return self._verify_release(lock, expected, parameters, manual=True)


_HANDLERS = {"stale_cuda_context": StaleCudaHandler}


class MaintenanceScheduler:
    """Run a bounded number of isolated maintenance workers on one host.

    Parameters
    ----------
    ledger
        Persistent host policy, lease and maintenance journal.
    max_workers
        Maximum number of worker processes, including workers being stopped.
    """

    def __init__(self, ledger: Ledger, max_workers: int = 2) -> None:
        if max_workers < 1:
            raise ValueError("Maintenance requires at least one worker slot")
        self.ledger = ledger
        self.max_workers = max_workers
        self._current: dict[
            tuple[str, str], tuple[subprocess.Popen[bytes], str, int]
        ] = {}
        self._last_sweep: dict[tuple[str, str], int] = {}
        self._last_event: dict[tuple[str, str], tuple[int, int | None]] = {}
        self._stop = threading.Event()
        self._changed = threading.Event()
        self._thread: threading.Thread | None = None
        with ledger.transaction() as db:
            _initialize(db)

    def start(self) -> None:
        """Start the separate scheduler loop after the host policy is active."""
        if self._thread is None:
            self._thread = threading.Thread(
                name="watchdog-maintenance", target=self._loop, daemon=True
            )
            self._thread.start()

    def wake(self) -> None:
        """Reconsider a lease exit or newly activated policy immediately."""
        self._changed.set()

    def close(self) -> None:
        """Stop dispatch and terminate outstanding worker processes."""
        self._stop.set()
        self.wake()
        if self._thread is not None:
            self._thread.join(timeout=6)

    def _loop(self) -> None:
        try:
            while not self._stop.is_set():
                self._changed.clear()
                try:
                    self.tick()
                except (OSError, sqlite3.Error, ValueError, WatchdogError) as error:
                    print(
                        f"Maintenance scheduler: {type(error).__name__}",
                        file=sys.stderr,
                    )
                self._changed.wait(0.2)
        finally:
            for worker, _, _ in self._current.values():
                _kill_worker(worker)
            for worker, _, _ in self._current.values():
                try:
                    worker.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    pass

    def tick(self) -> None:
        """Reap expired workers and schedule due revision-aware observations."""
        now = boot_ns()
        for key, (worker, incident_id, deadline) in list(self._current.items()):
            exit_code = worker.poll()
            if exit_code is not None:
                self._current.pop(key)
                if exit_code != 0:
                    self._interrupted(
                        incident_id,
                        "worker_timeout" if now >= deadline else "worker_interrupted",
                    )
            elif now >= deadline:
                _kill_worker(worker)
                self._interrupted(incident_id, "worker_timeout")
        revision, current = _selection(self.ledger)
        for name, selected in current.maintenance.items():
            ordered = sorted(
                current.host.gpu_uuids,
                key=lambda gpu: self._last_sweep.get((name, gpu), -(10**30)),
            )
            for gpu_uuid in ordered:
                if len(self._current) >= self.max_workers:
                    return
                key = (name, gpu_uuid)
                if key in self._current:
                    continue
                sweep = now >= self._last_sweep.get(key, -(10**30)) + int(
                    selected.scan_interval_s * NS
                )
                with self.ledger.transaction() as db:
                    grant = _latest(db, current.host.name, gpu_uuid)
                    incident_id = _incident_id(
                        selected.handler,
                        current.host.name,
                        self.ledger.boot_id,
                        gpu_uuid,
                        grant,
                    )
                    row = db.execute(
                        "SELECT * FROM maintenance_incidents WHERE id = ?",
                        (incident_id,),
                    ).fetchone()
                    event = (
                        selected.on_exit
                        and grant is not None
                        and grant.verdict is not None
                        and self._last_event.get(key) != (grant.id, grant.ended_boot_ns)
                    )
                    if not event and not sweep:
                        continue
                    lock = DeviceLock(Path(current.host.lock_dir), gpu_uuid)
                    held = lock.read_hold()
                    if held is None:
                        pending = db.execute(
                            "SELECT * FROM maintenance_incidents "
                            "WHERE host = ? AND gpu_uuid = ? AND boot_id = ? "
                            "AND lock_dir = ? AND handler = ? AND fence_error IN "
                            "('arbiter_unfence_pending', 'arbiter_unfence_unavailable') "
                            "ORDER BY rowid DESC LIMIT 1",
                            (
                                current.host.name,
                                gpu_uuid,
                                self.ledger.boot_id,
                                current.host.lock_dir,
                                selected.handler,
                            ),
                        ).fetchone()
                        if pending is not None:
                            incident_id, row = str(pending["id"]), pending
                    if held is not None and held.incident_id != incident_id:
                        # Recover the outstanding hold even if a later grant's
                        # journal entry arrived before its fence was restored.
                        prior = db.execute(
                            "SELECT id, disposition, fence_socket, fence_error "
                            "FROM maintenance_incidents "
                            "WHERE id = ? AND host = ? AND gpu_uuid = ? AND hold_token = ?",
                            (held.incident_id, current.host.name, gpu_uuid, held.token),
                        ).fetchone()
                        if prior is not None and (
                            prior["disposition"] in _VERIFIED
                            or prior["fence_socket"] is not None
                            or current.host.canhazgpu_admin_socket is not None
                        ):
                            incident_id = str(prior["id"])
                            row = prior
                    if (
                        row is not None
                        and row["disposition"] not in _RECHECK
                        and row["fence_error"] not in _UNFENCE_PENDING
                        and not (held and held.incident_id == incident_id)
                    ):
                        if sweep:
                            self._last_sweep[key] = now
                        continue
                    trigger = "lease_end" if event else "interval"
                    db.execute(
                        """
                        INSERT OR IGNORE INTO maintenance_incidents (
                            id, handler, host, boot_id, gpu_uuid, lease_id,
                            trigger, revision, disposition, lock_dir
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'observing', ?)
                        """,
                        (
                            incident_id,
                            selected.handler,
                            current.host.name,
                            self.ledger.boot_id,
                            gpu_uuid,
                            grant.id if grant else None,
                            trigger,
                            revision,
                            current.host.lock_dir,
                        ),
                    )
                worker = self._spawn(
                    "observe", name, gpu_uuid, incident_id, str(selected.timeout_s)
                )
                self._current[key] = (
                    worker,
                    incident_id,
                    now + int(selected.timeout_s * NS),
                )
                if event and grant is not None:
                    self._last_event[key] = (grant.id, grant.ended_boot_ns)
                self._last_sweep[key] = now

    def _spawn(self, *args: str) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            self._command(*args),
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
        )

    def _command(self, *args: str) -> list[str]:
        return [sys.executable, "-m", __name__, str(self.ledger.path), *args]

    def _interrupted(self, incident_id: str, status: str) -> None:
        with self.ledger.transaction() as db:
            current = _incident(db, incident_id)["disposition"]
            if current not in _VERIFIED and current != "worker_timeout":
                _status(db, incident_id, status)

    def inspect(self, gpu_uuid: str | None = None) -> list[JsonObject]:
        """Return private incident evidence and known holds to an operator."""
        if gpu_uuid is not None:
            check_gpu_uuid(gpu_uuid)
        with self.ledger.transaction() as db:
            incidents = []
            for row in db.execute(
                """
                SELECT i.*, l.job_id, l.generation, l.campaign, l.owner_uid
                FROM maintenance_incidents i LEFT JOIN lease_grants l ON i.lease_id = l.id
                WHERE ? IS NULL OR i.gpu_uuid = ? ORDER BY i.rowid
                """,
                (gpu_uuid, gpu_uuid),
            ):
                incident = dict(row)
                lock = DeviceLock(Path(row["lock_dir"]), row["gpu_uuid"])
                hold = lock.read_hold()
                for field in ("before_samples", "after_samples", "faults"):
                    incident[field] = json.loads(incident[field])
                incident.update(
                    attempts=_attempt_rows(db, row["id"]),
                    hold_present=lock.held,
                    hold_incident_id=hold.incident_id if hold is not None else None,
                    scheduler_reservation=lock.scheduler_reserved,
                    scope_reservation=lock.scope_reserved,
                )
                incidents.append(incident)
            return incidents

    def receipt_for(self, job_id: str, generation: str) -> list[JsonObject]:
        """Return sanitized GPU dispositions linked to one job generation."""
        with self.ledger.transaction() as db:
            return [
                dict(row)
                for row in db.execute(
                    """
                    SELECT i.id AS incident_id, i.gpu_uuid, i.disposition, i.observed_at, i.fence_error
                    FROM maintenance_incidents i JOIN lease_grants l ON i.lease_id = l.id
                    WHERE l.job_id = ? AND l.generation = ?
                    """,
                    (job_id, generation),
                )
            ]

    def audit(self, campaign: str) -> list[JsonObject]:
        """Report every touched UUID using scoped evidence and fresh probes."""
        return cast(list[JsonObject], self._invoke("audit", campaign))

    def reconcile(self, gpu_uuid: str, incident_id: str) -> str:
        """Run bounded operator reconciliation of one exact maintenance hold."""
        check_gpu_uuid(gpu_uuid)
        return cast(str, self._invoke("reconcile", gpu_uuid, incident_id))

    def _invoke(self, *args: str) -> object:
        try:
            output = subprocess.check_output(
                self._command(*args), timeout=45, text=True, stderr=subprocess.PIPE
            )
            result = json.loads(output)
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            raise WatchdogError(
                "unavailable", "Maintenance operation unavailable"
            ) from error
        if "error" in result:
            raise WatchdogError(result["error"], result["message"])
        return result["value"]


def _kill_worker(worker: subprocess.Popen[bytes]) -> None:
    if worker.poll() is None:
        try:
            os.killpg(worker.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _audit_mgr(
    ledger: Ledger, host: str, campaign: str, admin_socket: str
) -> list[JsonObject]:
    with ledger.transaction(write=False) as db:
        devices = [
            (row["gpu_uuid"], row["lease_id"])
            for row in db.execute(
                """
                SELECT gpu_uuid, MAX(id) AS lease_id FROM lease_grants
                WHERE host = ? AND campaign = ? GROUP BY gpu_uuid ORDER BY gpu_uuid
                """,
                (host, campaign),
            )
        ]
    mgr_devices: dict[str, JsonObject] = {}
    mgr_unavailable = False
    try:
        mgr_report = mgr_client.audit(admin_socket)
        for item in mgr_report["devices"]:
            uuid_val = item.get("gpu_uuid")
            if isinstance(uuid_val, str):
                mgr_devices[uuid_val.lower()] = item
    except mgr_client.HemingMgrAdminError:
        mgr_unavailable = True

    audit: list[JsonObject] = []
    for gpu_uuid, campaign_lease_id in devices:
        with ledger.transaction(write=False) as db:
            lease = _latest(db, host, gpu_uuid)
            incidents = [
                dict(row)
                for row in db.execute(
                    """
                    SELECT id AS incident_id, disposition, observed_at, fence_error
                    FROM maintenance_incidents WHERE host = ? AND gpu_uuid = ?
                    AND lease_id IN (?, ?) ORDER BY rowid
                    """,
                    (host, gpu_uuid, campaign_lease_id, lease.id if lease else None),
                )
            ]
            job: JsonObject = {}
            if lease is not None:
                try:
                    job = Ledger._job(db, (lease.job_id, lease.generation))
                except WatchdogError:
                    pass
        mgr_dev = mgr_devices.get(gpu_uuid.lower())
        fences = (
            dict(mgr_dev.get("fences", {}))
            if isinstance(mgr_dev, dict) and isinstance(mgr_dev.get("fences"), dict)
            else {}
        )
        owner: str | None = None
        disposition = "unresolved"
        if mgr_unavailable:
            reason, owner = "heming_mgr_audit_unavailable", "watchdog"
        elif fences:
            owner = "watchdog" if "watchdog" in fences else min(fences)
            reason = str(fences[owner])
        elif mgr_dev is None:
            reason, owner = "device_unknown_to_heming_mgr", "watchdog"
        elif mgr_dev.get("lease_active"):
            disposition = "subsequent_legitimate_use"
            reason = "active_heming_mgr_lease"
            holder = mgr_dev.get("last_holder")
            owner = str(holder) if holder else (lease.job_id if lease else "active")
        elif job.get("lease_disposition") == "unresolved":
            reason = str(job.get("cleanup_fence_error") or "scope_unresolved")
            owner = lease.job_id if lease else "unknown"
        elif (
            lease is None
            or lease.boot_id != ledger.boot_id
            or lease.cleanup != "verified"
        ):
            reason = "scope_exit_unverified"
            owner = lease.job_id if lease else "unknown"
        elif mgr_dev.get("status") in {"IDLE", "STANDBY"}:
            disposition, reason = "verified_release", "heming_mgr_idle"
        else:
            reason, owner = str(mgr_dev.get("status") or "unknown").lower(), "external"
        audit.append(
            {
                "host": host,
                "gpu_uuid": gpu_uuid,
                "disposition": disposition,
                "reason": reason,
                "owner": owner,
                "incidents": incidents,
                "fences": fences,
            }
        )
    return audit


def _audit(ledger: Ledger, campaign: str) -> list[JsonObject]:
    _, policy = _selection(ledger)
    if policy.host.mgr_admin_socket is not None:
        return _audit_mgr(
            ledger, policy.host.name, campaign, policy.host.mgr_admin_socket
        )
    parameters = next(
        (item.parameters for item in policy.maintenance.values()),
        StaleCudaParameters(),
    )
    host = policy.host.name
    telemetry = NvidiaTelemetry(parameters.management_clients)
    with ledger.transaction() as db:
        devices = [
            (row["gpu_uuid"], row["lease_id"])
            for row in db.execute(
                """
                SELECT gpu_uuid, MAX(id) AS lease_id FROM lease_grants
                WHERE host = ? AND campaign = ? GROUP BY gpu_uuid ORDER BY gpu_uuid
                """,
                (host, campaign),
            )
        ]

    audit = []
    for gpu_uuid, campaign_lease_id in devices:
        with ledger.transaction() as db:
            lease = _latest(db, host, gpu_uuid)
            incidents = [
                dict(row)
                for row in db.execute(
                    """
                    SELECT id AS incident_id, disposition, observed_at
                    FROM maintenance_incidents WHERE host = ? AND gpu_uuid = ?
                    AND lease_id IN (?, ?) ORDER BY rowid
                    """,
                    (host, gpu_uuid, campaign_lease_id, lease.id if lease else None),
                )
            ]
        lock = DeviceLock(Path(policy.host.lock_dir), gpu_uuid)
        with lock.try_lock() as descriptor:
            # Read the latest journal state again while matching the real
            # lock. A later registered use is evidence only for its own UUID.
            with ledger.transaction() as db:
                lease = _latest(db, host, gpu_uuid)
                job: JsonObject = {}
                if lease is not None:
                    try:
                        job = Ledger._job(db, (lease.job_id, lease.generation))
                    except WatchdogError:
                        pass  # A journaled lease need not have a Watchdog job.
                unfence_pending = db.execute(
                    "SELECT 1 FROM maintenance_incidents "
                    "WHERE host = ? AND gpu_uuid = ? AND boot_id = ? AND lock_dir = ? "
                    "AND fence_error IN ('arbiter_unfence_pending', 'arbiter_unfence_unavailable')",
                    (host, gpu_uuid, ledger.boot_id, policy.host.lock_dir),
                ).fetchone()
            scope = lock.read_scope()
            hold = lock.read_hold()
            booking = (
                lock.booking_reservation(policy.host.gpu_booking_owner_uid)
                if descriptor is not None
                else None
            )
            owner = None
            disposition = "unresolved"
            if lock.held:
                reason = "maintenance_hold"
                owner = hold.incident_id if hold else "unknown"
            elif (
                (
                    descriptor is None
                    or (job.get("start") or {}).get("canhazgpu_grant_digest")
                )
                and lease is not None
                and lease.id > campaign_lease_id
                and lease.boot_id == ledger.boot_id
                and lease.verdict is None
                and scope is not None
                and (scope.host, scope.gpu_uuid) == (host, gpu_uuid)
                and (scope.job_id, scope.generation, scope.boot_id)
                == (lease.job_id, lease.generation, lease.boot_id)
            ):
                disposition, reason = (
                    "subsequent_legitimate_use",
                    "active_journaled_lease",
                )
                owner = lease.job_id
            elif lock.scheduler_reserved:
                reason, owner = "scheduler_reservation", "scheduler"
            elif lock.scope_reserved:
                reason, owner = "scope_unresolved", scope.job_id if scope else "unknown"
            elif booking:
                reason, owner = booking, "external"
            elif descriptor is None:
                reason, owner = "project_lease_busy", "unknown"
            elif unfence_pending or (
                job.get("boot_id") == ledger.boot_id
                and job.get("cleanup_fence_error") in _UNFENCE_PENDING
            ):
                reason, owner = "arbiter_unfence_pending", "watchdog"
            elif job.get("lease_disposition") == "unresolved":
                reason, owner = "scope_unresolved", lease.job_id if lease else "unknown"
            elif (
                lease is None
                or lease.boot_id != ledger.boot_id
                or lease.cleanup != "verified"
            ):
                reason = "scope_exit_unverified"
                owner = lease.job_id if lease else "unknown"
            else:
                try:
                    sample = telemetry.sample(gpu_uuid)
                    if _idle(sample, parameters):
                        disposition, reason = "verified_release", "eligible_under_lock"
                    else:
                        reason, owner = "post_exit_telemetry_ineligible", "watchdog"
                except _HELPER_ERRORS:
                    reason, owner = "post_exit_telemetry_unavailable", "watchdog"
        audit.append(
            {
                "host": host,
                "gpu_uuid": gpu_uuid,
                "disposition": disposition,
                "reason": reason,
                "owner": owner,
                "incidents": incidents,
            }
        )
    return audit


def _worker(
    ledger: Ledger, name: str, gpu_uuid: str, incident_id: str, timeout_s: float
) -> None:
    import fcntl
    import math

    signal.alarm(max(1, math.ceil(timeout_s)))
    lock_path = ledger.path.parent / f".maintenance-{incident_id}.lock"
    with lock_path.open("ab") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        with ledger.transaction() as db:
            incident = _incident(db, incident_id)
        _, policy = _selection(ledger)
        selected = policy.maintenance.get(name)
        management_clients = selected.parameters.management_clients if selected else ()
        handler = _HANDLERS[incident["handler"]](
            ledger, NvidiaTelemetry(management_clients)
        )
        status = handler.run(name, gpu_uuid, incident_id)
        with ledger.transaction() as db:
            _status(db, incident_id, status)


def _main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("database", type=Path)
    parser.add_argument("operation", choices=("observe", "audit", "reconcile"))
    parser.add_argument("args", nargs="+")
    options = parser.parse_args()
    ledger = Ledger(options.database)
    try:
        if options.operation == "observe":
            name, gpu_uuid, incident_id, timeout_s = options.args
            _worker(ledger, name, gpu_uuid, incident_id, float(timeout_s))
            return
        if options.operation == "audit":
            value: object = _audit(ledger, options.args[0])
        else:
            gpu_uuid, incident_id = options.args
            with ledger.transaction() as db:
                incident = _incident(db, incident_id)
            original = validate_policy(ledger.active(incident["revision"])["settings"])
            parameters = next(
                item.parameters
                for item in original.maintenance.values()
                if item.handler == incident["handler"]
            )
            value = StaleCudaHandler(
                ledger, NvidiaTelemetry(parameters.management_clients)
            ).reconcile(gpu_uuid, incident_id)
        print(canonical({"value": value}))
    except WatchdogError as error:
        print(canonical({"error": error.code, "message": str(error)}))


if __name__ == "__main__":
    _main()
