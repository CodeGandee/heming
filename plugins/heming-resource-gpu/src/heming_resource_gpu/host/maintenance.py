"""Fleet GPU maintenance using physical lease evidence and owned host fences."""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, replace
from pathlib import Path

from ..signaling import SignalSnapshot, verify_proof
from ..watchdog.gpu_repair import CudaHelper, helper_deadline
from ..watchdog.gpu_telemetry import NvidiaTelemetry, ObservationUnavailable
from ..watchdog.lease_journal import LeaseGrant, check_gpu_uuid
from ..watchdog.ledger import boot_id
from ..watchdog.maintenance import _attribution, _idle
from ..watchdog.policy import StaleCudaParameters
from .jobs import Record, exclusive, write
from .profiles import fingerprint

type Devices = dict[str, Record]
type Fence = Callable[[str, bool], bool]
_FAILURES = (ValueError, OSError, ObservationUnavailable, subprocess.SubprocessError)


def _grant(gpu_uuid: str, evidence: Record) -> LeaseGrant | None:
    if (
        not evidence.get("last_lease_id")
        or not {
            "boot_id",
            "granted_boot_ns",
            "ended_boot_ns",
            "idle_baseline",
            "cleanup",
        }
        <= evidence.keys()
    ):
        return None
    return LeaseGrant(
        id=0,
        host=socket.gethostname(),
        boot_id=evidence["boot_id"],
        gpu_uuid=gpu_uuid,
        campaign=None,
        owner_uid=os.geteuid(),
        job_id=evidence["last_lease_id"],
        generation=str(evidence["allocation_generation"]),
        granted_boot_ns=evidence["granted_boot_ns"],
        idle_baseline=evidence["idle_baseline"],
        ended_boot_ns=evidence["ended_boot_ns"],
        verdict=None,
        cleanup=evidence["cleanup"],
    )


class Maintenance:
    """Reconcile one lease ending at a time using the authoritative host scheduler.

    Parameters
    ----------
    root
        Persistent state directory private to the host allocation.
    fence
        Install or remove this maintenance owner's hold for one UUID.
        Installation must atomically report whether the device is drained.
    helper_image
        Pinned, trusted image of the bounded CUDA calculation. Absence
        restricts a fresh incident to observation.
    telemetry, helper
        Host-native probes and isolated helper adapter.
    """

    def __init__(
        self,
        root: Path,
        fence: Fence,
        helper_image: str | None = None,
        *,
        telemetry: NvidiaTelemetry | None = None,
        helper: Callable[[str, str, str, str], CudaHelper] = CudaHelper,
    ):
        if helper_image and not re.fullmatch(
            r"(?:[a-zA-Z0-9][a-zA-Z0-9:._/-]*@)?sha256:[a-f0-9]{64}", helper_image
        ):
            raise ValueError("A pinned helper image is required")
        self.root = root / "maintenance"
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.fence = fence
        self.image = helper_image
        self.parameters = StaleCudaParameters(helper_image=helper_image)
        self.telemetry = telemetry or NvidiaTelemetry(
            self.parameters.management_clients
        )
        self.helper = helper

    def _path(self, device: str, evidence: Record) -> Path:
        key = fingerprint(
            [device, evidence["allocation_generation"], evidence.get("last_lease_id")]
        )
        return self.root / f"{key}.json"

    def _observe(
        self, device: str, evidence: Record, reservation: SignalSnapshot | None = None
    ) -> str:
        if evidence["active_leases"]:
            return (
                "lease_expired"
                if evidence.get("lease_state") == "expired"
                else "lease_active"
            )
        sample = self.telemetry.sample(device)
        if sample.gpu_uuid != device:
            return "identity_unverified"
        if reservation and reservation.active:
            # Read-only workload attribution only. Physical repair always uses
            # the unadjusted sample and requires all signals to have stopped.
            if sample.occupants is None:
                return "incomplete_visibility"
            if reservation.sm_fault:
                return "reservation_unverified"
            if reservation.vram_bytes:
                proof = reservation.proof
                if (
                    not proof
                    or proof.get("vram_bytes") != reservation.vram_bytes
                    or not verify_proof(proof, device)
                ):
                    return "reservation_unverified"
                # VMM opens a device file but does not own a compute context.
                sample = replace(
                    sample,
                    used_mib=sample.used_mib - reservation.vram_bytes // (1 << 20),
                    clients=tuple(p for p in sample.clients or () if p != proof["pid"]),
                )
            if reservation.sm_active:
                if sample.occupants != {reservation.sm_pid}:
                    return (
                        "foreign_work" if sample.occupants else "reservation_unverified"
                    )
                # An active helper explains the PID, but precludes a raw
                # inactivity verdict from the independent hardware counters.
                return "sm_reservation_active"
            if sample.occupants:
                return "foreign_work"
            return (
                "reserved_vram"
                if _idle(sample, self.parameters)
                else "residual_activity"
            )
        grant = _grant(device, evidence)
        result = _attribution(grant, sample, (), boot_id(), self.parameters)
        if (
            result == "unattributed_gpu_activity"
            and grant
            and grant.ended_boot_ns is not None
        ):
            faults = self.telemetry.faults(
                device,
                sample.pci,
                grant.boot_id,
                grant.granted_boot_ns,
                grant.ended_boot_ns,
            )
            return _attribution(grant, sample, faults, boot_id(), self.parameters)
        return result

    def _repeat(self, device: str, evidence: Record, expected: str) -> str:
        for index in range(self.parameters.samples):
            if index:
                time.sleep(self.parameters.sample_interval_s)
            observed = self._observe(device, evidence)
            if observed != expected:
                return observed
        return expected

    def audit(
        self, devices: Devices, *, reservations: dict[str, SignalSnapshot] | None = None
    ) -> Record:
        """Report workload release and allocation retention independently by UUID."""
        result: Record = {}
        for device, evidence in devices.items():
            check_gpu_uuid(device)
            path = self._path(device, evidence)
            incident = json.loads(path.read_text()) if path.exists() else {}
            reservation = (reservations or {}).get(device)
            try:
                observed = self._observe(device, evidence, reservation)
                if observed == "healthy":
                    again = self.telemetry.sample(device)
                    if again.gpu_uuid != device or not _idle(again, self.parameters):
                        observed = "unstable_telemetry"
                elif (
                    observed == "reserved_vram"
                    and self._observe(device, evidence, reservation) != observed
                ):
                    observed = "unstable_telemetry"
            except _FAILURES:
                observed = "telemetry_unavailable"
            pending = evidence.get("pending_worker_cleanup", [])
            status = "unresolved"
            reason = observed
            if observed == "lease_active":
                status = "subsequent_legitimate_use"
                reason = "active_journaled_lease"
            elif pending:
                reason = "worker_exit_unverified"
            elif (
                observed in ("healthy", "reserved_vram")
                and not evidence["fences"]
                and not incident.get("held")
                and evidence.get("cleanup", "verified") == "verified"
            ):
                status = "released"
            result[device] = {
                "allocation_id": evidence.get("allocation_id"),
                "registration": evidence.get("registration"),
                "reason": reason,
                "allocation_generation": evidence["allocation_generation"],
                "allocation_retained": True,
                "retained_vram_bytes": reservation.vram_bytes if reservation else 0,
                "sm_reservation_active": bool(reservation and reservation.sm_active),
                "lease_id": evidence.get("last_lease_id"),
                "lease_disposition": evidence.get("lease_state")
                or ("released" if evidence.get("last_lease_id") else "unused"),
                "cleanup": evidence.get("cleanup", "unused"),
                "pending_worker_cleanup": pending,
                "workload": status,
                "observation": observed,
                "fences": evidence["fences"],
                "maintenance": incident.get("outcome"),
            }
        return {"devices": result}

    def repair(
        self, devices: Devices, gpu_uuid: str, *, quiesce: bool = False
    ) -> Record:
        """Reconcile a recorded attempt before considering new bounded maintenance."""
        device = check_gpu_uuid(gpu_uuid)
        if device not in devices:
            raise ValueError("Outside the allocation")
        evidence = devices[device]
        path = self._path(device, evidence)
        with exclusive(self.root / f"{device}.lock"):
            incident = (
                json.loads(path.read_text())
                if path.exists()
                else {
                    "gpu_uuid": device,
                    "allocation_generation": evidence["allocation_generation"],
                    "lease_id": evidence.get("last_lease_id"),
                    "held": False,
                    "outcome": "pending",
                }
            )
            if pending := evidence.get("pending_worker_cleanup"):
                # Never change a newer incident or install a booking fence
                # merely because an earlier worker's exit is still unverified.
                return {
                    "gpu_uuid": device,
                    "allocation_generation": evidence["allocation_generation"],
                    "lease_id": evidence.get("last_lease_id"),
                    "held": incident["held"],
                    "outcome": "scope_unresolved",
                    "reason": "worker_exit_unverified",
                    "pending_worker_cleanup": pending,
                }
            if incident["outcome"] == "recovered":
                return dict(incident)
            try:
                self._repair(device, evidence, path, incident, quiesce)
            except _FAILURES:
                incident["outcome"] = "reconciliation_required"
            write(path, incident)
            return dict(incident)

    def _repair(
        self, device: str, evidence: Record, path: Path, incident: Record, quiesce: bool
    ) -> None:
        if evidence["active_leases"]:
            incident["outcome"] = self._observe(device, evidence)
            return
        if (
            "runner" in evidence["fences"]
            or evidence.get("clock_reset_failed")
            or evidence.get("cleanup", "verified") != "verified"
        ):
            incident["outcome"] = "scope_unresolved"
            return
        if not incident["held"] and quiesce:
            if not evidence.get("last_lease_id"):
                incident["outcome"] = "no_current_lease_evidence"
                return
            incident.update(
                held=True, confirming=True, outcome="fencing", boot_id=boot_id()
            )
            write(path, incident)
        if not incident["held"]:
            observed = self._repeat(device, evidence, "suspect")
            if observed != "suspect" or not self.image:
                incident["outcome"] = observed
                return
            incident.update(held=True, outcome="fencing", boot_id=boot_id())
            write(path, incident)
        if incident["boot_id"] != boot_id() or not self.fence(device, True):
            incident["outcome"] = "drain_unverified"
            return
        if incident.get("confirming"):
            observed = self._repeat(device, evidence, "suspect")
            if observed == "healthy":
                observed = self._repeat(device, evidence, "healthy")
                if observed == "healthy" and self.fence(device, False):
                    incident.update(held=False, confirming=False, outcome="healthy")
                    return
                incident["outcome"] = "unfence_unverified"
                return
            if observed != "suspect" or not self.image:
                incident["outcome"] = observed
                return
            incident["confirming"] = False
        if "token" not in incident:
            # Recheck under the physical fence immediately before dispatch.
            observed = self._observe(device, evidence)
            if observed != "suspect" or not self.image:
                incident["outcome"] = observed
                return
            incident.update(
                token=uuid.uuid4().hex,
                host=socket.gethostname(),
                image=self.image,
                outcome="dispatching",
            )
            write(path, incident)
            helper = self.helper(
                incident["token"], incident["host"], device, self.image
            )
            incident["target"] = helper.prepare(30)
            write(path, incident)
            if self._observe(device, evidence) != "suspect" or not self.fence(
                device, True
            ):
                result = helper.stop(incident["target"], "authority_changed")
            else:
                result = helper.run(
                    incident["target"], self.telemetry, helper_deadline(30)
                )
            incident["helper"] = asdict(result)
            write(path, incident)
        else:
            helper = self.helper(
                incident["token"], incident["host"], device, incident["image"]
            )
            if not incident.get("helper", {}).get("exited"):
                incident["helper"] = asdict(helper.recover(incident.get("target")))
                write(path, incident)
        if not incident["helper"]["exited"] or not incident.get("target"):
            incident["outcome"] = "helper_unresolved"
            return
        if not incident.get("removed"):
            helper.remove(incident["target"])
            incident["removed"] = True
            write(path, incident)
        if incident["helper"]["outcome"] != "calculation_verified":
            incident["outcome"] = incident["helper"]["outcome"]
            return
        observed = self._repeat(device, evidence, "healthy")
        if observed != "healthy":
            incident["outcome"] = observed
            return
        if not self.fence(device, False):
            incident["outcome"] = "unfence_unverified"
            return
        incident.update(held=False, outcome="recovered")
