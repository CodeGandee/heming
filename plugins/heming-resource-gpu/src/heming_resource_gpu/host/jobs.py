"""Durable handoff between the host authority and an independent workload guard."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ..watchdog.ledger import NS, boot_ns
from .profiles import canonical

type Record = dict[str, Any]
TERMINAL = frozenset({"complete", "failed"})
DEVICE_FAULTS = frozenset(
    {
        "clock_lock_failed",
        "clock_verification_failed",
        "clock_drift",
        "clock_reset_failed",
        "device_missing",
        "device_unavailable",
    }
)


def write(path: Path, value: Record) -> None:
    """Persist the full snapshot before allowing its associated external effect."""
    temporary = path.with_name(f".{uuid.uuid4().hex}")
    try:
        with temporary.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(canonical(value))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


@contextlib.contextmanager
def exclusive(path: Path, *, wait: bool = True) -> Iterator[None]:
    """Serialize API writers or acquire sole command of an existing session."""
    with path.open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        yield


def read(directory: Path) -> Record:
    """Load the last committed session from the host-only state root."""
    record: Record = json.loads((directory / "session.json").read_text())
    if record["version"] != 1 or record["session_id"] != directory.name:
        raise ValueError("Invalid saved session")
    return record


def remaining(record: Record) -> float:
    """Refuse extensions from changes to the system clock."""
    return min(
        record["deadline_unix_s"] - time.time(),
        (record["deadline_boot_ns"] - boot_ns()) / NS,
    )


def execution_closure(
    registration: str, request: Record, grant: Record, *, prevented: bool
) -> Record:
    """Bind proof of irreversible execution closure to one grant.

    Parameters
    ----------
    registration, request
        Original authenticated registration and admitted execution request.
    grant
        Public host receipt containing the original grant identifiers.
    prevented
        Whether durable cancellation prevented session creation.
    """
    return {
        "version": 1,
        "registration_id": registration,
        "operation_id": request["operation_id"],
        "attempt_id": request["attempt_id"],
        "closed": True,
        "session_prevented": prevented,
        **{
            key: grant[key]
            for key in (
                "generation",
                "job_id",
                "session_id",
                "lease_id",
                "gpu_uuid",
                "allocation_id",
                "allocation_generation",
            )
        },
    }


def receipt(record: Record) -> Record:
    """Allow only operational evidence to cross the execution socket."""
    result = {
        key: record[key]
        for key in (
            "version",
            "session_id",
            "generation",
            "owner_generation",
            "status",
            "opened_at",
            "deadline_unix_s",
            "allocation_id",
            "allocation_generation",
            "lease_id",
            "slots",
            "gpu_uuid",
            "failure_kind",
            "forced",
            "cleanup_uncertain",
            "clock_verified",
            "clock_restored",
            "clock_reset_failed",
            "clock_compliant",
            "finished_at",
        )
    }
    if "acquired_at" in record:
        result["acquired_at"] = record["acquired_at"]
    if record.get("gpu_index") is not None:
        result["gpu_index"] = record["gpu_index"]
    if record.get("device_fault") in DEVICE_FAULTS:
        result["device_fault"] = record["device_fault"]
    if record.get("observation_failed") is True:
        result["observation_failed"] = True
    result.update(
        {
            key: record["request"][key]
            for key in ("job_id", "attempt", "profile", "profile_digest", "purpose")
        }
    )
    result["phases"] = {
        phase: {
            key: data[key]
            for key in (
                "status",
                "container_id",
                "returncode",
                "removed",
                "outputs",
                "samples",
                "started_at",
                "finished_at",
            )
        }
        for phase, data in record["phases"].items()
    }
    for phase, data in record["phases"].items():
        if data.get("launch_prevented") is True:
            result["phases"][phase]["launch_prevented"] = True
    if (
        record["status"] in TERMINAL
        and record["closing"]
        and record.get("execution_closed") is True
        and "attempt_id" in record["request"]
        and all(
            phase["removed"] is True or phase.get("launch_prevented") is True
            for phase in record["phases"].values()
        )
    ):
        result["execution_closure"] = execution_closure(
            record["registration"], record["request"], result, prevented=False
        )
    return result
