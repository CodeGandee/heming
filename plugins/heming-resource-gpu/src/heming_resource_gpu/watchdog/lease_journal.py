"""Host evidence recorded alongside watchdog job state."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass

_PHYSICAL_UUID = re.compile(r"GPU-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def check_gpu_uuid(value: str) -> str:
    """Validate a canonical physical NVIDIA UUID used by the shared flock.

    Parameters
    ----------
    value
        Full, lowercase hexadecimal GPU UUID as printed by the driver.

    Returns
    -------
    str
        The original canonical UUID.
    """
    if not _PHYSICAL_UUID.fullmatch(value):
        raise ValueError("Expected a canonical physical GPU UUID")
    return value


@dataclass(frozen=True)
class LeaseGrant:
    """Host-issued evidence for one lease generation.

    Attributes
    ----------
    id
        Monotonic journal row identifier.
    granted_boot_ns, ended_boot_ns
        Grant and scope exit times within the recorded boot. Exit is absent
        until the original scope is verified empty.
    idle_baseline
        Trusted utilization, memory and workload observations before release.
    cleanup
        Scope cleanup status. Actual lock release is checked separately.
    """

    id: int
    host: str
    boot_id: str
    gpu_uuid: str
    campaign: str | None
    owner_uid: int
    job_id: str
    generation: str
    granted_boot_ns: int
    idle_baseline: dict[str, object]
    ended_boot_ns: int | None
    verdict: str | None
    cleanup: str | None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> LeaseGrant:
        """Read a lease from a row returned by the host journal."""
        data = dict(row)
        data["idle_baseline"] = json.loads(data["idle_baseline"])
        return cls(**data)


def initialize_lease_journal(connection: sqlite3.Connection) -> None:
    """Create the lease journal on the host ledger connection.

    Parameters
    ----------
    connection
        Ledger database connection. The caller owns the transaction.
    """
    connection.execute("""
        CREATE TABLE IF NOT EXISTS lease_grants (
            id INTEGER PRIMARY KEY,
            host TEXT NOT NULL,
            boot_id TEXT NOT NULL,
            gpu_uuid TEXT NOT NULL,
            campaign TEXT,
            owner_uid INTEGER NOT NULL,
            job_id TEXT NOT NULL,
            generation TEXT NOT NULL,
            granted_boot_ns INTEGER NOT NULL,
            idle_baseline TEXT NOT NULL,
            ended_boot_ns INTEGER,
            verdict TEXT,
            cleanup TEXT,
            UNIQUE (job_id, generation)
        )
        """)
    connection.execute("""
        CREATE INDEX IF NOT EXISTS lease_grants_device
        ON lease_grants (host, gpu_uuid, id)
        """)
    connection.execute("""
        CREATE INDEX IF NOT EXISTS lease_grants_campaign
        ON lease_grants (host, campaign, gpu_uuid)
        """)


def record_grant(
    connection: sqlite3.Connection,
    *,
    host: str,
    boot_id: str,
    gpu_uuid: str,
    campaign: str | None,
    owner_uid: int,
    job_id: str,
    generation: str,
    granted_boot_ns: int,
    idle_baseline: Mapping[str, object],
) -> None:
    """Persist the trusted grant before releasing the registered scope.

    Parameters
    ----------
    connection
        Active ledger transaction containing the job registration or grant.
    host, boot_id, gpu_uuid, campaign, owner_uid, job_id, generation
        Host, physical resource and authenticated job identity.
    granted_boot_ns
        Boot-relative instant of host acquisition.
    idle_baseline
        Baseline before payload launch. Incomplete evidence can be stored,
        but cannot authorize an automatic repair.
    """
    identity = (
        host,
        boot_id,
        check_gpu_uuid(gpu_uuid),
        campaign,
        owner_uid,
        job_id,
        generation,
        granted_boot_ns,
        json.dumps(dict(idle_baseline), sort_keys=True, allow_nan=False),
    )
    connection.execute(
        """
        INSERT INTO lease_grants (
            host, boot_id, gpu_uuid, campaign, owner_uid, job_id, generation,
            granted_boot_ns, idle_baseline
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (job_id, generation) DO NOTHING
        """,
        identity,
    )
    row = connection.execute(
        """
        SELECT host, boot_id, gpu_uuid, campaign, owner_uid, job_id, generation,
            granted_boot_ns, idle_baseline
        FROM lease_grants WHERE job_id = ? AND generation = ?
        """,
        (job_id, generation),
    ).fetchone()
    if tuple(row) != identity:
        raise ValueError("Conflicting lease grant for job generation")


def record_end(
    connection: sqlite3.Connection,
    *,
    job_id: str,
    generation: str,
    ended_boot_ns: int | None,
    verdict: str,
    cleanup: str,
) -> None:
    """Record scope exit evidence without changing the grant or its verdict.

    Parameters
    ----------
    connection
        Active transaction containing the corresponding job state update.
    job_id, generation
        Registered job identity.
    ended_boot_ns
        Verified scope exit time on the grant's boot, or None if unknown.
    verdict, cleanup
        Original job verdict and latest cleanup disposition.
    """
    connection.execute(
        """
        UPDATE lease_grants
        SET ended_boot_ns = COALESCE(ended_boot_ns, ?),
            verdict = COALESCE(verdict, ?), cleanup = ?
        WHERE job_id = ? AND generation = ?
        """,
        (ended_boot_ns, verdict, cleanup, job_id, generation),
    )
