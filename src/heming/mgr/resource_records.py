"""Stable SQL row representations for manager resource and slot ownership."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields
from typing import Any

from heming.mgr.models import (
    ROLE_PRIORITY,
    LeaseRecord,
    ResourceDeviceRecord,
    SlotRecord,
)

type ResourceRows = dict[str, dict[str, dict[str, Any]]]


def lease_row(lease: LeaseRecord) -> dict[str, Any]:
    """Copy a lease's durable data without its process-local notification event.

    Parameters
    ----------
    lease
        In-memory lease record.

    Returns
    -------
    dict[str, Any]
        JSON-compatible columns independent of the mutable scheduling view.
    """
    row: dict[str, Any] = {}
    for field in fields(lease):
        if field.name == "ready_event":
            continue
        value = getattr(lease, field.name)
        if isinstance(value, (tuple, list)):
            value = list(value)
        elif isinstance(value, frozenset):
            value = sorted(value)
        elif isinstance(value, dict):
            value = dict(value)
        row[field.name] = value
    return row


def resource_row(resource: ResourceDeviceRecord) -> dict[str, Any]:
    """Serialize durable resource ownership and cooldown fields.

    Parameters
    ----------
    resource
        In-memory resource record.

    Returns
    -------
    dict[str, Any]
        Persisted resource fields. Volatile telemetry counters start fresh.
    """
    return {
        "resource_id": resource.resource_id,
        "index": resource.index,
        "kind": resource.kind,
        "status": "IDLE" if resource.status == "STANDBY" else resource.status,
        "lease_id": resource.lease_id,
        "pending_lease_id": resource.pending_lease_id,
        "partial_holder_lease_id": resource.partial_holder_lease_id,
        "holder": resource.holder,
        "role": resource.role,
        "fences": dict(resource.fences),
        "external_busy_until": resource.external_busy_until,
        "pending_external_busy_until": resource.pending_external_busy_until,
        "device_epoch": resource.device_epoch,
        "last_holder": resource.last_holder,
        "last_quality": resource.last_quality,
        "metadata": dict(resource.metadata),
    }


def resource_owners(resources: dict[str, ResourceDeviceRecord]) -> dict[str, str]:
    """Build the unique allocation index, including provisional ownership.

    Parameters
    ----------
    resources
        Mapping of resource ID to record.

    Returns
    -------
    dict[str, str]
        Mapping of resource ID to owning lease ID.

    Raises
    ------
    ValueError
        If a resource has multiple ownership claims.
    """
    owners: dict[str, str] = {}
    for rid, res in resources.items():
        for owner in (res.lease_id, res.pending_lease_id, res.partial_holder_lease_id):
            if owner is not None:
                if rid in owners:
                    raise ValueError("overlapping resource ownership")
                owners[rid] = owner
    return owners


def restore_resources(
    rows: ResourceRows,
    discovered: dict[str, ResourceDeviceRecord],
    *,
    role_priorities: Mapping[str, int] | None = None,
) -> tuple[
    dict[str, ResourceDeviceRecord], dict[str, SlotRecord], dict[str, LeaseRecord]
]:
    """Reconstruct resource, slot, and lease objects and verify allocation consistency.

    Parameters
    ----------
    rows
        Committed resource records for this run.
    discovered
        Resources freshly discovered by the active backend (empty when slot-only).
    role_priorities
        Active role-to-priority mapping for validation.

    Returns
    -------
    tuple
        Reconstructed ``(resources, slots, leases)`` dictionaries.

    Raises
    ------
    ValueError
        For unexpected inventory, dangling references or inconsistent ownership.
    """
    priorities = role_priorities if role_priorities is not None else ROLE_PRIORITY
    if rows.get("resources", {}).keys() != discovered.keys():
        raise ValueError("manager resource inventory changed")

    resources: dict[str, ResourceDeviceRecord] = {}
    for rid, row in rows.get("resources", {}).items():
        if row["resource_id"] != rid:
            raise ValueError("manager resource identity changed")
        resources[rid] = ResourceDeviceRecord(
            **{
                **row,
                "index": discovered[rid].index,
                "fences": dict(row["fences"]),
                "metadata": dict(row.get("metadata", {})),
            },
            pin=discovered[rid].pin,
        )

    slots = {
        name: SlotRecord(name=name, capacity=row["capacity"])
        for name, row in rows.get("slots", {}).items()
    }

    leases: dict[str, LeaseRecord] = {}
    sequences: set[int] = set()
    seq_counter = rows.get("run", {}).get("state", {}).get("seq_counter", 0)
    for key, data in rows.get("leases", {}).items():
        row = data.copy()
        for attr in ("nspids", "eligible_resource_ids", "requested_resource_ids"):
            if row.get(attr) is not None:
                row[attr] = tuple(row[attr])
        row["exclude_resource_ids"] = frozenset(row.get("exclude_resource_ids", ()))
        for attr in (
            "slots_requested",
            "slots_held",
            "resource_ids",
            "partial_resource_ids",
            "env",
            "metadata",
        ):
            if attr in row and row[attr] is not None:
                row[attr] = row[attr].copy()
        lease = LeaseRecord(**row)
        expected_prio = priorities.get(lease.role)
        if (
            key != lease.lease_id
            or (expected_prio is not None and lease.priority != expected_prio)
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
                len(set(lease.resource_ids)) != lease.resources_requested
                or any(resources[r].lease_id != key for r in lease.resource_ids)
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
        for rid in lease.partial_resource_ids:
            if resources[rid].partial_holder_lease_id != key:
                raise ValueError("inconsistent partial allocation")

    for rid, key in resource_owners(resources).items():
        res = resources[rid]
        lease = leases[key]
        if res.lease_id is not None:
            if (
                res.status != "LEASED"
                or (
                    lease.status != "granted"
                    and not (lease.status == "expired" and lease.recovery_hold)
                )
                or rid not in lease.resource_ids
                or res.holder != lease.holder
                or res.role != lease.role
            ):
                raise ValueError("orphan resource allocation")
        elif lease.status != "queued" or (
            res.partial_holder_lease_id and rid not in lease.partial_resource_ids
        ):
            raise ValueError("orphan provisional resource allocation")
    return resources, slots, leases
