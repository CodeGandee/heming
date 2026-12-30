"""Keep delegate requests, grant visibility and physical cleanup scoped to their run."""

from __future__ import annotations

import time
from typing import Any

from heming.host_resources import Delegation, ResourceLimit

from . import identity
from .authority import Authority
from .contracts import Document, Request, fingerprint
from .scheduler import Pool


def _key(consumer: str, limit: ResourceLimit) -> str:
    return fingerprint([consumer, limit.role, limit.purpose])


def _records(pool: Pool, consumer: str) -> dict[str, Document]:
    return {
        k: row
        for k, row in pool.store.documents("delegated_leases").items()
        if row["consumer"] == consumer
    }


def _check(ok: object) -> None:
    if not ok:
        raise PermissionError


def _withdraw(pool: Pool, consumer: str) -> None:
    rows = _records(pool, consumer)
    pool.state.withdraw_workers(
        [r["window"] for r in rows.values()], {k: r["holder"] for k, r in rows.items()}
    )


def _settled(pool: Pool, consumer: str) -> bool:
    """Reconcile only after Docker confirmed removal of all previous mappings."""
    _withdraw(pool, consumer)
    ids = set(_records(pool, consumer))
    for lease in pool.state.get_status()["leases"]:
        key = lease["lease_id"]
        if key in ids and lease.get("recovery_hold") == "authorization_lost":
            # A supervised worker can no longer return its own grant. Require
            # the scheduler's independent physical checks before any reuse.
            pool.state.release_lease(
                key, caller_id="recovery", from_admin=True, cleanup_uncertain=True
            )
    return not any(
        r["lease_id"] in ids
        for r in pool.state.get_status()["leases"] + pool.state.get_queue()["queue"]
    ) and not any(
        ids.intersection(r["pending_worker_cleanup"])
        or (r.get("last_lease_id") in ids and r.get("cleanup") != "verified")
        for r in pool.state.physical_evidence().values()
    )


def event(
    authority: Authority,
    pool: Pool,
    action: str,
    binding: Document,
    limit: ResourceLimit,
) -> None:
    """Journal each operator-approved consumer against the exact native owner."""
    grant = limit.delegation
    if grant is None:
        raise PermissionError
    consumer = binding["registration"]
    key = _key(consumer, limit)
    saved = authority.store.document("delegations", key)
    row = saved or {
        "consumer": consumer,
        "owner": grant.owner,
        "grant": limit.model_dump(),
        "containers": [],
        "active": False,
    }
    _check(row["grant"] == limit.model_dump() and not row.get("released"))
    if action == "register":
        _check(time.time() < grant.expires)
    elif action == "attach":
        _check(time.time() < grant.expires)
        devices = binding["identity"]["devices"]
        _check(
            len(devices) == 1
            and devices[0]["Driver"] == "nvidia"
            and devices[0]["DeviceIDs"] == grant.units
            and not devices[0].get("Count")
        )
        if binding["container_id"] not in row["containers"]:
            _check(
                all(
                    identity.inspect_container(cid) is None for cid in row["containers"]
                )
            )
            _check(not row["containers"] or _settled(pool, consumer))
            row["containers"].append(binding["container_id"])
        row.update(active=True, generation=binding["generation"])
    elif action == "revoke":
        _withdraw(pool, consumer)
        row.update(active=False)
    else:
        raise PermissionError
    authority.store.put_documents({("delegations", key): row}, "delegate_" + action)


def released(authority: Authority, consumer: str, limit: ResourceLimit) -> bool:
    """Keep the owner fenced until mappings, queues, leases and cleanup have cleared."""
    key = _key(consumer, limit)
    row = authority.store.document("delegations", key)
    if not row or row["grant"] != limit.model_dump() or row["active"]:
        return False
    if row.get("released"):
        return True
    if any(identity.inspect_container(cid) is not None for cid in row["containers"]):
        return False
    owner = row["owner"]
    pool = authority.pool(owner, authority.records()[owner])
    if not _settled(pool, consumer):
        return False
    row["released"] = True
    authority.store.put_documents({("delegations", key): row}, "delegate_released")
    return True


def _window(consumer: str, value: str) -> str:
    _check(isinstance(value, str) and bool(value))
    return fingerprint([consumer, value])


def _physical(consumer: str, lease: str) -> str:
    _check(lease.startswith("worker-"))
    return "worker-" + fingerprint([consumer, lease])


def translate(
    authority: Authority,
    pool: Pool,
    limit: ResourceLimit,
    req: Request,
    binding: Document,
) -> tuple[Request, int]:
    """Verify a delegate and map client-local identifiers into the owner's scheduler."""
    grant = limit.delegation
    if not grant:
        raise PermissionError
    name = req.registration
    proof = authority.store.document("delegations", _key(name, limit))
    _check(
        proof
        and proof["grant"] == limit.model_dump()
        and proof["active"]
        and proof["generation"] == req.generation
        and binding["container_id"] == proof["containers"][-1]
    )
    body = dict(req.payload)
    action = req.operation.removeprefix("resource.")
    uid = 0
    if action == "claim":
        holder = body["holder"]
        uid = grant.worker_uids[holder]
        _check(
            time.time() < body["authorized_until"] <= grant.expires
            and not body.get("slots")
        )
        for k in ("gpu_ids", "eligible_uuids", "exclude_uuids"):
            if body.get(k):
                _check(set(body[k]) <= set(grant.units))
        body["eligible_uuids"] = body.get("eligible_uuids") or list(grant.units)
        original = "worker-" + fingerprint([req.generation, req.request_id])
        physical = _physical(name, original)
        row = {
            "consumer": name,
            "logical": original,
            "window": _window(name, body["window_id"]),
            "logical_window": body["window_id"],
            "holder": holder,
            "generation": req.generation,
        }
        old = pool.store.document("delegated_leases", physical)
        _check(not old or row == old)
        if not old:
            pool.store.put_documents(
                {("delegated_leases", physical): row}, "delegated_claim"
            )
        body["window_id"] = row["window"]
    elif action == "withdraw":
        body["windows"] = [_window(name, w) for w in body["windows"]]
        body["pending"] = {
            _physical(name, k): v for k, v in (body.get("pending") or {}).items()
        }
    elif action == "resolve":
        _check(body["generation"] <= req.generation)
    elif action in {"cancel", "lease", "release", "heartbeat", "contention"}:
        body["lease_id"] = _physical(name, body["lease_id"])
    elif action not in {"status", "queue", "slots"}:
        raise PermissionError
    return req.model_copy(update={"payload": body}), uid


def visible(pool: Pool, req: Request, result: Document, grant: Delegation) -> Document:
    """Reverse this consumer's identifiers and withhold other organizations' records."""
    rows = _records(pool, req.registration)
    if "slots" in result:
        result["slots"] = {}
    if "leases" in result:
        result["leases"] = [r for r in result["leases"] if r["lease_id"] in rows]
        result["queue_depth"] = sum(
            r["lease_id"] in rows for r in pool.state.get_queue()["queue"]
        )
        result["run_id"] = req.registration
    if "queue" in result:
        result["queue"] = [
            {**r, "position": i}
            for i, r in enumerate(
                (r for r in result["queue"] if r["lease_id"] in rows), 1
            )
        ]
    if (
        isinstance(result.get("gpus"), list)
        and result["gpus"]
        and isinstance(result["gpus"][0], dict)
    ):
        result["gpus"] = [g for g in result["gpus"] if g["uuid"] in grant.units]
        for gpu in result["gpus"]:
            if gpu.get("lease_id") not in rows:
                gpu.update(lease_id=None, holder=None, role=None)
            if "fences" in gpu:
                gpu["fences"] = dict.fromkeys(gpu["fences"], "held")
            gpu.pop("pins", None)
    for k in ("leases", "queue"):
        for row in result.get(k, []):
            _check(row["lease_id"] in rows)
    windows = {r["window"]: r["logical_window"] for r in rows.values()}

    def clean(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items() if k != "worker_scope"}
        if isinstance(value, list):
            return [clean(v) for v in value]
        if isinstance(value, str):
            return (
                rows[value]["logical"] if value in rows else windows.get(value, value)
            )
        return value

    return dict(clean(result))
