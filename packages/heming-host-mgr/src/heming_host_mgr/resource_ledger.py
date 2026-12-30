"""Durable admission and return of logical execution slots on one host."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from heming.host_resources import (
    Count,
    Document,
    HostProvider,
    Name,
    ResourceLimit,
    fingerprint,
)
from heming.mgr.config import ServeConfig
from heming.mgr.storage import ManagerStore, StorageError


class _Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)


class _Scope(_Strict):
    registration: Name
    role: Name

    @property
    def key(self) -> str:
        return fingerprint([self.registration, self.role])


class _Register(_Scope):
    limits: list[ResourceLimit] = Field(min_length=1)


class _Generation(_Scope):
    generation: int = Field(gt=0)


class _Attach(_Generation):
    service_uid: int = Field(gt=0)
    container_id: str = Field(pattern="^[a-f0-9]{64}$")


class _ProviderRequest(_Generation):
    purpose: Name
    request: Document


class _Key(_Generation):
    owner: Name
    request_id: Name

    @property
    def request_key(self) -> str:
        return fingerprint([self.key, self.owner, self.request_id])


class _Claim(_Key):
    purpose: Name
    quantity: Count
    deadline: float


class _Pool(_Strict):
    pool: Name
    capacity: Count
    kind: Literal["slot"] = "slot"


class _Reservation(_Strict):
    pool: Name
    registration: Name
    quantity: int = Field(ge=0)
    roles: list[Name]


class _Cleanup(_Strict):
    lease_id: Name
    evidence: Name
    verified: Literal[True]


def _require(condition: object) -> None:
    if not condition:
        raise ValueError("conflict")


def _visible(record: Document) -> Document:
    return {
        k: record[k]
        for k in (
            "request_id",
            "owner",
            "purpose",
            "quantity",
            "deadline",
            "lease_id",
            "state",
            "generation",
        )
    }


class ResourceLedger:
    """Serialize admissions under the server lock and one exclusive SQL writer.

    Parameters
    ----------
    root
        Private installation directory outside any run.
    observe
        Obtain verified runtime identity for a full container ID.
    """

    def __init__(
        self,
        root: Path,
        observe: Callable[[str], Document],
        provider: HostProvider | None = None,
    ) -> None:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if (
            root.resolve() != root
            or root.stat().st_uid != os.geteuid()
            or root.stat().st_mode & 0o077
        ):
            raise PermissionError("unsafe resource root")
        self.provider = provider
        root = root / "slot-pool"
        root.mkdir(mode=0o700, exist_ok=True)
        if (
            root.is_symlink()
            or root.stat().st_uid != os.geteuid()
            or root.stat().st_mode & 0o077
        ):
            raise PermissionError
        marker = root / "resources-v1"
        if marker.exists() and not (root / "manager-state/binding.json").is_file():
            raise StorageError("missing resource ledger")
        self.store = ManagerStore(
            root, ServeConfig(run_id="host-slots"), pool_documents=True
        )
        marker.touch(mode=0o600, exist_ok=True)
        self.observe = observe

    def close(self) -> None:
        """Stop writing without releasing any pool or lease."""
        self.store.close()

    def sweep(self, lost: set[str]) -> None:
        """Quarantine expired or orphaned work. Never infer successful return."""
        now = time.time()
        changes = {}
        for key, record in self.store.documents("claims").items():
            if record["state"] == "granted" and (
                record["deadline"] <= now or record["scope"] in lost
            ):
                changes["claims", key] = {**record, "state": "pending_cleanup"}
        if changes:
            self.store.put_documents(changes, "cleanup_required")

    def _held(self, pool: str) -> list[Document]:
        return [
            record
            for record in self.store.documents("claims").values()
            if record["pool"] == pool
            and record["state"] in ("granted", "pending_cleanup")
        ]

    def _provider(self, kind: str) -> HostProvider:
        if self.provider is None or self.provider.kind != kind:
            raise PermissionError
        return self.provider

    def _available(self, scope: _Scope, limit: Document) -> int:
        if limit["kind"] != "slot":
            return self._provider(limit["kind"]).available(
                scope.registration, ResourceLimit.model_validate(limit)
            )
        pool = self.store.documents("pools")[limit["pool"]]
        held = self._held(limit["pool"])
        # Reserve disjoint counts. Consumers can draw only their own reservation
        # when one exists. Unreserved users compete for the rest.
        reserved = pool["reserved"]
        if scope.registration in reserved:
            allocation = reserved[scope.registration]
            if scope.role not in allocation["roles"]:
                raise PermissionError
            free = allocation["quantity"] - sum(
                r["quantity"] for r in held if r["registration"] == scope.registration
            )
        else:
            free = (
                pool["capacity"]
                - sum(r["quantity"] for r in reserved.values())
                - sum(r["quantity"] for r in held if r["registration"] not in reserved)
            )
        used = sum(
            r["quantity"]
            for r in held
            if r["scope"] == scope.key and r["purpose"] == limit["purpose"]
        )
        return min(free, limit["quantity"] - used)

    def _status(self, scope: _Generation, binding: Document) -> Document:
        availability = {
            purpose: self._available(scope, limit)
            for purpose, limit in binding["limits"].items()
        }
        return {
            "authorized": True,
            "generation": scope.generation,
            "busy": any(v == 0 for v in availability.values()),
            "available": availability,
            "requests": [
                _visible(r)
                for r in self.store.documents("claims").values()
                if r["scope"] == scope.key
            ],
        }

    def _pool_admin(self, operation: str, params: Document) -> Document:
        if operation == "pool":
            spec = _Pool.model_validate(params)
            old = self.store.document("pools", spec.pool)
            pool = {**spec.model_dump(), "reserved": {}}
            if old:
                _require(old["capacity"] == spec.capacity)
                return old
        else:
            req = _Reservation.model_validate(params)
            pool = self.store.documents("pools")[req.pool]
            reserved = pool["reserved"]
            if req.quantity:
                _require(len(set(req.roles)) == len(req.roles) > 0)
                item = {"roles": req.roles, "quantity": req.quantity}
                if req.registration in reserved:
                    _require(reserved[req.registration] == item)
                    return pool
                reserved[req.registration] = item
            else:
                _require(not req.roles)
                reserved.pop(req.registration, None)
            # Never change ownership of an outstanding job.
            held = self._held(req.pool)
            _require(all(r["registration"] != req.registration for r in held))
            _require(
                sum(item["quantity"] for item in reserved.values())
                + sum(r["quantity"] for r in held if r["registration"] not in reserved)
                <= pool["capacity"]
            )
        self.store.put_documents({("pools", pool["pool"]): pool}, "pool_updated")
        return pool

    def _cleanup(self, params: Document) -> Document:
        req = _Cleanup.model_validate(params)
        _require(params.get("verified") is True)
        for key, record in self.store.documents("claims").items():
            if record["lease_id"] == req.lease_id:
                if record["state"] == "released":
                    _require(record["evidence"] == req.evidence)
                    return _visible(record)
                _require(record["state"] == "pending_cleanup")
                record.update(state="released", evidence=req.evidence)
                self.store.put_documents(
                    {("claims", key): record},
                    "cleanup_confirmed",
                    lease_id=req.lease_id,
                )
                return _visible(record)
        raise KeyError

    def _consumer_event(self, event: str, item: Document, grant: ResourceLimit) -> None:
        hook = getattr(self._provider(grant.kind), "consumer_event", None)
        if hook is None:
            raise PermissionError
        hook(event, item, grant)

    def admin(self, operation: str, params: Document) -> Document:
        """Operate pools or one consumer without exposing a host execution primitive."""
        if operation == "status" and not params:
            return {
                name: self.store.documents(name)
                for name in ("pools", "bindings", "claims")
            }
        if operation in ("pool", "reserve"):
            return self._pool_admin(operation, params)
        if operation == "cleanup":
            return self._cleanup(params)
        if operation == "register":
            req = _Register.model_validate(params)
            limits = {limit.purpose: limit.model_dump() for limit in req.limits}
            _require(len(limits) == len(req.limits))
            pools = self.store.documents("pools")
            for limit in req.limits:
                _require(limit.role == req.role)
                if limit.delegation:
                    _require(limit.kind != "slot" and req.role == "agent")
                if limit.kind != "slot":
                    self._provider(limit.kind).available(req.registration, limit)
                    continue
                pool = pools[limit.pool]
                _require(
                    limit.role == req.role
                    and limit.kind == pool["kind"]
                    and limit.quantity <= pool["capacity"]
                )
                reservation = pool["reserved"].get(req.registration)
                if reservation:
                    _require(
                        req.role in reservation["roles"]
                        and limit.quantity <= reservation["quantity"]
                    )
            binding = self.store.document("bindings", req.key)
            if binding:
                _require(binding["limits"] == limits and not binding["retired"])
                return binding
            binding = {
                "registration": req.registration,
                "role": req.role,
                "generation": 0,
                "limits": limits,
                "active": False,
                "retired": False,
            }
            for grant in req.limits:
                if grant.delegation:
                    self._consumer_event("register", binding, grant)
            self.store.put_documents({("bindings", req.key): binding}, "registered")
            return binding
        scope = _Scope(registration=params["registration"], role=params["role"])
        item = self.store.documents("bindings")[scope.key]
        if operation == "retire":
            _Scope.model_validate(params)
            _require(not item["active"])
            if any(
                r["scope"] == scope.key and r["state"] in ("granted", "pending_cleanup")
                for r in self.store.documents("claims").values()
            ):
                return {"retired": False}
            if any(
                scope.registration in p["reserved"]
                for p in self.store.documents("pools").values()
                if p["pool"] in {l["pool"] for l in item["limits"].values()}
            ):
                return {"retired": False}
            for limit in item["limits"].values():
                if limit["kind"] != "slot" and not self._provider(
                    limit["kind"]
                ).released(scope.registration, ResourceLimit.model_validate(limit)):
                    return {"retired": False}
            item["retired"] = True
        elif operation == "attach":
            attach = _Attach.model_validate(params)
            _require(not item["retired"] and attach.service_uid != 20002)
            observed = self.observe(attach.container_id)
            if "labels" in observed:
                _require(
                    observed["labels"]
                    == [attach.registration, attach.role, str(attach.generation)]
                )
            if item["active"]:
                _require(
                    all(item[k] == v for k, v in attach.model_dump().items())
                    and item["identity"] == observed
                )
                return item
            _require(
                attach.generation == item["generation"] + 1
                and attach.container_id != item.get("container_id")
            )
            for other in self.store.documents("bindings").values():
                _require(
                    not other["active"] or other["container_id"] != attach.container_id
                )
            item.update(**attach.model_dump(), identity=observed, active=True)
        elif operation in ("revoke", "verify"):
            gen = _Generation.model_validate(params)
            _require(gen.generation == item["generation"])
            if operation == "verify":
                _require(
                    item["active"]
                    and self.observe(item["container_id"]) == item["identity"]
                )
                return self._status(gen, item)
            item["active"] = False
            self.sweep({scope.key})
        else:
            raise PermissionError
        if operation in ("attach", "revoke"):
            for raw in item["limits"].values():
                if raw.get("delegation"):
                    self._consumer_event(
                        operation, item, ResourceLimit.model_validate(raw)
                    )
        self.store.put_documents({("bindings", scope.key): item}, operation)
        return item

    def consumer(
        self,
        scope_key: str,
        operation: str,
        params: Document,
        authenticate: Callable[[Document], None],
    ) -> Document:
        """Authorize the actual socket peer and settle exactly one request."""
        row = self.store.documents("bindings")[scope_key]
        if not row["active"] or any(
            params.get(k) != row[k] for k in ("registration", "role", "generation")
        ):
            raise PermissionError
        authenticate(row)
        if operation == "status":
            return self._status(_Generation.model_validate(params), row)
        if operation == "provider":
            req = _ProviderRequest.model_validate(params)
            grant = ResourceLimit.model_validate(row["limits"][req.purpose])
            return self._provider(grant.kind).request(row, grant, req.request)
        if operation not in ("claim", "release", "lookup"):
            raise PermissionError
        key = (
            _Claim.model_validate(params)
            if operation == "claim"
            else _Key.model_validate(params)
        )
        existing = self.store.document("claims", key.request_key)
        if not existing and not isinstance(key, _Claim):
            raise KeyError
        if existing:
            if isinstance(key, _Claim):
                _require(
                    existing["digest"]
                    == fingerprint(key.model_dump(exclude={"generation"}))
                )
            if operation == "release" and existing["state"] == "granted":
                _require(existing["generation"] == key.generation)
                existing.update(state="released", evidence="consumer-quiescent")
                self.store.put_documents(
                    {("claims", key.request_key): existing},
                    "slot_returned",
                    lease_id=existing["lease_id"],
                )
            return _visible(existing)
        assert isinstance(key, _Claim)
        limit = row["limits"].get(key.purpose)
        now = time.time()
        if (
            not limit
            or limit["kind"] != "slot"
            or key.quantity > limit["quantity"]
            or not 0 < key.deadline - now <= limit["max_seconds"]
        ):
            raise PermissionError
        granted = self._available(key, limit) >= key.quantity
        record: dict[str, Any] = {
            **key.model_dump(),
            "scope": key.key,
            "pool": limit["pool"],
            "digest": fingerprint(key.model_dump(exclude={"generation"})),
            "state": "granted" if granted else "busy",
            "lease_id": key.request_key if granted else None,
        }
        self.store.put_documents(
            {("claims", key.request_key): record},
            "slot_decision",
            lease_id=record["lease_id"],
            state=record["state"],
        )
        return _visible(record)
