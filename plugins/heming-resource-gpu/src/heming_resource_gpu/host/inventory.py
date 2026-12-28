"""Physical GPU ownership, independent of registrations and workload queues."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from heming.mgr.state import StateError
from heming.mgr.storage import StorageError

from ..admission import Admission, AdmissionPolicy
from ..models import GpuDeviceRecord
from ..telemetry import FakeGPUProvider, TelemetryError
from .contracts import (
    Allocation,
    Attachment,
    Device,
    Document,
    Generation,
    Identifier,
    PoolAdd,
    PoolRelease,
    PoolRequest,
    Registration,
    fingerprint,
    parse_contract,
)

if TYPE_CHECKING:
    from .authority import Authority
    from .scheduler import Pool

type Changes = dict[tuple[str, str], Document]
_UNCERTAIN = (ValueError, OSError, RuntimeError, subprocess.SubprocessError)


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Claim(_Record):
    """One indivisible external reservation, including inherited groups."""

    key: Identifier
    uuids: list[Device] = Field(min_length=1)


class Binding(_Record):
    """Reference to the exclusive run assignment, independent of attachment."""

    registration: Identifier
    allocation_id: Identifier
    allocation_generation: Generation


class Member(_Record):
    """Durable UUID generation with the last physical handoff checkpoint."""

    uuid: Device
    generation: Generation
    claim: Claim
    state: Literal["adding", "managed", "releasing", "released", "uncertain"]
    pending: Identifier | None = None
    binding: Binding | None = None
    previous: Binding | None = None
    checkpoint: Document = Field(default_factory=dict)

    @property
    def scope(self) -> str:
        """Return an internal monitor key outside the registration namespace."""
        return "@" + self.uuid

    def monitor(self) -> Document:
        """Describe an unassigned device without registering a run or lease."""
        return {
            "allocated": True,
            "unbound": True,
            "generation": 0,
            "allocation": {"version": "v1", "uuids": [self.uuid]},
            "allocation_id": fingerprint([self.uuid, self.generation]),
            "allocation_generation": self.generation,
            "member_generations": {self.uuid: self.generation},
        }


def _updates(members: dict[str, Member]) -> Changes:
    return {("members", u): m.model_dump() for u, m in members.items()}


class Inventory:
    """Journal exact-set operations before touching an external reservation.

    Parameters
    ----------
    host
        Single writer of the authority ledger. Its lock protects transitions.
        Pending records exclude competing callers across unlocked helper I/O.
    """

    def __init__(self, host: Authority, *, existing: bool) -> None:
        self.host = host
        self.store = host.store
        self.busy: set[str] = set()
        self.unverified: set[str] = set()
        self.active: set[str] = set()
        version = self.store.documents("installation").get("pool")
        if version is None:
            if existing:
                self._backup(host.root)
            self._upgrade()
        elif version != {"version": 1}:
            raise StorageError("unsupported host pool ledger")
        self.members = {
            u: Member.model_validate(row)
            for u, row in self.store.documents("members").items()
        }
        self._validate()
        self._passive: dict[str, tuple[GpuDeviceRecord, Admission]] = {}
        self._observations = threading.Lock()
        self._stop = threading.Event()

    def stop(self) -> None:
        """Invalidate passive reads, including a late driver completion."""
        self._stop.set()

    def _observe(self) -> None:
        # This reader never acquires a lease, runs a probe or changes a signal.
        # Managed UUIDs use their owning pool's attributed observations.
        provider = self.host.provider
        policy = AdmissionPolicy.from_host(self.host.gpu_policy)
        while not self._stop.is_set():
            try:
                since = time.monotonic()
                samples = (
                    provider.observe_inventory()
                    if isinstance(provider, FakeGPUProvider)
                    else provider.probe_all()
                )
            except (OSError, TelemetryError):
                samples = {}
            if self._stop.is_set():
                break
            with self._observations:
                for uuid, sample in samples.items():
                    gpu, a = self._passive.setdefault(
                        uuid, (GpuDeviceRecord(uuid, sample.index), Admission(policy))
                    )
                    gpu.index = sample.index
                    a.observe(gpu, sample, since, time.monotonic(), None)
                for uuid, (_, a) in self._passive.items():
                    if uuid not in samples:
                        a.fault = "telemetry_unavailable"
            self._stop.wait(policy.health.scan_interval_seconds)

    def _unmanaged(self, managed: Document) -> Document:
        with self._observations:
            rows: Document = {}
            now = time.monotonic()
            for uuid, (gpu, a) in self._passive.items():
                if uuid not in managed:
                    color, cause = a.classify(gpu, now)
                    rows[uuid] = {
                        "index": gpu.index,
                        "health": color,
                        "health_reason": cause,
                        "sample_age_s": now - a.observed
                        if a.observed is not None
                        else None,
                        "managed": False,
                        "bookable": False,
                    }
            return rows

    @staticmethod
    def _backup(root: Path) -> None:
        # The SQL writer lock is already held. No pools or monitors have opened.
        backup = root / "before-host-pool"
        if backup.exists() or backup.is_symlink():
            if (
                backup.is_symlink()
                or not (backup / "complete").is_file()
                or not (backup / "manager-state/binding.json").is_file()
                or not (backup / "manager-state/manager.sqlite3").is_file()
            ):
                raise StorageError("incomplete host ledger backup")
            return
        backup.mkdir(mode=0o700)
        for name in ("manager-state", "pools", "resource-events.jsonl", "initialized"):
            source = root / name
            if source.is_dir():
                shutil.copytree(source, backup / name, symlinks=True)
            elif source.is_file():
                shutil.copy2(source, backup / name)
        (backup / "complete").touch(mode=0o600)

    @staticmethod
    def _legacy_registration(
        name: str, row: Document, records: dict[str, Document]
    ) -> None:
        registration = parse_contract(Registration, row["registration"])
        if (
            type(row.get("generation")) is not int
            or row["generation"] < 0
            or type(row.get("allocated", False)) is not bool
            or row.get("attachment") is not None
            and parse_contract(Attachment, row["attachment"]).generation
            != row["generation"]
        ):
            raise StorageError("invalid legacy registration")
        if row.get("pending") is not None and (
            not isinstance(row["pending"], str)
            or not re.fullmatch("[0-9a-f]{64}", row["pending"])
            or row.get("attachment")
            or row.get("qualification_parent")
            or row.get("active_qualification")
        ):
            raise StorageError("invalid legacy reservation intent")
        if row.get("active_qualification") and (
            not row.get("allocated")
            or row.get("generation")
            or row.get("qualification_parent")
        ):
            raise StorageError("invalid legacy qualification owner")
        if not (row.get("allocated") or row.get("pending")):
            return
        if parent := row.get("qualification_parent"):
            if (
                not name.startswith("canary-")
                or registration.run_id != name
                or row.get("qualification_closed")
                or records.get(parent, {}).get("active_qualification") != name
            ):
                raise StorageError("orphan qualification")
            return
        alloc = parse_contract(Allocation, row["allocation"])
        if (
            alloc.visible() != row["visible"]
            or registration.allocation_digest
            and registration.allocation_digest != fingerprint(alloc.model_dump())
            or registration.eligible_uuids is not None
            and registration.eligible_uuids != list(alloc.placement().reserved)
        ):
            raise StorageError("invalid legacy GPU allocation")

    def _upgrade(self) -> None:
        if self.store.documents("members") or self.store.documents("pool_operations"):
            raise StorageError("missing host inventory version")
        records = self.host.records()
        receipts = [op["result"] for op in self.store.documents("operations").values()]
        changes: Changes = {("installation", "pool"): {"version": 1}}
        selected: dict[str, Member] = {}
        keys: set[str] = set()
        for name, row in records.items():
            self._legacy_registration(name, row, records)
            if row.get("qualification_parent"):
                continue
            if not (row.get("allocated") or row.get("pending")):
                continue
            alloc = parse_contract(Allocation, row["allocation"])
            claim = Claim(key=row["allocation_id"], uuids=alloc.uuids)
            ref = Binding(
                registration=name,
                allocation_id=claim.key,
                allocation_generation=row["allocation_generation"],
            )
            if claim.key in keys or set(selected).intersection(alloc.uuids):
                raise StorageError("ambiguous legacy GPU ownership")
            keys.add(claim.key)
            # The previous host committed the acquisition receipt and registration
            # atomically. A pending acquisition has no such receipt yet.
            if (
                row.get("allocated")
                and not row.get("pending")
                and not any(
                    receipt.get("registration") == name
                    and receipt.get("allocated") is True
                    and receipt.get("contract_digest")
                    == fingerprint(row["registration"])
                    and all(
                        receipt.get(k) == row[k]
                        for k in (
                            "allocation_id",
                            "allocation_generation",
                            "allocation",
                            "visible",
                        )
                    )
                    for receipt in receipts
                )
            ):
                raise StorageError("missing legacy GPU ownership receipt")
            # An old, unacknowledged acquisition or release cannot be guessed
            # from the card's presence. Preserve its original intent and scope.
            state: Literal["uncertain", "managed"] = (
                "uncertain" if row.get("pending") else "managed"
            )
            for u in alloc.uuids:
                # Exclusive hosts have no external group to surrender together.
                # Retain the old allocation ID on the binding in both cases.
                physical = (
                    claim
                    if self.host.reservation or row.get("pending")
                    else Claim(key=fingerprint([claim.key, u]), uuids=[u])
                )
                selected[u] = Member(
                    uuid=u,
                    generation=ref.allocation_generation,
                    claim=physical,
                    state=state,
                    binding=ref if row.get("allocated") else None,
                    pending=row.get("pending"),
                )
            row["legacy_binding"] = state == "managed"
            row["member_generations"] = {u: selected[u].generation for u in alloc.uuids}
            changes["registrations", name] = row
            if scope := row.get("active_qualification"):
                child = records.get(scope, {})
                if (
                    not child.get("allocated")
                    or child.get("qualification_parent") != name
                    or any(
                        child.get(k) != row[k]
                        for k in (
                            "allocation_id",
                            "allocation_generation",
                            "allocation",
                            "visible",
                        )
                    )
                ):
                    raise StorageError("invalid legacy qualification")
                changes["registrations", scope] = {
                    **child,
                    "legacy_binding": True,
                    "member_generations": row["member_generations"],
                }
        self.store.put_documents(
            {**changes, **_updates(selected)}, "host_inventory_initialized"
        )

    def _validate(self) -> None:
        records = self.host.records()
        for u, m in self.members.items():
            if (
                m.uuid != u
                or u not in m.claim.uuids
                or (
                    m.state != "released"
                    and any(
                        peer not in self.members
                        or self.members[peer].claim != m.claim
                        or self.members[peer].state != m.state
                        for peer in m.claim.uuids
                    )
                )
            ):
                raise StorageError("inconsistent external GPU claim")
            if m.binding:
                row = records[m.binding.registration]
                if (
                    not row.get("allocated")
                    or row.get("member_generations", {}).get(u) != m.generation
                    or row["allocation_id"] != m.binding.allocation_id
                    or row["allocation_generation"] != m.binding.allocation_generation
                ):
                    raise StorageError("inconsistent host GPU binding")
        for name, row in records.items():
            if row.get("allocated"):
                owner = row.get("qualification_parent", name)
                for u in row["allocation"]["uuids"]:
                    member = self.members[u]
                    if (
                        member.binding is None
                        or member.binding.registration != owner
                        or member.binding.allocation_id != row["allocation_id"]
                        or row["member_generations"][u] != member.generation
                    ):
                        raise StorageError("missing host membership")

    def _effect(self, action: str, claim: Claim) -> None:
        if self.host.reservation:
            self.host.reservation(action, claim.key, claim.uuids.copy())

    def verify(self, selected: dict[str, int]) -> None:
        """Check each external owner once using its complete original group."""
        claims: dict[str, Claim] = {}
        for u, generation in selected.items():
            m = self.members.get(u)
            if not m or m.state != "managed" or m.generation != generation:
                raise StateError(409, "stale_membership")
            claims[m.claim.key] = m.claim
        for claim in claims.values():
            try:
                self._effect("verify", claim)
            except _UNCERTAIN:
                self.unverified.update(claim.uuids)
                raise StateError(409, "reservation_unverified") from None
            self.unverified.difference_update(claim.uuids)

    def restore(self) -> None:
        """Verify claims before starting any monitor or opening a run socket."""
        seen: set[str] = set()
        for m in self.members.values():
            if m.state == "managed" and m.claim.key not in seen:
                seen.add(m.claim.key)
                try:
                    self.verify({m.uuid: m.generation})
                except StateError:
                    self.unverified.update(m.claim.uuids)
        for name, r in self.host.records().items():
            if (
                r.get("allocated")
                and not r.get("pending")
                and not r.get("active_qualification")
                and not self.unverified.intersection(r["member_generations"])
            ):
                self.host.pool(name, r)
        self.monitor_free()
        threading.Thread(
            target=self._observe, name="host-inventory", daemon=True
        ).start()

    def monitor_free(self) -> None:
        """Activate committed, verified members between assignments."""
        for u, m in self.members.items():
            if (
                m.state == "managed"
                and not m.binding
                and u not in self.unverified
                and u not in self.busy
                and m.scope not in self.host.pools
            ):
                self.host.pool(m.scope, m.monitor())

    def status(self) -> Document:
        """Report host ownership, current assignment and live eligibility separately."""
        with self.host.lock:
            if self.host.draining:
                raise StateError(503, "host_draining")
            pools = tuple(self.host.pools.values())
        devices: dict[tuple[Pool, str], Document] = {}
        for pool in pools:
            with self.host.lock:
                if self.host.pools.get(pool.name) is not pool or self.busy.intersection(
                    pool.member_generations
                ):
                    continue
                pool.enter()
            try:
                for device in pool.state.get_status()["gpus"]:
                    devices[pool, device["uuid"]] = device
            finally:
                pool.leave()
        # A transfer can replace a pool during collection. Only publish
        # observations belonging to the exact pool that still owns each UUID.
        with self.host.lock:
            if self.host.draining:
                raise StateError(503, "host_draining")
            return self._status(devices)

    def _status(self, devices: dict[tuple[Pool, str], Document]) -> Document:
        rows: Document = {}
        records = self.host.records()
        for u, m in self.members.items():
            if m.state == "released":
                continue
            name = m.binding.registration if m.binding else m.scope
            active = records.get(name, {}).get("active_qualification") or name
            pool = self.host.pools.get(active)
            device: Document = devices.get((pool, u), {}) if pool else {}
            rows[u] = {
                **m.model_dump(exclude={"checkpoint"}),
                "authority": "unverified"
                if u in self.unverified
                else "verified"
                if m.state == "managed"
                else m.state,
                "qualification": active if active != name else None,
                "transition": u in self.busy,
                "workload": "booked"
                if device.get("lease_id")
                else "unresolved"
                if not device
                else "released"
                if m.previous and not m.binding
                else "no_active_lease",
                "lease_id": device.get("lease_id"),
                "binding_retained": m.binding is not None,
                "membership_retained": m.state == "managed",
                "fences": device.get("fences", m.checkpoint.get("fences", {})),
                "admission": device.get("admission"),
            }
        return {
            "members": rows,
            "unmanaged": self._unmanaged(rows),
            **self.host._gpu_settings(),
            "legacy_pending": {
                name: {
                    "operation": "release" if r.get("allocated") else "acquire",
                    "digest": r["pending"],
                    "claim": r["allocation_id"],
                    "member_generations": r["member_generations"],
                }
                for name, r in records.items()
                if r.get("pending")
            },
            "pending": {
                k: v
                for k, v in self.store.documents("pool_operations").items()
                if v["stage"] == "pending"
            },
        }

    def _journal(
        self, operation: Document, members: dict[str, Member], event: str
    ) -> None:
        self.store.put_documents(
            {
                **_updates(members),
                ("pool_operations", operation["request_id"]): operation,
            },
            event,
            request_id=operation["request_id"],
            operator_uid=operation["operator_uid"],
            member_generations=operation["member_generations"],
            force=operation["force"],
            idle_check=operation["idle_check"],
        )
        self.members.update(members)

    def commit_binding(
        self,
        changes: Changes,
        name: str,
        row: Document,
        checkpoints: dict[str, Document],
        event: str,
    ) -> None:
        """Commit a binding and physical checkpoints with its replay receipt."""
        ref = Binding(
            registration=name,
            allocation_id=row["allocation_id"],
            allocation_generation=row["allocation_generation"],
        )
        changed: dict[str, Member] = {}
        for u, checkpoint in checkpoints.items():
            m = self.members[u]
            changed[u] = m.model_copy(
                update={
                    "binding": ref if row["allocated"] else None,
                    "previous": m.previous if row["allocated"] else ref,
                    "checkpoint": checkpoint,
                }
            )
        self.store.put_documents(
            {**changes, **_updates(changed)}, event, registration=name
        )
        self.members.update(changed)

    def _prepare(
        self, req: PoolRequest, digest: str
    ) -> tuple[Document, dict[str, Member]]:
        op: Document = {
            "request_id": req.request_id,
            "operation": req.operation,
            "digest": digest,
            "operator_uid": os.geteuid(),
            "acknowledged": [],
            "stage": "pending",
            "idle_check": "not_applicable",
            "force": False,
        }
        selected: dict[str, Member] = {}
        if req.operation == "add":
            add = PoolAdd.model_validate(req.payload)
            devices = self.host.provider.discover_gpus()
            for u in add.uuids:
                if (
                    sum(uuid == u for _, uuid in devices) != 1
                    or u in self.host.excluded
                ):
                    raise StateError(409, "physical_uuid_unavailable")
                old = self.members.get(u)
                if old and old.state != "released":
                    raise StateError(409, "membership_conflict")
                selected[u] = Member(
                    uuid=u,
                    generation=old.generation + 1 if old else 1,
                    claim=Claim(key=uuid4().hex, uuids=[u]),
                    state="adding",
                    checkpoint=old.checkpoint if old else {},
                    pending=req.request_id,
                )
        else:
            release = PoolRelease.model_validate(req.payload)
            op.update(force=release.force, idle_check="pending")
            for u, generation in release.member_generations.items():
                m = self.members.get(u)
                if not m or m.state != "managed" or m.generation != generation:
                    raise StateError(409, "stale_membership")
                if m.binding:
                    raise StateError(409, "member_bound")
                if not set(m.claim.uuids) <= release.member_generations.keys():
                    raise StateError(409, "claim_group_required")
                selected[u] = m
        op["member_generations"] = {u: m.generation for u, m in selected.items()}
        op["claims"] = {m.claim.key: m.claim.uuids for m in selected.values()}
        return op, selected

    def execute(self, req: PoolRequest) -> Document:
        """Reconcile a stable request using per-claim acknowledgements."""
        if req.operation == "status":
            return self.status()
        with self.host.lock:
            if self.host.draining:
                raise StateError(503, "host_draining")
            digest = fingerprint(req.model_dump())
            op = self.store.documents("pool_operations").get(req.request_id)
            fresh = op is None
            if op:
                if digest != op["digest"]:
                    raise ValueError("conflicting pool request")
                if op["stage"] == "done":
                    return dict(op["result"])
                if op["stage"] == "refused":
                    raise StateError(409, op["reason"])
                selected = {u: self.members[u] for u in op["member_generations"]}
                if any(
                    m.pending != req.request_id
                    or m.generation != op["member_generations"][u]
                    for u, m in selected.items()
                ):
                    raise StorageError("stale pool intent")
            else:
                op, selected = self._prepare(req, digest)
            if self.busy.intersection(selected) or req.request_id in self.active:
                raise StateError(409, "transfer_pending")
            self.busy.update(selected)
            self.active.add(req.request_id)
        try:
            if req.operation == "release" and op["idle_check"] == "pending":
                self._retire(op, selected)
            elif req.operation == "add" and fresh:
                with self.host.lock:
                    self._journal(op, selected, "member_acquire_intent")
            return self._complete(op, selected)
        finally:
            with self.host.lock:
                self.busy.difference_update(selected)
                self.active.discard(req.request_id)
                if not self.host.draining:
                    self.monitor_free()

    def _retire(self, op: Document, selected: dict[str, Member]) -> None:
        with ExitStack() as stack:
            try:
                self.verify(op["member_generations"])
                with self.host.lock:
                    pools = []
                    for u in sorted(selected):
                        m = selected[u]
                        pool = self.host.pools.get(m.scope)
                        if pool is None or u in self.unverified:
                            raise StateError(409, "reservation_unverified")
                        self.host.check_transfer(pool)
                        pools.append((u, pool))
                for u, pool in pools:
                    stack.enter_context(pool.handoff(force=op["force"]))
                    pool.verify_drained()
                    if not op["force"] and pool._scheduler_idle(u) is not True:
                        raise StateError(409, "idle_unverified")
                self.verify(op["member_generations"])
                with self.host.lock:
                    op["idle_check"] = (
                        "skipped_by_operator" if op["force"] else "verified"
                    )
                    self._journal(
                        op,
                        {
                            u: m.model_copy(
                                update={
                                    "state": "releasing",
                                    "checkpoint": self.host.pools[
                                        m.scope
                                    ].state.physical_checkpoint()[u],
                                    "pending": op["request_id"],
                                }
                            )
                            for u, m in selected.items()
                        },
                        "member_release_intent",
                    )
                    for u, pool in pools:
                        self.host.pools.pop(selected[u].scope).close(retire=False)
            except StateError as exc:
                with self.host.lock:
                    op.update(stage="refused", reason=exc.error_code)
                    self._journal(op, {}, "member_release_refused")
                raise

    def _complete(self, op: Document, selected: dict[str, Member]) -> Document:
        adding = op["operation"] == "add"
        try:
            for key, uuids in op["claims"].items():
                claim = Claim(key=key, uuids=uuids)
                if key not in op["acknowledged"]:
                    self._effect("acquire" if adding else "release", claim)
                    op["acknowledged"].append(key)
                    with self.host.lock:
                        self._journal(op, {}, "member_claim_acknowledged")
                if adding:
                    self._effect("verify", claim)
        except _UNCERTAIN:
            raise StateError(503, "reservation_pending") from None
        with self.host.lock:
            changed = {
                u: self.members[u].model_copy(
                    update={
                        "state": "managed" if adding else "released",
                        "pending": None,
                    }
                )
                for u in selected
            }
            result = {
                **op,
                "stage": "done",
                "members": {
                    u: m.model_dump(exclude={"checkpoint"}) for u, m in changed.items()
                },
            }
            op.update(stage="done", result=result)
            self._journal(op, changed, "member_added" if adding else "member_released")
            return result
