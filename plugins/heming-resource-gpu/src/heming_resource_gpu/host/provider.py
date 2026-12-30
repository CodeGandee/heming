"""Role-scoped access to the existing scheduler, jobs and cleanup authority."""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from heming.host_resources import ResourceLimit
from heming.mgr.state import StateError

from ..models import RESERVED_SLOT_NAME
from ..telemetry import FakeGPUProvider
from . import delegation
from .authority import Authority, reservation_helper
from .contracts import (
    Allocation,
    Attachment,
    Document,
    Request,
    fingerprint,
    parse_contract,
)
from .gpu_policy import load_gpu_policy
from .scheduler import Pool
from .server import HostServer


class ProviderConfig(BaseModel):
    """Explicit operator choice of physical reservation authority."""

    model_config = ConfigDict(extra="forbid", strict=True)
    exclusive_host: bool = False
    reservation_helper: str | None = None
    helper_image: str | None = None
    gpu_policy: str | None = None
    workarounds: str | None = None
    simulate_gpus: int | None = Field(default=None, ge=0)

    def open(self, root: Path) -> HostServer:
        """Acquire the same writer, scheduler and job guards as dedicated serving."""
        if self.exclusive_host == bool(self.reservation_helper):
            raise ValueError("choose exactly one reservation authority")
        return HostServer(
            Authority(
                root,
                provider=FakeGPUProvider(self.simulate_gpus)
                if self.simulate_gpus is not None
                else None,
                gpu_policy=load_gpu_policy(
                    Path(self.gpu_policy) if self.gpu_policy else None
                ),
                reservation=reservation_helper(Path(self.reservation_helper))
                if self.reservation_helper
                else None,
                reservation_id=(self.reservation_helper or "exclusive")
                if self.simulate_gpus is None
                else f"simulation-{self.simulate_gpus}",
                helper_image=self.helper_image,
                workarounds=Path(self.workarounds) if self.workarounds else None,
            )
        )


class GpuHostProvider:
    """Adapt scoped role requests to one operator-bound physical allocation.

    Parameters
    ----------
    root
        Original persistent authority directory.
    settings
        Explicit provider startup settings without worker overrides.
    """

    kind = "gpu"
    durable_job_queue = True

    def __init__(self, root: Path, settings: Document) -> None:
        self.root = root
        self.config = ProviderConfig.model_validate(settings)
        self.server: HostServer | None = None

    def start(self) -> None:
        """Restore native operator endpoints, ownership, supervisor and jobs."""
        self.server = self.config.open(self.root)
        self.server.start()

    def close(self) -> None:
        """Close the physical writer retaining every binding and unresolved job."""
        if self.server:
            self.server.close()
            self.server = None

    @property
    def authority(self) -> Authority:
        """Expose the single authoritative ledger to the host adapter."""
        if self.server is None:
            raise RuntimeError("provider unavailable")
        return self.server.authority

    @contextmanager
    def _pool(
        self, registration: str, limit: ResourceLimit
    ) -> Iterator[tuple[Pool, Document, tuple[str, ...]]]:
        authority = self.authority
        with authority.lock:
            grant = limit.delegation
            owner = grant.owner if grant else registration
            record = authority.records()[owner]
            service_role = record["registration"].get("service_role")
            if grant:
                if (
                    not service_role
                    or limit.role != "agent"
                    or owner == registration
                    or grant.allocation_generation
                    != record.get("allocation_generation")
                    or len(set(grant.units)) != len(grant.units)
                ):
                    raise PermissionError
            elif service_role and limit.role != service_role:
                raise PermissionError
            if (
                record.get("allocation_id") != limit.pool
                or record.get("attachment")
                or record.get("qualification_parent")
                or owner in authority.transferring
                or not authority.scope(authority.pool(owner, record))
            ):
                raise PermissionError
            placement = parse_contract(Allocation, record["allocation"]).placement()
            units = placement.workers if limit.role == "agent" else placement.reserved
            if grant:
                if not set(grant.units) <= set(units):
                    raise PermissionError
                units = tuple(grant.units)
            if limit.quantity != len(units):
                raise PermissionError
            pool = authority.pool(owner, record)
            pool.enter()
        try:
            yield pool, record, units
        finally:
            pool.leave()

    def consumer_event(
        self, action: str, binding: Document, limit: ResourceLimit
    ) -> None:
        """Persist delegation independently of the agent container generation."""
        with (
            self.authority.lock,
            self._pool(binding["registration"], limit) as (pool, _, _),
        ):
            delegation.event(self.authority, pool, action, binding, limit)

    def available(self, registration: str, limit: ResourceLimit) -> int:
        """Count only role-eligible units from the physical scheduler."""
        with self._pool(registration, limit) as (pool, _, units):
            criterion = (
                "worker_eligible" if limit.role == "agent" else "reserved_eligible"
            )
            return sum(
                1
                for row in pool.state.get_status()["gpus"]
                if row["uuid"] in units
                and not row.get("lease_id")
                and not row.get("fences")
                and row["admission"][criterion]
            )

    def released(self, registration: str, limit: ResourceLimit) -> bool:
        """Require operator confirmation of native unbinding after job cleanup."""
        with self.authority.lock:
            if limit.delegation:
                return delegation.released(self.authority, registration, limit)
            record = self.authority.records()[registration]
            return bool(
                record.get("allocation_id") == limit.pool
                and not record.get("allocated")
                and not record.get("pending")
            )

    @staticmethod
    def _bind_job(
        pool: Pool, record: Document, req: Request, limit: ResourceLimit
    ) -> None:
        """Persist the role and purpose before handing a job to the watchdog."""
        data = req.payload
        owner = {"role": limit.role, "purpose": limit.purpose}
        if req.operation in {"job.open", "job.cancel_pending"}:
            pool.jobs.validate_open(
                req.registration,
                req.generation,
                record["registration"]["profiles"],
                data,
                cancelling=req.operation == "job.cancel_pending",
            )
            session = fingerprint([req.registration, data["job_id"], data["attempt"]])
            previous = pool.store.document("job_roles", session)
            if previous is None:
                if pool.jobs.lookup(req.registration, session) is not None:
                    raise PermissionError
                pool.store.put_documents(
                    {("job_roles", session): owner}, "job_owner", session_id=session
                )
                return
        else:
            session = data["session_id"]
            previous = pool.store.document("job_roles", session)
        if previous != owner:
            raise PermissionError

    @staticmethod
    def _visible(operation: str, result: Document, units: tuple[str, ...]) -> None:
        """Expose only the ordered worker pool and the facade's own leases."""
        if operation in {"resource.status", "resource.slots"}:
            result["slots"].pop(RESERVED_SLOT_NAME, None)
        if operation == "resource.status":
            rows = {row["uuid"]: row for row in result["gpus"]}
            result["gpus"] = [rows[u] for u in units]
            result["leases"] = [r for r in result["leases"] if r["role"] == "agent"]
        if operation == "resource.queue":
            result["queue"] = [r for r in result["queue"] if r["role"] == "agent"]

    def request(
        self, binding: Document, limit: ResourceLimit, request: Document
    ) -> Document:
        """Constrain service jobs and worker leases to their original native guards."""
        req = parse_contract(Request, request)
        if (
            req.registration != binding["registration"]
            or req.generation != binding["generation"]
            or limit.role != binding["role"]
            or "force" in req.payload
        ):
            raise PermissionError
        with self._pool(req.registration, limit) as (pool, record, units):
            if limit.delegation:
                req, uid = delegation.translate(
                    self.authority, pool, limit, req, binding
                )
                record = {
                    **record,
                    "consumer": req.registration,
                    "registration": {**record["registration"], "worker_uid": uid},
                }
            elif (
                record["registration"].get("service_role")
                and binding["service_uid"] != record["registration"]["service_uid"]
            ):
                raise PermissionError
            if limit.role == "agent":
                if req.operation not in {
                    "resource.status",
                    "resource.queue",
                    "resource.slots",
                    "resource.slot",
                    "resource.claim",
                    "resource.resolve",
                    "resource.lease",
                    "resource.release",
                    "resource.heartbeat",
                    "resource.contention",
                    "resource.withdraw",
                    "resource.cancel",
                    "resource.amend_window",
                }:
                    raise PermissionError
                if (
                    req.operation == "resource.slot"
                    and req.payload.get("name") == RESERVED_SLOT_NAME
                ):
                    raise PermissionError
                if req.operation == "resource.claim":
                    body = req.payload
                    if (
                        body["gpus"] > limit.quantity
                        or not 0
                        < body["authorized_until"] - time.time()
                        <= limit.max_seconds
                        or (body.get("ttl_s") or 0) > limit.max_seconds
                    ):
                        raise PermissionError
                    # A fresh generation may reconcile a prior grant but cannot
                    # create another one by replaying a previous claim ID.
                    key = fingerprint(
                        [req.registration, body["holder"], req.request_id]
                    )
                    claim = {
                        "generation": req.generation,
                        "purpose": limit.purpose,
                        "digest": fingerprint(body),
                    }
                    previous = pool.store.document("worker_requests", key)
                    if previous is None:
                        pool.store.put_documents(
                            {("worker_requests", key): claim},
                            "worker_intent",
                            request_key=key,
                        )
                    elif previous != claim:
                        raise PermissionError
                identity = binding["identity"]
                attachment = Attachment(
                    version="v1",
                    container_id=binding["container_id"],
                    generation=req.generation,
                    init_pid=identity["init"],
                    start_ticks=identity["start"],
                    boot_id=identity["boot"],
                    started_at=identity["started_at"],
                    namespace="docker:" + binding["container_id"],
                    cgroup=identity["group"],
                )
                record = {**record, "attachment": attachment.model_dump()}
            else:
                if req.operation not in {
                    "job.open",
                    "job.cancel_pending",
                    "job.cancel",
                    "job.complete",
                    "job.poll",
                    "job.phase",
                    "job.cleanup",
                    "job.inspect",
                }:
                    raise PermissionError
                if req.operation in {"job.open", "job.cancel_pending"} and (
                    req.payload["purpose"] != limit.purpose
                    or not 0 < req.payload["timeout_s"] <= limit.max_seconds
                    or req.payload.get("wait_s")
                    or req.payload.get("queue_deadline", 0)
                    > time.time() + limit.max_seconds
                ):
                    raise PermissionError
                self._bind_job(pool, record, req, limit)
            try:
                if req.operation in {"resource.claim", "job.open"}:
                    self.authority.workarounds.notify(pool, "lease_request")
                result = pool.handle(
                    req,
                    record,
                    admin=False,
                    defer_open=req.operation == "job.open"
                    and "queue_deadline" in req.payload,
                )
                if limit.role == "agent":
                    self._visible(req.operation, result, units)
                    if limit.delegation:
                        result = delegation.visible(pool, req, result, limit.delegation)
                return {"result": result}
            except StateError as exc:
                return {"error": exc.error_code, "status": exc.status_code}
