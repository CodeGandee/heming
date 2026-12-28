"""Transfer exclusive use of an existing reservation to a disposable run."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .contracts import (
    Allocation,
    Document,
    Registration,
    Request,
    fingerprint,
    parse_contract,
)
from .profiles import ExecutionProfile

if TYPE_CHECKING:
    from .authority import Authority
    from .scheduler import Pool


def _compatible(original: Registration, probe: Registration) -> bool:
    if (
        any(
            getattr(original, key) != getattr(probe, key)
            for key in ("fleet_id", "worker_uid", "service_uid", "image")
        )
        or original.profiles.keys() != probe.profiles.keys()
    ):
        return False
    for name in original.profiles:
        baseline, candidate = (
            ExecutionProfile.from_dict(item.profiles[name]).to_dict()
            for item in (original, probe)
        )
        # Rebind the run-specific private record. No other execution policy,
        # including the operator's clock helper, may change.
        if (
            baseline.pop("private_bindings").keys()
            != candidate.pop("private_bindings").keys()
            or baseline != candidate
        ):
            return False
    return True


def _verify_success(pool: Pool, scope: str) -> None:
    grants = [
        pool.state.get_lease(key, caller_id="operator", from_admin=True)
        for key in pool.store.documents("claims")
        if key.startswith("worker-")
    ]
    if not any(
        g["holder"] == "canary-01"
        and g["role"] == "agent"
        and g["status"] == "released"
        and g["quality"] == "good"
        for g in grants
    ):
        raise ValueError("Missing released worker lease")
    jobs = pool.jobs.receipts(scope)
    if sorted(job["purpose"] for job in jobs) != [
        "admin-test",
        "interface-test",
    ] or any(
        job["status"] != "complete"
        or job["generation"] != 1
        or not job["clock_restored"]
        or not job["clock_compliant"]
        or job["cleanup_uncertain"]
        or job["allocation_generation"] != pool.generation
        or job["allocation_id"] != pool.allocation
        for job in jobs
    ):
        raise ValueError("Missing clean execution receipts")


def transition(
    authority: Authority,
    req: Request,
    entries: dict[str, Document],
    key: str,
    digest: str,
) -> Document:
    """Commit both ledgers and the replay key in one serialized transition.

    The owning registration keeps the external reservation throughout the
    handoff. Only one scheduler may be open for the physical devices.
    """
    parent = entries[req.registration]
    payload = req.payload
    scope = payload["scope"]
    probe = entries[scope]
    opening = req.operation == "qualification.open"
    fields = {"scope", "allocation_id", "allocation_generation"}
    if not opening:
        fields.update({"generation", "passed", "report_sha256"})
    if (
        set(payload) != fields
        or parent.get("qualification_parent")
        or parent["generation"] != 0
        or parent.get("attachment")
        or not parent.get("allocated")
        or parent.get("pending")
        or type(payload["allocation_generation"]) is not int
        or any(
            parent[k] != payload[k] for k in ("allocation_id", "allocation_generation")
        )
        or not scope.startswith("canary-")
        or scope == req.registration
        or probe.get("attachment")
        or probe.get("pending")
        or probe.get("qualification_closed")
    ):
        raise ValueError("Stale qualification identity")
    if opening:
        registration = parse_contract(Registration, probe["registration"])
        original = parse_contract(Registration, parent["registration"])
        if original.schedule_revision is not None:
            allocation = parse_contract(Allocation, parent["allocation"])
            if (
                registration.allocation_digest != fingerprint(allocation.model_dump())
                or registration.schedule_revision
                != allocation.qualification_revision(scope, original)
                or registration.execution_timeout_seconds
                != original.execution_timeout_seconds
                or registration.eligible_uuids != original.eligible_uuids
                or registration.expected_hardware != original.expected_hardware
            ):
                raise ValueError("Incompatible qualification schedule")
        if (
            parent.get("active_qualification")
            or probe.get("allocation_id")
            or probe["generation"]
            or registration.run_id != scope
            or not _compatible(original, registration)
        ):
            raise ValueError("Incompatible qualification registration")
        previous, record = req.registration, parent
    else:
        if (
            parent.get("active_qualification") != scope
            or probe.get("qualification_parent") != req.registration
            or not probe.get("allocated")
            or type(payload["generation"]) is not int
            or probe["generation"] != payload["generation"]
            or type(payload["passed"]) is not bool
            or not re.fullmatch(r"[0-9a-f]{64}", payload["report_sha256"])
        ):
            raise ValueError("Stale qualification closure")
        previous, record = scope, probe
    authority._reserve("verify", parent)
    pool = authority.pool(previous, record)
    authority.check_transfer(pool)
    with pool.handoff():
        pool.verify_drained()
        if not opening and payload["passed"]:
            _verify_success(pool, scope)
        for uuid in parent["allocation"]["uuids"]:
            if pool._scheduler_idle(uuid) is not True:
                raise ValueError("Cannot prove clean qualification handoff")
        checkpoints = pool.state.physical_checkpoint()
        authority.pools.pop(previous).close()
    if opening:
        parent.update(active_qualification=scope, last_qualification=None)
        probe.update(
            qualification_parent=req.registration,
            **{
                k: parent[k]
                for k in (
                    "allocation_id",
                    "allocation_generation",
                    "member_generations",
                    "allocation",
                    "visible",
                    "allocated",
                )
            },
        )
    else:
        parent.update(
            active_qualification=None, last_qualification={**payload, "closed": True}
        )
        probe.update(allocated=False, visible=[], qualification_closed=True)
    reply = authority._public(req.registration, parent)
    authority.inventory.commit_binding(
        {
            ("registrations", req.registration): parent,
            ("registrations", scope): probe,
            ("operations", key): {"digest": digest, "result": reply},
        },
        req.registration,
        parent,
        checkpoints,
        req.operation,
    )
    # Only the newly committed owner can start reservation signals.
    authority.pool(scope if opening else req.registration, probe if opening else parent)
    return reply
