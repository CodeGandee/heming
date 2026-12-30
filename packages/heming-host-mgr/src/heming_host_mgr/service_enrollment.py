"""Reconcile one fleet's participation with an independently operated service."""

from __future__ import annotations

import json
import time
from pathlib import Path

from heming.plugins import TaskRuntimeSpec
from heming.service_protocol import Enrollment
from heming.task_client import _put

from . import containers as c
from .host_target import ServiceSelection
from .role_plan import ENTRY_PATH, TASK_PATH
from .service_access import control, enroll
from .service_plan import ServicePlan, load, locked
from .support_inputs import Object, checked_path, digest, require


def _check(selection: ServiceSelection, task: TaskRuntimeSpec) -> ServicePlan:
    service = load(checked_path(selection.state_dir))
    require(
        task.external
        and task.external.reference == selection.reference
        and task.external.declaration == service.declaration
        and service.name == selection.registration
        and service.summary()["plan"] == selection.plan_digest,
        "incompatible independent service",
    )
    return service


def pin(
    selection: ServiceSelection,
    task: TaskRuntimeSpec,
    name: str,
    revision: str,
    members: list[str],
) -> Object:
    """Bind an exact operator-approved service without contacting it."""
    service = _check(selection, task)
    require(
        selection.expires > time.time()
        and service.name != name
        and members
        and len(members) == len(set(members)),
        "invalid enrollment",
    )
    return {
        **selection.model_dump(),
        "version": "enrolled-v1",
        "entry": str(service.entry),
        "run": name,
        "revision": revision,
        "members": sorted(members),
        "id": "org-" + c.fingerprint([name, service.name])[:40],
    }


def _selection(data: Object) -> ServiceSelection:
    return ServiceSelection.model_validate(
        {k: v for k, v in data.items() if k in ServiceSelection.model_fields}
    )


def validate_pin(
    data: Object, task: TaskRuntimeSpec, revision: str, mounts: Object
) -> None:
    """Validate an existing selection even when expiration limits it to cleanup."""
    selection = _selection(data)
    require(
        data["version"] == "enrolled-v1"
        and data["revision"] == revision
        and data["id"]
        == "org-" + c.fingerprint([data["run"], selection.registration])[:40]
        and all(set(o.targets) <= set(data["members"]) for o in task.operations)
        and tuple(mounts[ENTRY_PATH]) == (str(checked_path(data["entry"])), True)
        and mounts[TASK_PATH][1],
        "changed enrollment",
    )
    for dest, (source, _) in mounts.items():
        if dest != ENTRY_PATH:
            path = Path(source)
            require(
                not path.is_relative_to(selection.state_dir)
                and not Path(selection.state_dir).is_relative_to(path),
                "service state exposed",
            )


def project(
    data: Object,
    task: TaskRuntimeSpec,
    registration: str,
    uid: int,
    generation: int,
    directory: Path,
) -> None:
    """Prepare one generation of permissions, initially without a live wave."""
    require(registration == data["run"], "foreign organization")
    root = checked_path(data["state_dir"])
    with locked(root):
        service = _check(_selection(data), task)
        require(
            str(service.entry) == data["entry"] and control(root, "status")["ready"],
            "unavailable service",
        )
        grant = Enrollment(
            id=data["id"],
            kind="organization",
            subject=registration,
            uid=uid,
            expires=data["expires"],
            grants={
                op.name: op.targets for op in task.operations if op.service != "host"
            },
            revision=data["revision"],
            roster=c.fingerprint(data["members"]),
            generation=generation,
            allowance=data["allowance"],
        )
        client = enroll(service, grant, rotate=True)
        client["socket"] = ENTRY_PATH + "/p.sock"
        _put(directory / "participant.json", json.dumps(client).encode(), uid)


def window(
    data: Object, generation: int, state: Object, dispatch: Object, watch: Object
) -> Object:
    """Only a fully acknowledged live wave may renew organization authority."""
    root = Path(data["state_dir"])
    now = time.time()
    proof = {
        "id": data["id"],
        "generation": generation,
        "roster": c.fingerprint(data["members"]),
        "revision": data["revision"],
        "epoch": state["epoch"],
    }
    require(
        state["generation"] == generation
        and sorted(state["prompts"]) == data["members"]
        and state["scope"]["registration_id"] == data["run"],
        "foreign wave",
    )
    if (
        state["held"]
        or state["closed"]
        or state.get("drain")
        or state["deadline"] <= now
    ):
        return control(root, "suspend", **proof)
    require(
        state["opened"]
        and not dispatch["pending"]
        and dispatch["accepted"] == dispatch["requested"] == len(data["members"])
        and dispatch["deadline"] == state["deadline"]
        and watch["healthy"]
        and watch["armed"]
        and watch["authoring"]
        and watch["generation"] == generation
        and watch["cohort"] == state["job_id"]
        and watch["cutoff"] == state["deadline"]
        and watch["registration"] == data["run"],
        "incomplete supervision",
    )
    freshness = load(root).target.policy.freshness_seconds
    return control(
        root,
        "window",
        **proof,
        wave=state["job_id"],
        cutoff=state["deadline"],
        until=min(now + freshness, state["deadline"]),
    )


def detach(data: Object) -> Object:
    """Withdraw the run grant while keeping service-owned effects intact."""
    root = Path(data["state_dir"])
    with locked(root):
        service = load(root)
        require(
            service.name == data["registration"]
            and service.summary()["plan"] == data["plan_digest"],
            "changed service",
        )
        receipt = checked_path(root / "receipt.json")
        current = json.loads(receipt.read_bytes())
        if current.get("revoked"):
            require(
                current.get("evidence") == digest(root / "evidence.json"),
                "missing settlement",
            )
            return {
                "revoked": True,
                "service_evidence": current["evidence"],
                "id": data["id"],
            }
        result = control(root, "revoke", id=data["id"])
        require(result["revoked"], "revocation pending")
        return result


def synchronize(dep: object, *, only_hold: bool = False) -> float:
    """Verify the current live generation before renewing a bounded authority."""
    from .deployment import Deployment, attachment_generation
    from .role_lifecycle import operate
    from .support_control import _observe, _snapshot, _supervise
    from .support_inputs import document

    if not isinstance(dep, Deployment):
        return 0
    path = dep.run / "run-service/plan.json"
    if not path.exists():
        return 0
    spec = document(checked_path(path))
    pin = spec["config"].get("participation")
    if not pin:
        return 0
    require(
        pin["run"] == dep.request.registration_id == spec["registration"],
        "changed enrollment",
    )
    gen = attachment_generation(dep.record)
    wave = dep.root / "controller.json"
    state = document(wave)
    if only_hold:
        require(
            state["held"]
            or state["closed"]
            or state.get("drain")
            or state["deadline"] <= time.time(),
            "active wave",
        )
        window(pin, gen, state, {}, {})
        return 0
    state = _observe(dep, wave, _snapshot(dep))
    if state["closed"] or state.get("drain") or state["deadline"] <= time.time():
        window(pin, gen, state, {}, {})
        return 0
    if state["held"]:
        window(pin, gen, state, {}, {})
    else:
        receipt = operate(
            "inspect",
            checked_path(dep.record["container_receipt"]),
            gen,
            plan=None,
            role=None,
            support=None,
        )
        require(receipt["roles"]["agent"]["ready"], "unverified service consumer")
        dispatch = document(checked_path(dep.root / "dispatch.json"))
        for member in pin["members"]:
            acceptance = document(
                checked_path(dep.root / ("kickoff-" + member + ".json"))
            )
            require(
                acceptance.get("operation_id")
                and acceptance.get("accepted_at")
                and acceptance["deadline_utc"] == state["deadline"],
                "missing worker receipt",
            )
        watch = _supervise(dep, state, "status")
        window(pin, gen, state, dispatch, watch)
    return load(Path(pin["state_dir"])).target.policy.freshness_seconds / 3
