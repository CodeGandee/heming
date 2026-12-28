"""Start one prepared deployment without invoking trial or wave operations."""

from __future__ import annotations

import argparse
import json
import subprocess
import time
from collections import deque
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any

from heming.campaign import uds_request
from heming.lifecycle import DeploymentScope, Readiness, Session, Startup
from heming.mgr.admin_auth import admin_token
from heming.support import Agent

from .containers import inspect_container
from .deployment import Deployment, attachment_generation, save
from .launch_records import (
    Diagnostic,
    LaunchAttempt,
    LaunchError,
    LaunchProgress,
    LaunchRecord,
    Operation,
    failure,
)
from .support_access import native_path, worker_launch, worker_uid
from .support_control import _replace, _supervise
from .support_inputs import Blocked, Object, checked_path, digest, document, require
from .support_services import _invoke
from .support_workers import (
    _INSPECTION_CONCURRENCY,
    _native_binding,
    _worker,
    inspect_workers,
    worker_plan,
)


def _scope(dep: Deployment) -> DeploymentScope:
    from .containers import operate

    record = operate(
        "inspect",
        checked_path(dep.record["container_receipt"]),
        attachment_generation(dep.record),
    )
    require(
        record["roles"]["agent"]["ready"] and not record.get("drained"),
        "missing authorized task dependencies",
    )
    registration = dep.request.registration_id
    generation = attachment_generation(dep.record)
    obj = inspect_container(record["container_id"])
    require(
        record["registration"] == registration
        and record["generation"] == generation
        and not record.get("removed")
        and record.get("started_at")
        and obj is not None
        and obj["State"]["Running"]
        and obj["State"]["StartedAt"] == record["started_at"],
        "stale registration or container",
    )
    return DeploymentScope(
        run_id=dep.request.run_id,
        revision=dep.request.revision,
        registration_id=registration,
        generation=generation,
        container_id=record["container_id"],
        container_started_at=record["started_at"],
    )


def _snapshot(dep: Deployment, ready: Readiness | None = None) -> Readiness:
    response = uds_request(
        dep.manager_socket("admin"),
        "PUT" if ready else "GET",
        "/v1/readiness",
        ready.model_dump(mode="json") if ready else None,
        token=admin_token(dep.run),
        timeout_s=8.0,
    )
    return Readiness.model_validate(response.body)


def current_observation(start: Object, progress: Object, ready: Object) -> bool:
    """Check the last published readiness against this scoped startup attempt.

    Parameters
    ----------
    start, progress, ready : dict
        Original setup, latest progress, and committed readiness records.

    Returns
    -------
    bool
        Whether the controller finished publishing this startup attempt.
    """
    return (
        progress.get("phase") in ("ready", "degraded")
        and progress.get("scope") == ready.get("scope") == start["scope"]
        and progress.get("started") == start["started"]
        and "retries" in progress
        and progress["retries"] == ready.get("retries")
    )


def load_ready(dep: Deployment, owner: str) -> tuple[Startup, Readiness, Object]:
    """Match the private operator checkpoint to the live assignment and deployment.

    Parameters
    ----------
    dep : Deployment
        Prepared host deployment.
    owner : str
        Authenticated operator identifier.

    Returns
    -------
    tuple of (Startup, Readiness, dict)
        Verified startup scope, readiness snapshot, and host attachment record.
    """
    require(not (dep.root / "worker-recovery.json").exists(), "pending worker recovery")
    startup_doc = Startup.model_validate(document(dep.root / "startup.json"))
    require(
        startup_doc.owner == owner
        and startup_doc.scope == _scope(dep)
        and startup_doc.roster == [a.agent_id for a in dep.request.agents],
        "startup scope changed",
    )
    observation = document(checked_path(dep.root / "readiness.json"))
    progress = document(checked_path(dep.root / "startup-progress.json"))
    require(
        current_observation(startup_doc.model_dump(), progress, observation),
        "stale readiness",
    )
    host = document(checked_path(dep.root / "attached.json"))
    ready = _snapshot(dep)
    ready.check(startup_doc)
    require(
        ready.model_dump() == observation
        and host["run_id"] == startup_doc.scope.run_id
        and host["revision"] == startup_doc.scope.revision
        and host["container_id"] == startup_doc.scope.container_id
        and ready.binding_digest
        and ready.binding_digest == host["guidance"]["binding_digest"]
        and ready.sessions.keys() == host["native_bindings"].keys(),
        "stale readiness",
    )
    for aid, session in ready.sessions.items():
        require(
            all(
                host["native_bindings"][aid][key] == v
                for key, v in session.model_dump().items()
            ),
            "stale session " + aid,
        )
    return startup_doc, ready, host


def _prefix(
    dep: Deployment, start: Startup, actor: Agent, *, probe: bool = True
) -> list[str]:
    cwd = checked_path(actor.worker_dir)
    prefix = worker_launch(start.scope.container_id, member=actor.agent_id, probe=probe)
    prefix[-1:] = [
        "--cwd",
        str(cwd),
        "--env",
        "HOUMAO_GLOBAL_REGISTRY_DIR=" + native_path(dep, actor.agent_id, "registry"),
        "--",
    ]
    return prefix


def _run_command(
    args: list[str], deadline: float, op: Operation, began: float
) -> subprocess.CompletedProcess[bytes]:
    try:
        return _invoke(args, deadline)
    except (OSError, subprocess.SubprocessError, Blocked) as exc:
        raise failure(op, began, error=exc) from None


def _command(args: list[str], deadline: float, op: Operation) -> Object:
    began = time.monotonic()
    result = _run_command(args, deadline, op, began)
    if result.returncode == 0:
        try:
            data = json.loads(result.stdout)
            if isinstance(data, dict):
                return data
        except (ValueError, RecursionError):
            pass
    raise failure(op, began, result=result) from None


def _launch(
    dep: Deployment,
    start: Startup,
    actor: Agent,
    profile: str,
    attrs: Object,
    deadline: float,
) -> Object:
    aid = actor.agent_id
    cwd = checked_path(actor.worker_dir)
    args = [
        *_prefix(dep, start, actor),
        "houmao-mgr",
        "--print-json",
        "project",
        "--project-dir",
        native_path(dep, aid, "project"),
        "agents",
        "launch",
        "--profile",
        profile,
        "--name",
        aid,
        "--workdir",
        str(cwd),
        "--mode",
        attrs["mode"],
        "--gateway-background",
        "--tmux-server",
        "new",
        "--agent-id",
        aid,
    ]
    if dep.request.chat_enabled(actor):
        args.extend(["--plugins-config", str(cwd / ".heming/cccc-plugins.json")])
    began = time.monotonic()
    data = _command(args, deadline, "launch")
    if data.get("agent_id") != aid:
        raise LaunchError(
            Diagnostic(
                operation="launch",
                outcome="uncertain",
                reason="unexpected launch identity",
                elapsed_s=time.monotonic() - began,
                exit_status=0,
            )
        )
    return {
        "agent_id": aid,
        **{
            k: data[k]
            for k in ("manifest_path", "tmux_session_name")
            if isinstance(data.get(k), str)
        },
    }


def _inode(prefix: list[str], path: str, deadline: float) -> int:
    began = time.monotonic()
    try:
        inode = _invoke([*prefix, "stat", "-c", "%i", path], deadline)
    except (OSError, subprocess.SubprocessError, Blocked) as exc:
        raise failure("stat", began, error=exc) from None
    if inode.returncode or not inode.stdout.strip().isdigit():
        raise failure("stat", began, result=inode)
    return int(inode.stdout)


def _observe(
    dep: Deployment,
    start: Startup,
    actor: Agent,
    deadline: float,
    *,
    probe: bool = True,
    recovering: bool = False,
) -> tuple[Object, Object]:
    aid = actor.agent_id
    cwd = checked_path(actor.worker_dir)
    prefix = _prefix(dep, start, actor, probe=probe)
    cli = ["houmao-mgr", "--print-json"]
    receipts = dep.run / "launch-receipts"
    path = receipts / f"{aid}.json"
    result = receipts / f"{aid}.accepted.json"
    native = [*prefix, *cli, "agents", "single", "--agent-id", aid]
    home = _command([*native, "home"], deadline, "home")
    until = min(deadline, time.monotonic() + 45.0)
    while True:
        state = _command([*native, "state"], until, "state")
        _owner(dep, actor, state["identity"])
        require(
            state["identity"]["lifecycle_state"] == "active", "inactive worker " + aid
        )
        gateway = state.get("gateway") or {}
        if (
            state["availability"] == "available"
            and gateway.get("gateway_health") == "healthy"
            and gateway.get("managed_agent_connectivity") == "connected"
            and state["turn"]["phase"] in {"ready", "idle"}
            and not state["turn"]["active_turn_id"]
        ):
            break
        require(time.monotonic() < until, "unavailable worker " + aid)
        time.sleep(0.5)
    generation, session = _native_binding(home, state, aid)
    require(state["identity"]["agent_name"] == aid, "native name drift")
    launched = document(result) if result.exists() else home
    require(
        launched.get("manifest_path", state["identity"]["manifest_path"])
        == state["identity"]["manifest_path"],
        "changed native session locator",
    )
    row = {
        "agent_id": aid,
        "native_id": aid,
        "revision": dep.request.revision,
        "worker_dir": str(cwd),
        "home": home["home_dir"],
        "home_inode": _inode(prefix, home["home_dir"], deadline),
        "generation": generation,
        "native_session_id": session,
        "runtime_session_id": state["identity"]["runtime_session_id"],
        "context_id": state["identity"]["execution_context"]["context_id"],
        "profile": dep.record["instructions"]["workers"][aid]["profile"],
        "prompt_sha256": dep.record["instructions"]["workers"][aid]["prompt"],
        "guide_sha256": digest(cwd / "AGENTS.md"),
        "startup_memo": None,
        "manifest_path": state["identity"].get("manifest_path")
        or home.get("manifest_path")
        or launched.get("manifest_path"),
        "tmux_session": state["identity"].get("tmux_session_name"),
        "tmux_socket": state["identity"]["execution_context"].get("tmux_socket"),
    }
    require(
        isinstance(row["tmux_session"], str)
        and row["tmux_session"]
        and row["tmux_session"] == home["identity"].get("tmux_session_name"),
        "missing or conflicting managed session",
    )
    if path.exists():
        prior = document(path)
        require(
            all(
                prior[k] == row[k]
                for k in (
                    "agent_id",
                    "native_id",
                    "revision",
                    "worker_dir",
                    "home",
                    "home_inode",
                    "manifest_path",
                    "context_id",
                    "tmux_socket",
                    "runtime_session_id",
                    "guide_sha256",
                    "profile",
                    "prompt_sha256",
                )
            ),
            "changed prepared identity",
        )
        if prior["generation"] != generation:
            require(recovering, "generation changed without recovery")
            save(receipts / f"{aid}.retired-{time.time_ns()}.json", prior)
            _replace(path, row)
        else:
            require(row == prior, "native session drift")
    else:
        save(path, row)
    return home, state


def _owner(dep: Deployment, actor: Agent, identity: Object) -> None:
    """Check the public execution context before trusting a registry identity."""
    context = identity.get("execution_context") or {}
    member = dep.record["worker_accounts"]["members"].get(actor.agent_id)
    if member:
        require(
            context.get("gid") == member["gid"]
            and sorted(context.get("groups", [])) == sorted(member["groups"]),
            "foreign worker groups",
        )
    require(
        identity.get("agent_id") == identity.get("agent_name") == actor.agent_id
        and identity.get("management_kind") == "local_lifecycle"
        and identity.get("lifecycle_owner") == "local"
        and identity.get("lifecycle_state") in ("active", "stopped")
        and context.get("uid") == worker_uid(dep, actor.agent_id)
        and isinstance(context.get("context_id"), str)
        and context["context_id"]
        and context.get("account")
        == dep.record["worker_accounts"]["members"]
        .get(actor.agent_id, {})
        .get("name", "heming-worker")
        and context.get("transport") == "local"
        and isinstance(context.get("tmux_socket"), str)
        and context["tmux_socket"].startswith("/")
        and context.get("project_root") == actor.worker_dir
        and context.get("registry_root") == native_path(dep, actor.agent_id, "registry")
        and isinstance(identity.get("manifest_path"), str)
        and identity["manifest_path"],
        "foreign or inactive Houmao owner " + actor.agent_id,
    )


def _inventories(
    dep: Deployment, start: Startup, deadline: float, *, probe: bool = True
) -> dict[str, Object]:
    """Verify membership in both public inventories under the selected registry."""
    if dep.record["worker_accounts"]["mode"] == "shared":
        return _inventory(dep, start, deadline, None, probe=probe)
    combined: dict[str, Object] = {}
    for actor in dep.request.agents:
        observed = _inventory(dep, start, deadline, actor.agent_id, probe=probe)
        combined.update(observed)
    _distinct_sockets(combined)
    return combined


def _inventory(
    dep: Deployment, start: Startup, deadline: float, member: str | None, *, probe: bool
) -> dict[str, Object]:
    root = Path(native_path(dep, member or "", "project"))
    cli = [
        *worker_launch(start.scope.container_id, member=member, probe=probe)[:-1],
        "--env",
        "HOUMAO_GLOBAL_REGISTRY_DIR=" + native_path(dep, member or "", "registry"),
        "--",
        "houmao-mgr",
        "--print-json",
    ]
    registry = _command(
        [*cli, "agents", "global", "list", "--state", "all"], deadline, "registry"
    )
    project = _command(
        [*cli, "project", "--project-dir", str(root), "agents", "list"],
        deadline,
        "project",
    )
    require(project.get("project_root") == str(root), "foreign live project")

    def identities(entries: object) -> dict[str, Object]:
        if not isinstance(entries, list):
            raise Blocked("invalid launch inventory")
        visible: dict[str, Object] = {}
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(
                aid := entry.get("agent_id"), str
            ):
                raise Blocked("invalid launch inventory")
            require(
                aid in start.roster and aid not in visible and member in (None, aid),
                "foreign agents in launch scope",
            )
            visible[aid] = entry
        return visible

    registered = identities(registry.get("agents"))
    local = identities(project.get("instances"))
    actors = {a.agent_id: a for a in dep.request.agents}
    for aid, identity in registered.items():
        _owner(dep, actors[aid], identity)
    _distinct_sockets(registered)
    require(
        local.keys()
        == {
            aid for aid, row in registered.items() if row["lifecycle_state"] == "active"
        },
        "launch inventories disagree",
    )
    for aid, row in local.items():
        require(
            row.get("instance_name") == aid
            and row.get("project_root") == str(root)
            and row.get("easy_profile")
            == dep.record["instructions"]["workers"][aid]["profile"]
            and row.get("manifest_path") == registered[aid]["manifest_path"],
            "foreign project instance " + aid,
        )
    return registered


def _distinct_sockets(identities: dict[str, Object]) -> None:
    sockets = {row["execution_context"]["tmux_socket"] for row in identities.values()}
    require(len(sockets) == len(identities), "shared worker tmux socket")


_FAILURES = (
    OSError,
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    RuntimeError,
    subprocess.SubprocessError,
    LaunchError,
)
type _Observations = dict[str, tuple[Object, Object]]


def _diagnose(exc: Exception, operation: Operation, began: float) -> Diagnostic:
    if isinstance(exc, LaunchError):
        return exc.detail
    return failure(operation, began, error=exc).detail


def _start_roster(
    dep: Deployment,
    start: Startup,
    order: list[str],
    lookup: dict[str, tuple[str, Object]],
    deadline: float,
    progress: LaunchProgress,
) -> _Observations:
    records = progress.records
    states = progress.states
    issues = progress.issues
    stage = progress.publish
    folder = dep.run / "launch-receipts"
    actors = {a.agent_id: a for a in dep.request.agents}
    sessions: _Observations = {}
    uncertain: set[str] = set()
    rejected: set[str] = set()
    fresh: list[str] = []
    reads: list[str] = []
    try:
        registered = _inventories(dep, start, deadline)
    except _FAILURES as exc:
        raise Blocked("launch inventory unavailable or conflicting") from exc
    for aid in order:
        record = records[aid]
        identity = registered.get(aid)
        require(record.attempts or not identity, "untracked Houmao identity " + aid)
        if identity and identity["lifecycle_state"] == "stopped":
            uncertain.add(aid)
            states[aid] = "unresolved"
            issues[aid] = "stopped home requires verified recovery"
            continue
        if not record.attempts:
            fresh.append(aid)
        elif record.accepted(folder) and not identity:
            uncertain.add(aid)
            states[aid] = "unresolved"
            issues[aid] = "accepted worker missing from inventory"
        elif record.accepted(folder):
            reads.append(aid)
        elif record.attempts[-1].outcome == "rejected":
            rejected.add(aid)
            states[aid] = "reconciling"
        else:
            uncertain.add(aid)
            reads.append(aid)

    def finish_launch(aid: str, job: Future[Object], began: float, phase: str) -> bool:
        attempt = records[aid].attempts[-1]
        try:
            result = job.result()
        except _FAILURES as exc:
            detail = _diagnose(exc, "launch", began)
            attempt.failure = detail
            attempt.elapsed_s = detail.elapsed_s
            issues[aid] = detail.reason
            if detail.outcome == "rejected":
                attempt.outcome = "rejected"
                rejected.add(aid)
                states[aid] = "reconciling" if phase == "launch" else "unresolved"
                return False
            attempt.outcome = "uncertain"
            uncertain.add(aid)
            states[aid] = "unresolved"
            return time.monotonic() < deadline
        save(
            folder / f"{aid}.accepted.json",
            {**result, "attempt": attempt.number, "scope": start.scope.model_dump()},
        )
        attempt.outcome = "accepted"
        attempt.elapsed_s = time.monotonic() - began
        return True

    def finish_check(
        aid: str, job: Future[tuple[Object, Object]], began: float
    ) -> None:
        attempt = records[aid].attempts[-1]
        try:
            observation = job.result()
            if aid in uncertain:
                reg_inv = _inventories(dep, start, deadline)
                require(
                    reg_inv[aid]["lifecycle_state"] == "active"
                    and reg_inv[aid]["manifest_path"]
                    == observation[1]["identity"]["manifest_path"],
                    "unverified launch after lost response",
                )
            sessions[aid] = observation
        except _FAILURES as exc:
            detail = _diagnose(exc, "identity", began)
            attempt.checks.append(detail)
            states[aid] = "unresolved"
            issues[aid] = "unresolved launch" if aid in uncertain else detail.reason
            return
        states[aid] = "confirmed"
        uncertain.discard(aid)
        issues.pop(aid, None)
        if attempt.confirmed_at is None:
            attempt.confirmed_at = time.time()

    def run_pass(writes: list[str], checks: list[str], phase: str) -> None:
        pending = deque(writes)
        with (
            ThreadPoolExecutor(max_workers=1) as writer,
            ThreadPoolExecutor(max_workers=_INSPECTION_CONCURRENCY) as readers,
        ):
            writing: Future[Object] | None = None
            jobs: dict[Future[Any], tuple[str, float]] = {}

            def verify(aid: str) -> None:
                states[aid] = "reconciling" if aid in uncertain else "verifying"
                jobs[readers.submit(_observe, dep, start, actors[aid], deadline)] = (
                    aid,
                    time.monotonic(),
                )

            for aid in checks:
                verify(aid)
            stage(phase)
            while True:
                if (
                    pending
                    and writing is None
                    and not uncertain
                    and time.monotonic() < deadline
                ):
                    aid = pending.popleft()
                    record = records[aid]
                    attempt = LaunchAttempt(
                        number=len(record.attempts) + 1, started_at=time.time()
                    )
                    record.attempts.append(attempt)
                    record.persist(folder)
                    began = time.monotonic()
                    writing = writer.submit(
                        _launch, dep, start, actors[aid], *lookup[aid], deadline
                    )
                    jobs[writing] = (aid, began)
                    states[aid] = "launching"
                    issues.pop(aid, None)
                    attempt.outcome = "issued"
                    record.persist(folder)
                    stage(phase)
                if not jobs:
                    break
                completed, _ = wait(jobs, return_when=FIRST_COMPLETED)
                for future in completed:
                    aid, began = jobs.pop(future)
                    if future is writing:
                        writing = None
                        if finish_launch(aid, future, began, phase):
                            verify(aid)
                    else:
                        finish_check(aid, future, began)
                    records[aid].persist(folder)
                    stage(phase)
        for aid in pending:
            states[aid] = "unresolved"
            issues[aid] = (
                "pending unresolved project launch"
                if uncertain
                else "setup budget exhausted"
            )

    run_pass(fresh, reads, "launch")
    if rejected:
        stage("reconcile")
        began = time.monotonic()
        try:
            registered = _inventories(dep, start, deadline)
        except _FAILURES as exc:
            detail = _diagnose(exc, "project", began)
            for aid in rejected:
                records[aid].attempts[-1].checks.append(detail)
                records[aid].persist(folder)
                states[aid] = "unresolved"
                issues[aid] = "launch inventory unavailable"
        else:
            retry = []
            recheck = []
            for aid in order:
                if aid not in rejected:
                    continue
                if registered.get(aid, {}).get("lifecycle_state") == "active":
                    recheck.append(aid)
                elif aid in registered or records[aid].accepted(folder):
                    states[aid] = "unresolved"
                    issues[aid] = "prior acceptance or stopped home"
                else:
                    retry.append(aid)
            run_pass(retry, recheck, "reconcile")
    return {aid: sessions[aid] for aid in start.roster if aid in sessions}


def startup(dep: Deployment, args: argparse.Namespace) -> Object:
    """Activate a prepared registration and publish one private readiness snapshot.

    Parameters
    ----------
    dep : Deployment
        Verified host deployment.
    args : argparse.Namespace
        Operator-selected startup options (``owner`` and ``timeout``).

    Returns
    -------
    dict of str to Any
        Published readiness record or incomplete diagnostic summary.
    """
    from .support_services import activate

    begin = time.monotonic()
    deadline = begin + args.timeout
    scope = _scope(dep)
    require(not (dep.root / "worker-recovery.json").exists(), "pending worker recovery")
    path = dep.root / "startup.json"
    require(not (dep.root / "controller.json").exists(), "wave already recorded")
    progress = dep.root / "startup-progress.json"
    previous = (
        json.loads(checked_path(progress).read_bytes()) if progress.exists() else {}
    )
    retries = int(previous.get("retries", -1)) + 1
    roster = [a.agent_id for a in dep.request.agents]
    if path.exists():
        start = Startup.model_validate(document(path))
        require(
            start.owner == args.owner
            and start.scope == scope
            and start.roster == roster,
            "conflicting startup",
        )
    else:
        runtime = document(checked_path(dep.record["target"]))
        duration = runtime.get("worker_policy", {}).get("preflight_s", 300)
        now = time.time()
        start = Startup(
            version="v1",
            scope=scope,
            owner=args.owner,
            roster=roster,
            started=now,
            setup_deadline=now + duration,
        )
        save(path, start.model_dump())
    deadline = min(deadline, begin + start.setup_deadline - time.time())
    require(deadline > begin, "setup supervision expired")
    if previous:
        require(
            previous.get("scope") == scope.model_dump()
            and previous.get("started") == start.started,
            "foreign startup progress",
        )
        _replace(dep.root / f"startup-attempt-{retries}.json", previous)
    report = LaunchProgress(progress, start, retries)
    stage = report.publish
    durations = report.durations
    issues = report.issues
    if previous:
        _replace(progress, {**previous, "phase": "activation", "retries": retries})
    else:
        stage("activation")
    plan = worker_plan(dep, deadline, create=False)
    _worker(dep, deadline, plan)
    activated = activate(dep, deadline)
    if "receipt" in activated:
        dep = Deployment.load(dep.run)
        require(
            dep.manifest
            and dep.manifest.support
            and str(dep.manifest.support.path) == activated["receipt"],
            "activation receipt changed",
        )
    profiles = activated["native"]["profiles"]
    lookup = {
        profile["agent_name"]: (name, profile) for name, profile in profiles.items()
    }
    require(
        len(profiles) == len(roster) and set(lookup) == set(roster),
        "prepared roster mismatch",
    )
    for aid, (name, profile) in lookup.items():
        material = dep.record["instructions"]["workers"][aid]
        require(
            name == material["profile"]
            and profile.get("overlay") == material["overlay"],
            "changed prepared launch profile for " + aid,
        )
    order: list[str] = activated["launch_order"]
    require(
        isinstance(order, list)
        and all(isinstance(key, str) for key in order)
        and len(order) == len(roster)
        and set(order) == set(roster),
        "invalid prepared launch order",
    )
    actors = {a.agent_id: a for a in dep.request.agents}
    for aid in order:
        attrs = lookup[aid][1]
        require(
            attrs["workdir"] == str(checked_path(actors[aid].worker_dir))
            and attrs["mode"],
            "wrong prepared worker " + aid,
        )
    watch = _supervise(
        dep,
        {
            "target": {
                "container_id": scope.container_id,
                "started_at": scope.container_started_at,
            },
            "generation": scope.generation,
            "job_id": "authoring-cohort-" + scope.run_id,
            "deadline": start.setup_deadline,
        },
        "qualify",
    )
    require(
        watch["preflight"]
        and not watch["authoring"]
        and watch["cutoff"] == start.setup_deadline,
        "setup scope mismatch",
    )
    durations["activation"] = time.monotonic() - begin
    folder = dep.run / "launch-receipts"
    folder.mkdir(mode=0o700, exist_ok=True)
    records = {
        aid: LaunchRecord.load(
            folder,
            start,
            aid,
            lookup[aid][0],
            actors[aid].worker_dir,
            project=native_path(dep, aid, "project"),
        )
        for aid in order
    }
    snapshot = dep.root / "readiness.json"
    if snapshot.is_file():
        prior = Readiness.model_validate(document(snapshot))
        prior.check(start)
        require(
            all(records[aid].accepted(folder) for aid in prior.sessions),
            "missing verified launch evidence",
        )
    report.records = records
    sessions = _start_roster(dep, start, order, lookup, deadline, report)
    times = [
        max(0.0, attempt.confirmed_at - start.started)
        for record in records.values()
        for attempt in record.attempts
        if attempt.confirmed_at is not None
    ]
    durations.update(
        first_launch=min(times, default=0.0), last_launch=max(times, default=0.0)
    )
    if not sessions:
        durations["startup"] = time.monotonic() - begin
        stage("incomplete")
        return {"outcome": "incomplete", "issues": issues, "launched": len(sessions)}
    stage("attach")
    try:
        _distinct_sockets(
            {aid: state["identity"] for aid, (_, state) in sessions.items()}
        )
        inspection = inspect_workers(dep, deadline, attach=True, launched=sessions)
    except _FAILURES:
        issues["attachment"] = "worker attachment failed"
        durations["startup"] = time.monotonic() - begin
        stage("incomplete")
        raise Blocked(issues["attachment"]) from None
    _replace(dep.root / "attached.json", inspection)
    durations["startup"] = time.monotonic() - begin
    ready = Readiness(
        version="v1",
        scope=scope,
        sessions={
            aid: Session(**{field: record[field] for field in Session.model_fields})
            for aid, record in inspection["native_bindings"].items()
        },
        services={key: "active" for key in dep.request.services},
        issues=issues,
        binding_digest=inspection["guidance"]["binding_digest"],
        observed_at=time.time(),
        durations_s=durations,
        retries=retries,
    )
    ready.check(start)
    require(_snapshot(dep, ready) == ready, "unconfirmed readiness")
    _replace(dep.root / "readiness.json", ready.model_dump())
    if issues:
        stage("degraded")
        return {**ready.model_dump(), "outcome": "incomplete"}
    stage("ready")
    return ready.model_dump()
