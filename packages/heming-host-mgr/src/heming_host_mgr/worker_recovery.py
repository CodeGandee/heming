"""Authorize one existing worker transition under its original supervision."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from heming.lifecycle import DeploymentScope, Readiness, Session, Startup
from heming.support import Agent

from . import startup, support_control
from .deployment import Deployment, save
from .launch_records import (
    LaunchError,
    LaunchRecord,
    RecoveryAction,
    RecoveryRecord,
    failure,
)
from .support_access import native_path
from .support_guidance import _manager
from .support_inputs import (
    Blocked,
    Object,
    _slug,
    checked_path,
    digest,
    document,
    require,
)
from .support_pause import member_control, rebind_reminder
from .support_workers import _check_roster, _native_binding, inspect_workers


def _check_window(dep: Deployment, start: Startup, wave: Object) -> float:
    target = wave or {
        "target": {
            "container_id": start.scope.container_id,
            "started_at": start.scope.container_started_at,
        },
        "generation": start.scope.generation,
        "job_id": "authoring-cohort-" + start.scope.run_id,
        "deadline": start.setup_deadline,
    }
    if wave:
        require(
            wave["scope"] == start.scope.model_dump()
            and wave["owner"] == start.owner
            and wave["opened"]
            and wave["held"]
            and not wave["closed"]
            and not wave.get("drain")
            and not wave.get("pending_close")
            and wave["epoch"] % 2 == 1,
            "worker recovery requires a verified hold",
        )
        support_control._reconcile(wave, support_control._snapshot(dep))
        require(wave["held"] and not wave["closed"], "hold no longer active")
    watch = support_control._supervise(dep, target, "status")
    require(
        watch["armed"]
        and watch["healthy"]
        and watch["cohort"] == target["job_id"]
        and watch["generation"] == start.scope.generation
        and watch["preflight"] is (not wave)
        and watch["authoring"] is bool(wave)
        and watch["cutoff"] == target["deadline"] > time.time()
        and (
            not wave
            or (
                watch["policy_digest"] == wave["supervision"]["policy_digest"]
                and watch["revision"] == wave.get("deadline_revision", 0)
            )
        ),
        "worker supervision changed or expired",
    )
    return float(watch["cutoff"])


def _plan(
    dep: Deployment,
    start: Startup,
    actor: Agent,
    wave: Object,
    args: argparse.Namespace,
    cli: list[str],
    cutoff: float,
    until: float,
) -> tuple[RecoveryRecord, Object]:
    folder = dep.run / "launch-receipts"
    aid = actor.agent_id
    material = dep.record["instructions"]["workers"][aid]
    launch = start
    if "original_scope" in wave:
        launch = start.model_copy(
            update={"scope": DeploymentScope.model_validate(wave["original_scope"])}
        )
    for peer in dep.request.agents:
        key = peer.agent_id
        record = LaunchRecord.load(
            folder,
            launch,
            key,
            dep.record["instructions"]["workers"][key]["profile"],
            peer.worker_dir,
            project=native_path(dep, key, "project"),
        )
        require(
            record.accepted(folder)
            or (
                key != aid
                and (not record.attempts or record.attempts[-1].outcome == "rejected")
            ),
            "unresolved project launch " + key,
        )
    proof = document(checked_path(folder / f"{aid}.json"))
    inventory = startup._inventories(dep, start, until, probe=not wave)
    require(aid in inventory, "missing worker")
    identity = inventory[aid]
    state = startup._command([*cli, "state"], until, "state")
    current = state["identity"]
    startup._owner(dep, actor, current)
    require(
        current["lifecycle_state"] == identity["lifecycle_state"]
        and current["runtime_session_id"] == proof["runtime_session_id"]
        and current["execution_context"]["context_id"]
        == identity["execution_context"]["context_id"]
        == proof["context_id"]
        and current["execution_context"]["tmux_socket"]
        == identity["execution_context"]["tmux_socket"]
        == proof["tmux_socket"]
        and current["manifest_path"]
        == identity["manifest_path"]
        == proof["manifest_path"]
        and material["prompt"] == proof["prompt_sha256"]
        and proof["guide_sha256"]
        == digest(checked_path(actor.worker_dir) / "AGENTS.md")
        and startup._inode(
            startup._prefix(dep, start, actor, probe=not wave), proof["home"], until
        )
        == proof["home_inode"],
        "unverified original worker home",
    )
    if wave:
        binding = wave["native_bindings"].get(aid)
        guidance = _manager(dep, until)
        require(
            binding
            and guidance["phase"] == "attached"
            and guidance["binding_digest"] == wave["guidance"]["binding_digest"]
            and guidance["control"]
            == {"desired": "hold", "epoch": wave["epoch"], "deadline_utc": cutoff}
            and all(
                binding[k] == proof[k]
                for k in ("native_id", "native_session_id", "generation")
            ),
            "changed worker authority",
        )
    action: RecoveryAction
    if current["lifecycle_state"] == "stopped":
        require(not args.refresh, "refresh requires an active worker")
        action = "rebuild" if args.rebuild else "start"
    else:
        require(not args.rebuild, "rebuild requires a stopped worker")
        require(not state["turn"]["active_turn_id"], "worker still busy")
        if state["availability"] == "available":
            home = startup._command([*cli, "home"], until, "home")
            require(
                home["home_dir"] == proof["home"]
                and _native_binding(home, state, aid)
                == (proof["generation"], proof["native_session_id"]),
                "active home changed",
            )
            gateway = state.get("gateway") or {}
            healthy = (
                gateway.get("gateway_health") == "healthy"
                and gateway.get("managed_agent_connectivity") == "connected"
            )
        else:
            require(
                state["availability"] == "unavailable"
                and state["control"]["source"] == "owner_registry",
                "unproven worker failure",
            )
            healthy = False
        action = "reuse" if healthy and not args.refresh else "restart"
        require(
            not args.new_chat or action == "restart", "active new chat requires refresh"
        )
    if args.rebuild:
        project = [
            *startup._prefix(dep, start, actor, probe=not wave),
            "houmao-mgr",
            "--print-json",
            "project",
            "--project-dir",
            native_path(dep, aid, "project"),
        ]
        profile = startup._command(
            [*project, "profile", "get", "--name", material["profile"]],
            until,
            "project",
        )
        defaults = profile["defaults"]
        require(
            profile["name"] == material["profile"]
            and profile["tool"] == "dsh"
            and defaults["agent_name"] == aid
            and defaults["workdir"] == actor.worker_dir
            and defaults["posture"]["mode"] == "web"
            and defaults["posture"]["gateway_auto_attach"] is True
            and defaults["system_skills"]["mode"] == "none"
            and profile["source"]["exists"]
            and not defaults.get("mailboxes"),
            "incompatible rebuild profile",
        )
    return RecoveryRecord(
        scope=start.scope,
        owner=start.owner,
        attempt_id=args.attempt_id,
        agent_id=aid,
        profile=material["profile"],
        worker_dir=actor.worker_dir,
        home=proof["home"],
        home_inode=proof["home_inode"],
        manifest_path=proof["manifest_path"],
        context_id=proof["context_id"],
        runtime_session_id=proof["runtime_session_id"],
        tmux_socket=proof["tmux_socket"],
        generation=proof["generation"],
        native_session_id=proof["native_session_id"],
        action=action,
        refresh=args.refresh,
        new_chat=args.new_chat,
        epoch=wave.get("epoch"),
        cutoff=cutoff,
    ), current["execution_context"]


class _ActivationResult(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    success: bool
    tracked_agent_id: str
    detail: str = Field(pattern=r"\S")
    turn_id: str | None = Field(default=None, pattern=r"\S")
    manifest_path: str | None = None
    session_root: str | None = None
    execution_context: Object | None = None


def _unique_fields(pairs: list[tuple[str, object]]) -> Object:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate action field")
    return fields


def _execute(
    dep: Deployment,
    start: Startup,
    actor: Agent,
    intent: RecoveryRecord,
    context: Object,
    cli: list[str],
    until: float,
) -> bool:
    op, aid = intent.action, intent.agent_id
    if op == "reuse":
        return True
    if op == "rebuild":
        project = [
            *startup._prefix(dep, start, actor, probe=intent.epoch is None),
            "houmao-mgr",
            "--print-json",
            "project",
            "--project-dir",
            native_path(dep, aid, "project"),
        ]
        command = [
            *project,
            "agents",
            "rebuild",
            "--agent-id",
            aid,
            "--profile",
            intent.profile,
            "--name",
            aid,
            "--workdir",
            actor.worker_dir,
            "--mode",
            "web",
            "--gateway-background",
        ]
        if dep.request.chat_enabled(actor):
            command.extend(
                [
                    "--plugins-config",
                    str(Path(actor.worker_dir) / ".heming/cccc-plugins.json"),
                ]
            )
        result = startup._command(command, until, op)
        require(
            result["agent_id"] == aid
            and result["lifecycle_state"] == "stopped"
            and result["home_path"] == intent.home
            and result["manifest_path"] == intent.manifest_path,
            "unconfirmed stopped rebuild",
        )
        return True
    command = [*cli, op]
    if intent.refresh:
        command.append("--full")
    if intent.new_chat:
        command.extend(["--chat-session-mode", "new"])
    began = time.monotonic()
    reply = startup._run_command(command, until, op, began)
    if reply.returncode in (0, 1):
        try:
            action = _ActivationResult.model_validate(
                json.loads(reply.stdout, object_pairs_hook=_unique_fields)
            )
        except (ValueError, RecursionError):
            pass
        else:
            if (
                (reply.returncode == 0 or not action.success)
                and action.tracked_agent_id == aid
                and action.manifest_path in (None, intent.manifest_path)
                and action.session_root
                in (None, str(Path(intent.manifest_path).parent))
                and action.execution_context in (None, context)
            ):
                intent.cleanup_uncertain = not action.success and bool(
                    reply.stderr.strip()
                )
                return action.success
    raise failure(op, began, result=reply) from None


def _reattach(
    dep: Deployment,
    start: Startup,
    intent: RecoveryRecord,
    wave: Object,
    until: float,
) -> None:
    actors = [a for a in dep.request.agents if a.agent_id in wave["native_bindings"]]
    pairs = _check_roster(
        actors,
        lambda a: startup._observe(dep, start, a, until, probe=False),
        startup=True,
    )
    sessions = dict(zip((a.agent_id for a in actors), pairs, strict=True))
    inspection = inspect_workers(
        dep, until, attach=True, launched=sessions, recovery=wave
    )
    bindings = inspection["native_bindings"]
    require(
        bindings.keys() == wave["native_bindings"].keys()
        and all(
            v == wave["native_bindings"][k]
            for k, v in bindings.items()
            if k != intent.agent_id
        ),
        "unrelated worker changed",
    )
    updated = {**wave, "guidance": inspection["guidance"], "native_bindings": bindings}
    updated.pop("stopped_worker", None)
    rebind_reminder(dep, updated, intent.agent_id, intent.generation, until)
    prior = Readiness.model_validate(document(dep.root / "readiness.json"))
    prior.check(start)
    ready = prior.model_copy(
        update={
            "observed_at": time.time(),
            "binding_digest": inspection["guidance"]["binding_digest"],
            "sessions": {
                aid: Session(**{k: row[k] for k in Session.model_fields})
                for aid, row in bindings.items()
            },
        }
    )
    ready.check(start)
    require(startup._snapshot(dep, ready) == ready, "unconfirmed reattachment")
    require(
        _check_window(dep, start, updated) == intent.cutoff
        and updated["epoch"] == intent.epoch,
        "hold changed",
    )
    support_control._replace(dep.root / "attached.json", inspection)
    support_control._replace(dep.root / "readiness.json", ready.model_dump())
    support_control._replace(dep.root / "controller.json", updated)


def recover(dep: Deployment, args: argparse.Namespace) -> Object:
    """Recover a supervised session with explicit authorization and durable intent.

    Parameters
    ----------
    dep : Deployment
        Locked host deployment.
    args : argparse.Namespace
        Operator-selected worker and attempt identifier.

    Returns
    -------
    dict of str to Any
        Public outcome with the verified action and remaining admission gate.
    """
    start = Startup.model_validate(document(dep.root / "startup.json"))
    aid, attempt = _slug(args.agent_id), _slug(args.attempt_id)
    actors = {a.agent_id: a for a in dep.request.agents}
    require(
        start.owner == args.owner
        and start.scope == startup._scope(dep)
        and start.roster == list(actors)
        and aid in actors,
        "conflicting recovery scope",
    )
    request = {
        "agent_id": aid,
        "attempt_id": attempt,
        "refresh": args.refresh,
        "new_chat": args.new_chat,
        "rebuild": args.rebuild,
        "scope": start.scope.model_dump(),
    }
    final = checked_path(dep.root / f"worker-recovery-{attempt}.json")
    pending = checked_path(dep.root / "worker-recovery.json")
    if final.is_file():
        done = document(final)
        require(done["request"] == request, "recovery attempt conflict")
        if pending.exists() and document(pending)["attempt_id"] == attempt:
            pending.unlink()
        return dict(done["result"])
    path = checked_path(dep.root / "controller.json")
    wave = document(path) if path.exists() else {}
    require(wave.get("stopped_worker", aid) == aid, "finish the stopped worker first")
    cutoff = _check_window(dep, start, wave)
    until = time.monotonic() + min(args.timeout, cutoff - time.time())
    actor = actors[aid]
    prefix = startup._prefix(dep, start, actor, probe=not wave)
    cli = [*prefix, "houmao-mgr", "--print-json", "agents", "single", "--agent-id", aid]
    try:
        with member_control(dep, aid, until):
            if pending.exists():
                intent = RecoveryRecord.model_validate(document(pending))
                require(
                    intent.scope == start.scope
                    and intent.owner == start.owner
                    and intent.agent_id == aid
                    and intent.attempt_id == attempt
                    and intent.new_chat == args.new_chat
                    and intent.refresh == args.refresh
                    and (intent.action == "rebuild") == args.rebuild
                    and intent.epoch == wave.get("epoch")
                    and intent.cutoff == cutoff,
                    "pending recovery requires the original request",
                )
            else:
                intent, context = _plan(
                    dep, start, actor, wave, args, cli, cutoff, until
                )
                save(pending, intent.model_dump())
                if not wave:
                    progress = dep.root / "startup-progress.json"
                    support_control._replace(
                        progress, {**document(progress), "phase": "recovering"}
                    )
                intent.accepted = _execute(
                    dep, start, actor, intent, context, cli, until
                )
                support_control._replace(pending, intent.model_dump())

            inventory = startup._inventories(dep, start, until, probe=not wave)
            require(aid in inventory, "missing recovery owner")
            current = inventory[aid]
            require(
                current["manifest_path"] == intent.manifest_path
                and current["execution_context"]["tmux_socket"] == intent.tmux_socket
                and current["execution_context"]["context_id"] == intent.context_id,
                "recovery owner changed",
            )
            if intent.action == "rebuild" or intent.accepted is False:
                observed = startup._command([*cli, "state"], until, "state")["identity"]
                startup._owner(dep, actor, observed)
                require(not intent.cleanup_uncertain, "worker cleanup unverified")
                require(
                    intent.accepted is not None
                    and observed["lifecycle_state"]
                    == current["lifecycle_state"]
                    == "stopped"
                    and observed["manifest_path"] == intent.manifest_path
                    and observed["execution_context"]["context_id"] == intent.context_id
                    and observed["execution_context"]["tmux_socket"]
                    == intent.tmux_socket
                    and observed["runtime_session_id"] == intent.runtime_session_id
                    and startup._inode(prefix, intent.home, until) == intent.home_inode,
                    "unverified stopped worker",
                )
                require(
                    _check_window(dep, start, wave) == intent.cutoff,
                    "supervision changed",
                )
                if wave:
                    support_control._replace(path, {**wave, "stopped_worker": aid})
            else:
                require(
                    current["lifecycle_state"] == "active", "recovery still pending"
                )
                home, state = startup._observe(
                    dep, start, actor, until, probe=not wave, recovering=True
                )
                generation, _ = _native_binding(home, state, aid)
                require(
                    home["home_dir"] == intent.home
                    and startup._inode(prefix, intent.home, until) == intent.home_inode
                    and (
                        intent.accepted
                        or generation != intent.generation
                        or intent.action == "reuse"
                    )
                    and (not intent.refresh or generation != intent.generation),
                    "unconfirmed recovery generation",
                )
                if wave:
                    _reattach(dep, start, intent, wave, until)
            result = {
                "agent_id": aid,
                "attempt_id": attempt,
                "action": intent.action,
                "outcome": "stopped"
                if args.rebuild
                else "held"
                if wave
                else "recheck-startup",
            }
            if intent.accepted is False:
                result.update(outcome="incomplete", worker_state="stopped")
            save(
                final,
                {"request": request, "intent": intent.model_dump(), "result": result},
            )
            pending.unlink()
            return result
    except LaunchError as exc:
        raise Blocked(f"worker {exc.detail.operation} {exc.detail.reason}") from None


def _held_scope(wave: Object, previous: Startup, new: Startup) -> Object:
    """Advance only the live owner of a held, unchanged logical cohort."""
    old = previous.scope
    current = new.scope
    require(
        wave["scope"] == old.model_dump()
        and wave["held"]
        and wave["opened"]
        and not wave["closed"]
        and wave["target"]["container_id"] == old.container_id
        and wave["target"]["started_at"] == old.container_started_at
        and current.generation == old.generation + 1
        and old.container_id != current.container_id
        and current.model_copy(
            update={
                "generation": old.generation,
                "container_id": old.container_id,
                "container_started_at": old.container_started_at,
            }
        )
        == old
        and new.model_copy(update={"scope": old}) == previous,
        "unverified agent role continuity",
    )
    target = {
        **wave["target"],
        "container_id": current.container_id,
        "started_at": current.container_started_at,
        "labels": {
            **wave["target"]["labels"],
            "heming.generation": str(current.generation),
        },
    }
    return {
        **wave,
        "target": target,
        "generation": current.generation,
        "scope": current.model_dump(),
        "original_scope": wave.get("original_scope", old.model_dump()),
    }


def reattach(dep: Deployment, args: argparse.Namespace) -> Object:
    """Verify an agent-role replacement under the existing hold and deadline.

    Parameters
    ----------
    dep
        Locked deployment with its new verified container generation.
    args
        Controller owner and bounded inspection timeout.
    """
    from .containers import save as persist
    from .support_workers import _worker, worker_plan

    live = startup._scope(dep)
    path = checked_path(dep.root / f"agent-reattach-{live.generation}.json")
    controller = checked_path(dep.root / "controller.json")
    wave = document(controller)
    require(
        not (dep.root / "worker-recovery.json").exists()
        and wave["owner"] == args.owner,
        "conflicting recovery",
    )
    if path.exists():
        evidence = document(path)
        require(evidence["target"] == live.model_dump(), "foreign replacement receipt")
        if wave["scope"] == live.model_dump():
            require(
                wave["held"] and evidence["phase"] == "verified",
                "conflicting reattachment",
            )
            return {"generation": live.generation, "held": True}
    else:
        evidence = {
            "target": live.model_dump(),
            "startup": document(checked_path(dep.root / "startup.json")),
            "wave": wave,
            "phase": "pending",
            "attempts": {},
        }
    require(wave == evidence["wave"], "changed original wave")
    original = Startup.model_validate(evidence["startup"])
    start = original.model_copy(update={"scope": live})
    updated = _held_scope(wave, original, start)
    cutoff = _check_window(dep, start, updated)
    deadline = time.monotonic() + min(args.timeout, cutoff - time.time())
    plan = worker_plan(dep, deadline, create=False)
    _worker(dep, deadline, plan)
    persist(path, evidence)
    sessions = {}
    for actor in dep.request.agents:
        aid = actor.agent_id
        if aid not in wave["native_bindings"]:
            continue
        with member_control(dep, aid, deadline):
            if aid not in evidence["attempts"]:
                cli = [
                    *startup._prefix(dep, start, actor, probe=False),
                    "houmao-mgr",
                    "--print-json",
                    "agents",
                    "single",
                    "--agent-id",
                    aid,
                ]
                options = argparse.Namespace(
                    attempt_id=f"attach-{live.generation}-{aid}",
                    refresh=False,
                    new_chat=False,
                    rebuild=False,
                )
                intent, context = _plan(
                    dep, start, actor, updated, options, cli, cutoff, deadline
                )
                evidence["attempts"][aid] = intent.model_dump()
                persist(path, evidence)
                require(
                    _execute(dep, start, actor, intent, context, cli, deadline),
                    "worker reattachment rejected",
                )
            # A lost response is reconciled by observing the original home, never
            # by automatically issuing another start or restart.
            sessions[aid] = startup._observe(
                dep, start, actor, deadline, probe=False, recovering=True
            )
    require(_check_window(dep, start, updated) == cutoff, "changed cutoff")
    observed = inspect_workers(
        dep, deadline, attach=True, launched=sessions, recovery=updated
    )
    prior = Readiness.model_validate(
        document(checked_path(dep.root / "readiness.json"))
    )
    require(prior.scope in (original.scope, live), "foreign readiness")
    updated.update(
        native_bindings=observed["native_bindings"], guidance=observed["guidance"]
    )
    ready = prior.model_copy(
        update={
            "scope": live,
            "observed_at": time.time(),
            "binding_digest": observed["guidance"]["binding_digest"],
            "sessions": {
                aid: Session(**{k: row[k] for k in Session.model_fields})
                for aid, row in observed["native_bindings"].items()
            },
        }
    )
    ready.check(start)
    require(
        startup._snapshot(dep, ready) == ready
        and _check_window(dep, start, updated) == cutoff,
        "unconfirmed held readiness",
    )
    for aid, old in wave["native_bindings"].items():
        if old["generation"] != updated["native_bindings"][aid]["generation"]:
            rebind_reminder(dep, updated, aid, old["generation"], deadline)
    progress = checked_path(dep.root / "startup-progress.json")
    persist(progress, {**document(progress), "scope": live.model_dump()})
    persist(dep.root / "attached.json", observed)
    persist(dep.root / "startup.json", start.model_dump())
    persist(dep.root / "readiness.json", ready.model_dump())
    persist(path, {**evidence, "phase": "verified"})
    persist(controller, updated)
    return {"generation": live.generation, "held": True, "deadline": cutoff}
