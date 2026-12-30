"""Control authoring, deadlines, and supervision for one supervised wave."""

from __future__ import annotations

import argparse
import fcntl
import json
import math
import os
import subprocess
import time
from pathlib import Path
from uuid import uuid4

from . import support_deadline
from .containers import inspect_container
from .deployment import Deployment, attachment_generation, save
from .support_access import grant, worker_launch, worker_uid
from .support_inputs import Blocked, Object, _slug, digest, require
from .support_services import _verify_manager
from .wave import boot_id, local_snapshot, original_deadline
from .worker_prompts import KICKOFF


def _replace(path: Path, state: Object, *, worker_uid: int | None = None) -> None:
    temp = path.with_name(f".{uuid4().hex}.json")
    save(temp, state)
    if worker_uid is not None:
        grant(temp, worker_uid, 4)
    temp.replace(path)


def _supervise(dep: Deployment, state: Object, action: str) -> Object:
    """Request local enforcement through the verified run service account."""
    target = state["target"]
    container_id = target["container_id"]
    actual = inspect_container(container_id)
    require(
        actual
        and actual["State"]["Running"]
        and state["generation"] == attachment_generation(dep.record)
        and actual["State"]["StartedAt"] == target["started_at"]
        and actual["Config"]["Labels"]["heming.registration"]
        == dep.request.registration_id
        and actual["Config"]["Labels"]["heming.generation"] == str(state["generation"]),
        "stale run generation",
    )
    argv = [
        "docker",
        "exec",
        "--user",
        "heming-service",
        container_id,
        "heming-run-mgr",
        "watchdog",
        action,
    ]
    if action != "status":
        argv.extend(["--cohort", state["job_id"]])
    if action in {"arm", "qualify"}:
        argv.extend(
            [
                "--registration",
                dep.request.registration_id,
                "--generation",
                str(state["generation"]),
                "--cutoff",
                str(state["deadline"]),
                "--policy",
                "/opt/heming/config/policy.json",
            ]
        )
    result = subprocess.run(argv, check=False, capture_output=True, timeout=10)
    require(result.returncode == 0, "local supervision unavailable")
    status: Object = json.loads(result.stdout)
    require(
        status["registration"] == dep.request.registration_id
        and status["generation"] == state["generation"]
        and status["healthy"] is True,
        "local supervision unavailable or stale",
    )
    return status


def _arm(dep: Deployment, state: Object, checkpoint: Path) -> None:
    if not dep.manifest:
        raise Blocked("campaign manifest required")
    require(
        state["boot_id"] == boot_id() and state["deadline"] > time.time(),
        "expired cohort",
    )
    observed = _supervise(dep, state, "status")
    require(
        observed["armed"] is True
        and observed["cohort"] == state["job_id"]
        and observed["cleanup"] == "active"
        and observed["cutoff"] > time.time(),
        "preflight cohort missing or expired",
    )
    if "preflight" not in state:
        require(
            observed["preflight"] is True and observed["authoring"] is False,
            "unverified preflight",
        )
        state["preflight"] = observed
        _replace(checkpoint, state)
    previous = state["preflight"]
    require(
        observed["policy_digest"] == previous["policy_digest"]
        and observed["cutoff"]
        == (previous["cutoff"] if observed["preflight"] else state["deadline"]),
        "changed preflight policy or cutoff",
    )
    status = _supervise(dep, state, "arm")
    require(
        status.get("healthy")
        and status.get("authoring") is True
        and status.get("preflight") is False
        and status.get("policy_digest") == previous["policy_digest"]
        and status.get("cohort") == state["job_id"]
        and status.get("generation") == state["generation"]
        and status.get("revision", 0) == state.get("deadline_revision", 0)
        and status.get("cutoff") == state["deadline"],
        "supervision not armed",
    )
    state["scope_id"] = state["job_id"]
    state["supervision"] = status
    _replace(checkpoint, state)


def _snapshot(dep: Deployment, *, timeout_s: float | None = None) -> Object:
    del timeout_s
    return local_snapshot(dep)


def _reconcile(state: Object, native: Object) -> None:
    cohort = native["cohort"]
    require(cohort["deadline"] in (0, state["deadline"]), "deadline drift")
    require(
        type(cohort.get("deadline_revision", 0)) is int
        and cohort.get("deadline_revision", 0) == state.get("deadline_revision", 0),
        "deadline revision drift",
    )
    if state.get("opened"):
        require(cohort["deadline"] == state["deadline"], "lost admission record")
    if cohort["deadline"]:
        if state.get("kickoff"):
            require(
                native.get("kickoff") == state["kickoff"], "changed admission identity"
            )
        old_epoch = state.get("epoch", 0)
        require(
            cohort["epoch"] in (old_epoch, old_epoch + 1)
            and bool(cohort["held"]) == bool(cohort["epoch"] % 2),
            "lost or conflicting hold epoch",
        )
        require(not (state.get("closed") and cohort["active"]), "reopened admission")
        state.update(
            opened=True,
            closed=not cohort["active"],
            epoch=cohort["epoch"],
            held=bool(cohort["held"]),
        )


def _publish(dep: Deployment, state: Object) -> None:
    """Update sanitized worker views while retaining all credentials on the host."""
    from .support_guidance import synchronize_control

    expired = time.time() >= state["deadline"] or state.get("drain") is not None
    desired = (
        "closed"
        if state["closed"] or expired
        else "hold"
        if state["held"]
        else "active"
    )
    control = {
        "epoch": state["epoch"],
        "desired": desired,
        "deadline_utc": state["deadline"],
    }
    for member in dep.request.agents:
        path = dep.run / "worker-control" / (member.agent_id + ".json")
        require(path.resolve() == path, "redirected control view")
        old = json.loads(path.read_bytes())
        require(
            old["run_id"] == dep.request.run_id and old["agent_id"] == member.agent_id,
            "foreign control view",
        )
        current = {"run_id": dep.request.run_id, "agent_id": member.agent_id, **control}
        uid = worker_uid(dep, member.agent_id)
        if old != current:
            _replace(path, current, worker_uid=uid)
        else:
            grant(path, uid, 4)
    synchronize_control(dep, state, control)
    if desired != "active":
        from .service_enrollment import synchronize

        synchronize(dep, only_hold=True)


def _kickoff(
    dep: Deployment, state: Object, folder: Path, *, only: str | None = None
) -> None:
    """Persist intent before each native prompt and never repeat an uncertain turn."""
    from .support_pause import continuation, member_control
    from .support_workers import _native_binding

    require(
        not state["closed"] and not state["held"] and state["epoch"] == 0,
        "kickoff window closed",
    )

    def live() -> None:
        if only:
            latest = json.loads((dep.root / "controller.json").read_bytes())
            require(
                latest["kickoff"] == state["kickoff"]
                and latest["deadline"] == state["deadline"]
                and latest["opened"]
                and not latest.get("pending_close")
                and not latest["held"]
                and not latest["closed"]
                and latest["epoch"] == 0,
                "wave changed",
            )

    container_id = state["target"]["container_id"]
    for agent in dep.request.agents:
        aid = agent.agent_id
        if only is not None and aid != only:
            continue
        receipt = dep.root / f"kickoff-{aid}.json"
        prompt = folder / f"{aid}.md"
        require(
            digest(prompt) == state["prompts"][aid]
            and prompt.read_bytes() == KICKOFF.encode(),
            "changed kickoff",
        )
        require(aid in state["native_bindings"], "missing supervised session")
        current = state["native_bindings"][aid]
        entry: Object = {
            "run_id": dep.request.run_id,
            "agent_id": aid,
            "generation": current["generation"],
            "native_session_id": current["native_session_id"],
            "epoch": state["epoch"],
            "deadline_utc": original_deadline(state),
            "sha256": state["prompts"][aid],
        }
        if receipt.exists():
            saved = json.loads(receipt.read_bytes())
            require(
                saved.get("operation_id")
                and all(saved.get(k) == value for k, value in entry.items()),
                "unresolved kickoff " + aid,
            )
            live()
            continuation(dep, state, aid)
            continue
        launch = json.loads((dep.run / "launch-receipts" / f"{aid}.json").read_bytes())
        native = [
            *worker_launch(container_id, member=aid, stdin=True),
            "houmao-mgr",
            "--print-json",
            "agents",
            "single",
            "--agent-id",
            launch["native_id"],
        ]

        def observe(command: str, argv: list[str] = native) -> Object:
            return dict(
                json.loads(
                    subprocess.check_output(
                        [*argv, command],
                        stdin=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                        timeout=15,
                    )
                )
            )

        home = observe("home")
        info = observe("state")
        generation, session = _native_binding(home, info, launch["native_id"])
        require(
            generation == current["generation"]
            and session == current["native_session_id"]
            and info["identity"]["agent_name"] == aid
            and info["availability"] == "available",
            "worker generation or availability",
        )
        busy = info["turn"]["active_turn_id"] is not None
        require(busy or info["turn"]["phase"] in {"ready", "idle"}, "worker still busy")
        admission = (
            ["--dispatch", "queued", "--admission-policy", "if-no-pending"]
            if busy
            else []
        )
        remaining = state["deadline"] - time.time()
        require(remaining > 0, "cutoff elapsed")
        with member_control(dep, aid, time.monotonic() + min(15.0, remaining)):
            live()
            remaining = state["deadline"] - time.time()
            require(remaining > 0, "cutoff elapsed")
            entry["dispatch"] = "queued" if busy else "immediate"
            save(receipt, entry)
            result = json.loads(
                subprocess.check_output(
                    [*native, "control", "prompt", *admission],
                    input=KICKOFF.encode(),
                    stderr=subprocess.PIPE,
                    timeout=min(15.0, remaining),
                )
            )
            require(result.get("operation_id"), "unknown native acceptance")
            _replace(
                receipt,
                {
                    **entry,
                    "operation_id": result["operation_id"],
                    "accepted_at": time.time(),
                },
            )
        continuation(dep, state, aid)


def _observe(dep: Deployment, path: Path, native: Object) -> Object:
    if not path.exists():
        require(
            not native["cohort"]["deadline"] and not native["cohort"]["active"],
            "missing controller ledger",
        )
        return {}
    state: Object = json.loads(path.read_bytes())
    require(
        state["run_id"] == dep.request.run_id
        and state["revision"] == dep.request.revision,
        "controller identity",
    )
    prior = state.copy()
    _reconcile(state, native)
    if prior != state:
        _replace(path, state)
        save(path.parent / f"observation-{time.time_ns()}.json", state)
    return state


def _communications(
    dep: Deployment, state: Object, action: str, asap: bool = False
) -> Object:
    from .support_notices import announce, health
    from .support_pause import synchronize

    if (
        not state.get("opened")
        or state["closed"]
        or state.get("drain")
        or time.time() >= state["deadline"]
    ):
        return {}
    result: Object = {}
    try:
        if action in {"hold", "continue"} and state["epoch"] > 0:
            result["reminders"] = synchronize(dep, state, asap=asap)
        batches = max(1, math.ceil(len(dep.request.agents) / 8))
        deadline = time.monotonic() + min(
            45.0 * batches, state["deadline"] - time.time()
        )
        if (
            action == "hold"
            and not asap
            and any(
                route.agent_id in state["native_bindings"]
                for route in dep.request.operator_routes
            )
        ):
            epoch = state["epoch"]
            notice = announce(
                dep,
                deadline,
                {
                    "notice_id": f"hold-{epoch}",
                    "epoch": epoch,
                    "body": "1. Pause authoring now.\n2. Checkpoint your work.\n3. Acknowledge this hold epoch.",
                    "ack": True,
                    "request_id": f"hold-{epoch}",
                },
            )
            result.update(
                {k: notice[k] for k in ("notice_id", "pending_ack", "alerts")}
            )
        elif action == "status":
            result.update(health(dep, deadline, state))
    except (
        ValueError,
        OSError,
        RuntimeError,
        KeyError,
        TypeError,
        AttributeError,
        subprocess.SubprocessError,
    ) as exc:
        result["alerts"] = [{"action": action, "failure": type(exc).__name__}]
    return result


def _transition(dep: Deployment, args: argparse.Namespace, path: Path) -> Object:
    if args.action == "deadline":
        plan = dep.run / "run-service/plan.json"
        require(
            not plan.exists()
            or not json.loads(plan.read_bytes())["config"].get("participation"),
            "enrolled run cutoff is pinned",
        )
        return support_deadline.control(dep, path, args)
    pending = support_deadline.refresh(dep, path)
    if pending is not None:
        return support_deadline.pending_control(dep, path, args, pending)
    native = _snapshot(dep)
    cohort = native["cohort"]
    state = _observe(dep, path, native)
    if args.action == "status":
        from .wave import progress

        if state.get("opened") and (
            state["closed"] or state.get("drain") or time.time() >= state["deadline"]
        ):
            _publish(dep, state)
        return {
            "wave": state,
            "native": native,
            **progress(dep),
            "communications": {}
            if state.get("kickoff") or (dep.root / "startup.json").is_file()
            else _communications(dep, state, "status"),
        }
    require(
        args.owner and (not state or state["owner"] == args.owner), "controller owner"
    )
    require(
        args.action == "close" or not state.get("drain"), "authoring cutoff reached"
    )
    if args.action == "continue":
        from .startup import _scope

        require(
            _scope(dep).model_dump() == state.get("scope"),
            "verify role replacement before continuing",
        )
        require(
            not (dep.root / "worker-recovery.json").exists()
            and not state.get("stopped_worker"),
            "pending worker recovery",
        )
        _verify_manager(dep, time.monotonic() + 15.0)
    if args.action == "kickoff":
        from .wave import open_wave

        state = open_wave(dep, args, state, native, path)
    else:
        require(state and state.get("opened"), "no recorded wave")
        if args.action == "close":
            if cohort["active"]:
                state["closed"] = True
                _replace(path, state)
        else:
            require(cohort["active"] and time.time() < state["deadline"], "wave closed")
            _arm(dep, state, path)
            held = args.action == "hold"
            if held != state["held"]:
                if not held:
                    _publish(dep, state)
                    require(time.time() < state["deadline"], "wave closed")
                state.update(held=held, epoch=state["epoch"] + 1)
                _replace(path, state)
    native = _snapshot(dep)
    _reconcile(state, native)
    require(
        state.get("opened") and state["closed"] == (args.action == "close"),
        "admission unconfirmed",
    )
    if args.action in ("hold", "continue"):
        require(state["held"] == (args.action == "hold"), "hold unconfirmed")
    _replace(path, state)
    save(path.parent / f"observation-{time.time_ns()}.json", state)
    if args.action == "close":
        from .support_pause import stop_continuation

        try:
            _publish(dep, state)
        finally:
            try:
                stop_continuation(dep, state)
            finally:
                _supervise(dep, state, "close")
        return state
    if args.action == "hold":
        try:
            _publish(dep, state)
        finally:
            messages = _communications(
                dep, state, args.action, getattr(args, "asap", False)
            )
        return {**state, "communications": messages}
    _publish(dep, state)
    if args.action == "continue":
        return {
            **state,
            "communications": _communications(
                dep, state, args.action, getattr(args, "asap", False)
            ),
        }
    return state


def main(argv: list[str] | None = None) -> int:
    """Run one serialized controller action and emit a secret-free receipt.

    Parameters
    ----------
    argv : list of str or None, optional
        CLI arguments for ``heming-host-mgr run control``.

    Returns
    -------
    int
        Process exit status (0 on success, 1 on failure or incomplete result).
    """
    parser = argparse.ArgumentParser(
        prog="heming-host-mgr run control", description=__doc__
    )
    parser.add_argument(
        "action",
        choices=(
            "status",
            "startup",
            "recover",
            "reattach",
            "qualify",
            "kickoff",
            "deadline",
            "hold",
            "continue",
            "close",
        ),
    )
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--owner")
    parser.add_argument(
        "--asap", action="store_true", help="Immediately interrupt active turns on hold"
    )
    parser.add_argument("--attempt-id")
    parser.add_argument("--agent-id", help="Recover this verified worker")
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Explicitly restart a healthy worker with a new generation",
    )
    parser.add_argument(
        "--new-chat", action="store_true", help="Request a fresh chat at activation"
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="Reapply a compatible profile to a stopped worker and leave it stopped",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Bound startup or optional qualification in seconds",
    )
    parser.add_argument(
        "--search",
        action="store_true",
        help="Include one authorized web search and fetch in the trial",
    )
    parser.add_argument("--seconds", type=int)
    support_deadline.options(parser)
    args = parser.parse_args(argv)
    support_deadline.validate(parser, args)
    if args.action in ("startup", "recover", "reattach", "qualify", "kickoff"):
        if not args.owner or not args.owner.strip() or args.timeout <= 0:
            parser.error("provide --owner and a positive timeout")
        if args.action == "qualify" and not args.attempt_id:
            parser.error("qualify requires --attempt-id")
        if args.action == "kickoff" and (not args.seconds or args.seconds <= 0):
            parser.error("kickoff requires positive --seconds")
    if args.action == "recover":
        if not args.agent_id or not args.attempt_id:
            parser.error("recover requires --agent-id and --attempt-id")
        if (
            args.seconds is not None
            or args.asap
            or (args.rebuild and (args.refresh or args.new_chat))
        ):
            parser.error("conflicting recovery options")
    elif args.agent_id or args.refresh or args.new_chat or args.rebuild:
        parser.error("worker recovery options require recover")
    if args.search and args.action != "qualify":
        parser.error("trial options require qualify")
    os.umask(0o077)
    try:
        if args.action == "qualify":
            from .qualification import qualify

            _slug(args.attempt_id)
            result = qualify(Deployment.load(args.run_dir), args)
            print(json.dumps(result, sort_keys=True))
            return 0 if result.get("outcome") == "passed" else 1
        with (args.run_dir / "support/operator.lock").open(
            "a", encoding="utf-8"
        ) as lock:
            if args.action == "status":
                from .wave import last_known

                dep = Deployment.load(args.run_dir)
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    print(json.dumps(last_known(dep, "transition in progress")))
                    return 0
            else:
                fcntl.flock(lock, fcntl.LOCK_EX)
                dep = Deployment.load(args.run_dir)
            if args.action == "startup":
                from .startup import startup

                result = startup(dep, args)
            elif args.action == "reattach":
                from .worker_recovery import reattach

                result = reattach(dep, args)
            elif args.action == "recover":
                from .worker_recovery import recover

                result = recover(dep, args)
            else:
                try:
                    result = _transition(dep, args, dep.root / "controller.json")
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                    if args.action != "status":
                        raise
                    result = last_known(dep, "observation unavailable")
        if args.action == "kickoff":
            from .wave import dispatch

            result = dispatch(dep, result)
        if (
            args.action in ("kickoff", "continue")
            and result.get("outcome") != "incomplete"
        ):
            from .service_enrollment import synchronize

            with (args.run_dir / "support/operator.lock").open("a") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX)
                synchronize(dep)
        print(json.dumps(result, sort_keys=True))
        return 1 if result.get("outcome") == "incomplete" else 0
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RuntimeError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        print(
            json.dumps(
                {
                    "outcome": "blocked",
                    "action": args.action,
                    "error": str(error)
                    if isinstance(error, Blocked)
                    else type(error).__name__,
                }
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
