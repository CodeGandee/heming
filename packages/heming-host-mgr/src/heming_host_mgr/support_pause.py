"""Apply authoring holds through public Houmao controls without moving clocks."""

from __future__ import annotations

import fcntl
import hashlib
import json
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from heming.worker_guidance import GATEWAY_PROMPT

from .deployment import Deployment, save
from .support_access import worker_launch
from .support_inputs import (
    Object,
    checked_path,
    document,
    require,
)
from .support_services import _checked, _invoke
from .wave import original_deadline

_GATEWAY_CONCURRENCY = 8


@contextmanager
def member_control(dep: Deployment, aid: str, deadline: float) -> Iterator[None]:
    """Serialize one member's gateway mutations across host processes.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    aid : str
        Recipient agent identifier whose gateway is being changed.
    deadline : float
        Absolute monotonic limit. Never acquire the operator lock inside this
        scope because close and hold take the operator lock first.
    """
    path = checked_path(dep.root / f"gateway-{aid}.lock")
    with path.open("a", encoding="utf-8") as handle:
        while True:
            left = deadline - time.monotonic()
            require(left > 0, "gateway control timeout for " + aid)
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                time.sleep(min(0.05, left))
            else:
                break
        yield


def _batch[T](
    dep: Deployment, state: Object, deadline: float, apply: Callable[[str], T]
) -> dict[str, T]:
    def one(aid: str) -> T:
        with member_control(dep, aid, deadline):
            return apply(aid)

    with ThreadPoolExecutor(max_workers=_GATEWAY_CONCURRENCY) as pool:
        pending = {aid: pool.submit(one, aid) for aid in state["native_bindings"]}
        return {aid: task.result() for aid, task in pending.items()}


def _gateway(
    dep: Deployment, state: Object, aid: str, deadline: float
) -> tuple[Callable[..., Object], Object]:
    from .support_workers import _native_binding

    launch = document(checked_path(dep.run / "launch-receipts" / f"{aid}.json"))
    native = [
        *worker_launch(state["target"]["container_id"], member=aid),
        "houmao-mgr",
        "--print-json",
        "agents",
        "single",
        "--agent-id",
        launch["native_id"],
    ]

    def run(*args: str) -> Object:
        require(time.time() < state["deadline"], "cutoff")
        result: Object = _checked(
            _invoke([*native, *args], deadline), "gateway control"
        )
        return result

    home = run("home")
    status = run("state")
    gen, session = _native_binding(home, status, launch["native_id"])
    expected = state["native_bindings"][aid]
    require(
        gen == expected["generation"] and session == expected["native_session_id"],
        "gateway generation changed",
    )
    return run, status


def _verified(page: Object, expected: Object, *, paused: bool) -> str:
    entries = page["reminders"]
    require(len(entries) == 1, "expected exactly one continuation reminder")
    item = entries[0]
    key = item["reminder_id"]
    require(
        key
        and key == expected.get("reminder_id", key)
        and (paused or page["effective_reminder_id"] == key)
        and item["prompt"] == GATEWAY_PROMPT
        and hashlib.sha256(item["prompt"].encode()).hexdigest() == expected["sha256"]
        and item["mode"] == "repeat"
        and item["interval_seconds"] == expected["interval_seconds"]
        and item["paused"] is paused,
        "unverified continuation reminder",
    )
    return str(key)


def continuation(dep: Deployment, state: Object, aid: str) -> None:
    """Arm one idle gateway continuation after a confirmed kickoff.

    Parameters
    ----------
    dep : Deployment
        Bound host deployment.
    state : dict
        Active wave checkpoint.
    aid : str
        Member agent identifier.
    """
    left = state["deadline"] - time.time()
    require(
        left > 0 and not state["closed"] and not state["held"], "closed reminder window"
    )
    deadline = time.monotonic() + min(45.0, left)
    with member_control(dep, aid, deadline):
        latest = json.loads(checked_path(dep.root / "controller.json").read_bytes())
        require(
            latest["kickoff"] == state["kickoff"]
            and latest["native_bindings"].get(aid) == state["native_bindings"][aid]
            and latest["opened"]
            and not latest["held"]
            and not latest["closed"]
            and latest["epoch"] == 0
            and latest["deadline"] == state["deadline"] > time.time(),
            "closed reminder window",
        )
        _continue_member(dep, state, aid, deadline)


def _continue_member(dep: Deployment, state: Object, aid: str, deadline: float) -> None:
    from .support_control import _replace

    run, _ = _gateway(dep, state, aid, deadline)
    plan = dep.record["instructions"]
    intent = {
        "run_id": dep.request.run_id,
        "agent_id": aid,
        "generation": state["native_bindings"][aid]["generation"],
        "deadline_utc": original_deadline(state),
        "interval_seconds": plan["interval"],
        "sha256": plan["workers"][aid]["reminder"],
    }
    prompt = checked_path(dep.root / "reminders" / f"{aid}.md").read_bytes()
    require(
        prompt == GATEWAY_PROMPT.encode()
        and hashlib.sha256(prompt).hexdigest()
        == intent["sha256"]
        == state["guidance"]["workers"][aid]["materials"]["reminder"]
        and intent["interval_seconds"]
        == state["guidance"]["workers"][aid]["materials"]["interval"],
        "changed reminder",
    )
    receipt = checked_path(dep.root / f"reminder-{aid}.json")
    cmd = ("gateway", "reminders")
    page = run(*cmd, "list")
    if receipt.exists():
        saved = document(receipt)
        require(
            all(saved.get(k) == v for k, v in intent.items()), "changed reminder scope"
        )
        intent = saved
    else:
        require(not page["reminders"], "existing reminder before dispatch")
        save(receipt, intent)
        _create_reminder(run, intent)
        page = run(*cmd, "list")
    key = _verified(page, intent, paused=False)
    if "reminder_id" not in intent:
        _replace(receipt, {**intent, "reminder_id": key})


def _create_reminder(
    run: Callable[..., Object], intent: Object, *, replacement: str | None = None
) -> None:
    seconds = str(intent["interval_seconds"])
    run(
        "gateway",
        "reminders",
        "create",
        "--title",
        replacement or "Check current reminders",
        "--mode",
        "repeat",
        "--prompt",
        GATEWAY_PROMPT,
        "--ranking",
        "0",
        "--start-after-seconds",
        seconds,
        "--interval-seconds",
        seconds,
        *(["--paused"] if replacement else []),
    )


def _restore_reminder(
    run: Callable[..., Object],
    page: Object,
    snapshot: Path,
    prior: Object,
    expected: Object,
    previous: str,
    generation: str,
) -> tuple[str, bool]:
    from .support_control import _replace

    require(
        generation != previous
        and prior.get("generation") == previous
        and len(prior["reminders"]) == 1,
        "missing held reminder evidence",
    )
    old, paused = next(iter(prior["reminders"].items()))
    require(
        old
        and isinstance(paused, bool)
        and (expected["generation"] == generation or expected["reminder_id"] == old),
        "changed held reminder",
    )
    if "replacing" not in prior:
        require(
            expected["generation"] == previous
            and page["reminders"] == []
            and page["effective_reminder_id"] is None,
            "unverified empty gateway",
        )
        title = f"Check current reminders ({uuid4().hex})"
        prior["replacing"] = {"generation": generation, "title": title}
        _replace(snapshot, prior)
        _create_reminder(run, expected, replacement=title)
        page = run("gateway", "reminders", "list")
    pending = prior["replacing"]
    require(
        pending["generation"] == generation
        and len(page["reminders"]) == 1
        and page["reminders"][0].get("title") == pending["title"]
        and page["effective_reminder_id"]
        in (None, page["reminders"][0]["reminder_id"]),
        "unconfirmed paused reminder",
    )
    replacement = dict(expected)
    if expected["generation"] == previous:
        del replacement["reminder_id"]
    key = _verified(page, replacement, paused=True)
    require(key != old, "changed replacement reminder")
    return key, paused


def rebind_reminder(
    dep: Deployment, state: Object, aid: str, previous: str, until: float
) -> None:
    """Verify the paused reminder or restore it on an empty replacement gateway.

    Parameters
    ----------
    dep : Deployment
        Locked host deployment.
    state : dict
        Held wave with newly verified worker bindings.
    aid : str
        Selected worker agent identifier.
    previous : str
        Prior native generation identifier.
    until : float
        Absolute monotonic deadline in seconds.
    """
    from .support_control import _replace

    require(state["held"] and not state["closed"], "hold required for reminders")
    run, _ = _gateway(dep, state, aid, until)
    generation = state["native_bindings"][aid]["generation"]
    receipt = checked_path(dep.root / f"reminder-{aid}.json")
    snapshot = checked_path(dep.root / f"held-{state['epoch']}-{aid}.json")
    page = run("gateway", "reminders", "list")
    reminders = {r["reminder_id"]: r["paused"] for r in page["reminders"]}
    expected = document(receipt) if receipt.exists() else {}
    prior = document(snapshot) if snapshot.exists() else {}
    key = ""
    if expected:
        require(
            expected["agent_id"] == aid
            and expected["run_id"] == dep.request.run_id
            and expected["deadline_utc"] == original_deadline(state)
            and expected["generation"] in (previous, generation)
            and expected["sha256"]
            == state["guidance"]["workers"][aid]["materials"]["reminder"]
            and expected["interval_seconds"]
            == state["guidance"]["workers"][aid]["materials"]["interval"]
            and expected.get("reminder_id")
            and expected["sha256"]
            == hashlib.sha256(GATEWAY_PROMPT.encode()).hexdigest(),
            "changed recovery reminder",
        )
        if not reminders or "replacing" in prior:
            key, paused = _restore_reminder(
                run, page, snapshot, prior, expected, previous, generation
            )
            _replace(
                receipt, {**expected, "generation": generation, "reminder_id": key}
            )
            _replace(snapshot, {"generation": generation, "reminders": {key: paused}})
            return
        require(expected["reminder_id"] in reminders, "changed recovery reminder")
        key = _verified(page, expected, paused=reminders[expected["reminder_id"]])
    else:
        require(not reminders and "replacing" not in prior, "unknown recovery reminder")
    if snapshot.exists():
        require(
            prior["generation"] in (previous, generation)
            and reminders.keys() == prior["reminders"].keys(),
            "changed held reminder",
        )
    else:
        prior = {"generation": previous, "reminders": reminders}
        save(snapshot, prior)
    if expected:
        if not reminders[key]:
            run("gateway", "reminders", "set", "--reminder-id", key, "--paused")
        _verified(run("gateway", "reminders", "list"), expected, paused=True)
        _replace(receipt, {**expected, "generation": generation})
    _replace(snapshot, {**prior, "generation": generation})


def stop_continuation(dep: Deployment, state: Object) -> None:
    """Remove run-owned reminders on early close while the verified target lives.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    state : dict
        Confirmed closed wave checkpoint.
    """
    left = state["deadline"] - time.time()
    if left <= 0:
        return
    deadline = time.monotonic() + min(45.0, left)

    def stop(aid: str) -> None:
        receipt = checked_path(dep.root / f"reminder-{aid}.json")
        stopped = checked_path(dep.root / f"reminder-stopped-{aid}.json")
        if not receipt.exists() or stopped.exists() or time.time() >= state["deadline"]:
            return
        expected = document(receipt)
        require(
            expected["generation"] == state["native_bindings"][aid]["generation"]
            and expected["deadline_utc"] == original_deadline(state)
            and expected["agent_id"] == aid
            and expected["run_id"] == dep.request.run_id,
            "changed reminder scope",
        )
        run, _ = _gateway(dep, state, aid, min(deadline, time.monotonic() + 15.0))
        cmd = ("gateway", "reminders")
        page = run(*cmd, "list")
        if page["reminders"]:
            key = _verified(page, expected, paused=page["reminders"][0]["paused"])
            run(*cmd, "remove", "--reminder-id", key)
            require(not run(*cmd, "list")["reminders"], "reminder still active")
        save(stopped, {"scope": expected, "removed_at": time.time()})

    _batch(dep, state, deadline, stop)


def synchronize(dep: Deployment, state: Object, *, asap: bool = False) -> Object:
    """Pause or restore only previously active reminders for this hold epoch.

    Parameters
    ----------
    dep : Deployment
        Pinned host deployment.
    state : dict
        Already committed controller state.
    asap : bool, optional
        Request immediate interruption independently of delivery or acknowledgements.

    Returns
    -------
    dict of str to Any
        Per-member hold synchronization outcomes.
    """
    epoch = state["epoch"]
    held = state["held"]
    cutoff = state["deadline"]
    require(not state["closed"] and time.time() < cutoff, "wave closed")
    deadline = time.monotonic() + min(60.0, cutoff - time.time())

    def update(aid: str) -> Object:
        run, status = _gateway(dep, state, aid, deadline)
        gen = state["native_bindings"][aid]["generation"]
        interrupted = False
        if held and asap and status["turn"]["active_turn_id"]:
            run("control", "interrupt", "--no-pause-reminders")
            interrupted = True
        cmd = ("gateway", "reminders")
        path = checked_path(
            dep.root / f"held-{epoch if held else epoch - 1}-{aid}.json"
        )

        def active() -> dict[str, bool]:
            return {
                r["reminder_id"]: r["paused"] for r in run(*cmd, "list")["reminders"]
            }

        before = active()
        receipt = checked_path(dep.root / f"reminder-{aid}.json")
        if receipt.exists():
            expected = document(receipt)
            require(
                expected.get("reminder_id") in before
                and expected["generation"] == gen
                and expected["run_id"] == dep.request.run_id
                and expected["agent_id"] == aid
                and expected["deadline_utc"] == original_deadline(state)
                and expected["sha256"]
                == state["guidance"]["workers"][aid]["materials"]["reminder"]
                and expected["interval_seconds"]
                == state["guidance"]["workers"][aid]["materials"]["interval"],
                "continuation reminder missing or changed",
            )
            _verified(
                run(*cmd, "list"), expected, paused=before[expected["reminder_id"]]
            )
        if held and not path.exists():
            save(path, {"generation": gen, "reminders": before})
        prior = document(path)
        require(
            prior["generation"] == gen and before.keys() == prior["reminders"].keys(),
            "held reminder drift",
        )
        desired = {k: held or v for k, v in prior["reminders"].items()}
        for key, paused in desired.items():
            if before[key] != paused:
                run(
                    *cmd,
                    "set",
                    "--reminder-id",
                    key,
                    "--paused" if paused else "--no-paused",
                )
        require(active() == desired, "unconfirmed reminder control")
        return {"interrupted": interrupted, "held": held}

    return _batch(dep, state, deadline, update)
