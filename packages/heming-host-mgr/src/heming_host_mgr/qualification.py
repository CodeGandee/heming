"""One bounded optional qualification workflow on the live deployment, independent of kickoff."""

from __future__ import annotations

import argparse
import fcntl
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from heming.lifecycle import Attempt, Readiness, Startup
from heming.plugins.selection import selected
from heming.support import Agent

from .deployment import Deployment, save
from .startup import load_ready
from .support_control import _replace
from .support_inputs import Object, _slug, document, require

_CAPABILITIES = (
    "model",
    "python-env",
    "task",
    "scratch",
    "cccc",
    "stalwart",
    "filesystem",
    "websearch",
)


@contextmanager
def _locked(dep: Deployment) -> Iterator[None]:
    with (dep.root / "operator.lock").open("a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _load(path: Path) -> Attempt:
    return Attempt.model_validate_json(path.read_bytes())


def _record(dep: Deployment, previous: Attempt, **updates: object) -> Attempt:
    report = Attempt.model_validate({**previous.model_dump(), **updates})
    folder = dep.root / "qualification" / _slug(report.attempt_id)
    _replace(folder / "report.json", report.model_dump())
    _replace(dep.root / "qualification.json", report.model_dump())
    return report


def interrupt(dep: Deployment) -> None:
    """Close a pending qualification when kickoff records intent under operator.lock.

    Parameters
    ----------
    dep : Deployment
        Current registration.
    """
    path = dep.root / "qualification.json"
    if path.exists():
        try:
            report = _load(path)
            if report.outcome == "running":
                _record(
                    dep,
                    report,
                    outcome="interrupted",
                    finished=time.time(),
                    detail="kickoff during " + report.detail,
                )
        except (OSError, ValueError):
            return


def _representative(dep: Deployment) -> Agent | None:
    return dep.request.agents[0] if dep.request.agents else None


def _begin(dep: Deployment, args: argparse.Namespace, folder: Path) -> Attempt:
    start = Startup.model_validate(document(dep.root / "startup.json"))
    require(
        start.owner == args.owner
        and start.scope.run_id == dep.request.run_id
        and start.scope.revision == dep.request.revision,
        "wrong operator or run",
    )
    require(not (dep.root / "controller.json").exists(), "kickoff recorded")
    intent = {
        "scope": start.scope.model_dump(),
        "owner": args.owner,
        "timeout": args.timeout,
        "search": args.search,
    }
    latest = dep.root / "qualification.json"
    prior = _load(latest) if latest.exists() else None
    if (folder / "request.json").exists():
        require(
            document(folder / "request.json") == intent, "conflicting qualification"
        )
        if (folder / "report.json").exists():
            saved = _load(folder / "report.json")
            require(
                saved.attempt_id == args.attempt_id and saved.scope == start.scope,
                "wrong qualification",
            )
            if saved.outcome != "running":
                return saved
            require(
                not prior
                or prior.attempt_id == args.attempt_id
                or (prior.outcome != "running" and prior.started <= saved.started),
                "superseded qualification",
            )
            if time.time() >= saved.expires:
                return _record(dep, saved, outcome="timed_out", finished=time.time())
            return _record(dep, saved)
    now = time.time()
    if prior and prior.outcome == "running":
        require(now >= prior.expires, "another qualification is running")
        _record(dep, prior, outcome="timed_out", finished=now)
    require(args.timeout > 0 and now < start.setup_deadline, "setup budget expired")
    if not (folder / "request.json").exists():
        save(folder / "request.json", intent)
    worker = _representative(dep)
    report = Attempt(
        version="v1",
        scope=start.scope,
        attempt_id=args.attempt_id,
        owner=args.owner,
        worker=worker.agent_id if worker else None,
        started=now,
        expires=min(now + args.timeout, start.setup_deadline),
        outcome="running",
        coverage=[],
        untested=list(_CAPABILITIES),
        detail="startup readiness",
    )
    return _record(dep, report)


@dataclass
class _Trial:
    dep: Deployment
    folder: Path
    report: Attempt
    deadline: float

    def check(self) -> None:
        if time.monotonic() >= self.deadline or time.time() >= self.report.expires:
            raise TimeoutError
        require(not (self.dep.root / "controller.json").exists(), "interrupted")

    def stage(self, detail: str, *effects: str, **evidence: object) -> None:
        with _locked(self.dep):
            self.check()
            coverage = list(dict.fromkeys([*self.report.coverage, *effects]))
            if evidence and effects:
                _replace(
                    self.folder / f"{effects[-1]}.json",
                    {"observed": time.time(), **evidence},
                )
            self.report = _record(
                self.dep,
                self.report,
                detail=detail,
                coverage=coverage,
                untested=[k for k in _CAPABILITIES if k not in coverage],
            )

    def ready(self) -> tuple[Readiness, Object]:
        self.check()
        start, ready, host = load_ready(self.dep, self.report.owner)
        require(
            start.scope == self.report.scope
            and not ready.issues
            and sorted(ready.sessions) == sorted(start.roster)
            and all(
                ready.services.get(name) == "active"
                for name in self.dep.request.services
            ),
            "incomplete roster or services",
        )
        return ready, host


def _exercise(trial: _Trial, args: argparse.Namespace) -> None:
    from .qualification_worker import _Journey

    dep = trial.dep
    ready, host = trial.ready()
    worker = _representative(dep)
    require(
        worker is not None and trial.report.worker == worker.agent_id,
        "no representative",
    )
    assert worker
    scope = {
        "sessions": {k: v.model_dump() for k, v in ready.sessions.items()},
        "binding_digest": ready.binding_digest,
    }
    pin = trial.folder / "deployment.json"
    if not pin.exists():
        save(pin, scope)
    require(document(pin) == scope, "worker replacement")
    journey = _Journey(trial, worker, ready.sessions[worker.agent_id], host)
    trial.stage("requested capabilities")
    if args.search:
        journey.authorize_search()
    journey.perform()
    if args.search:
        journey.search()
    findings = selected({"extensions":dep.record.get("task_extensions",[])}).run_audit_hooks(
        "qualification",
        {
            "run_id": dep.request.run_id,
            "registration_id": dep.request.registration_id,
            "attempt_id": trial.report.attempt_id,
            "worker": worker.agent_id,
            "coverage": list(trial.report.coverage),
        },
    )
    for finding in findings:
        require(
            finding.passed,
            f"qualification hook {finding.hook_name}:{finding.check_id} failed",
        )
    trial.stage("idle handoff")
    current, _ = trial.ready()
    require(
        {aid: item.model_dump() for aid, item in current.sessions.items()}
        == scope["sessions"]
        and current.binding_digest == scope["binding_digest"]
        and journey.idle(),
        "session drift or busy worker",
    )


def qualify(dep: Deployment, args: argparse.Namespace) -> Object:
    """Exercise a single live assignment without starting or extending a wave.

    Parameters
    ----------
    dep : Deployment
        Verified host deployment. The caller must not hold the operator lock.
    args : argparse.Namespace
        Explicit operator request containing ``attempt_id``, ``owner``,
        ``timeout``, and optional ``search``.

    Returns
    -------
    dict of str to Any
        Redacted qualification report.
    """
    folder = dep.root / "qualification" / _slug(args.attempt_id)
    with _locked(dep):
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        report = _begin(dep, args, folder)
    if report.outcome != "running":
        return report.model_dump()
    with (folder / "driver.lock").open("a", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return _load(folder / "report.json").model_dump()
        report = _load(folder / "report.json")
        if report.outcome != "running":
            return report.model_dump()
        trial = _Trial(
            dep, folder, report, time.monotonic() + report.expires - time.time()
        )
        try:
            _exercise(trial, args)
            outcome = "passed"
        except (TimeoutError, subprocess.TimeoutExpired):
            outcome = "timed_out"
        except KeyboardInterrupt:
            outcome = "cancelled"
        except (
            ValueError,
            RuntimeError,
            OSError,
            KeyError,
            IndexError,
            TypeError,
            subprocess.SubprocessError,
        ):
            outcome = (
                "incomplete"
                if trial.report.detail
                in {"startup readiness", "requested capabilities"}
                else "failed"
            )
        with _locked(dep):
            current = _load(folder / "report.json")
            if current.outcome != "running":
                return current.model_dump()
            finished = time.time()
            if (dep.root / "controller.json").exists():
                outcome = "interrupted"
            elif finished > report.expires or time.monotonic() >= trial.deadline:
                outcome = "timed_out"
            return _record(
                dep, current, outcome=outcome, finished=finished
            ).model_dump()
