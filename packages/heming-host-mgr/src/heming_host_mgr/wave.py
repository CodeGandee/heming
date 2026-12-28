"""Durable wave intents and independent delivery to available recipients."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import time
from datetime import datetime
from pathlib import Path

from heming.lifecycle import Kickoff

from .deployment import Deployment
from .support_inputs import Blocked, Object, checked_path, digest, document, require
from .worker_prompts import KICKOFF

NS = 1_000_000_000


def boot_id() -> str:
    """Return the host kernel boot identifier."""
    path = Path("/proc/sys/kernel/random/boot_id")
    if path.is_file():
        return path.read_text(encoding="utf-8").strip()
    return "unknown"


def boot_ns() -> int:
    """Return monotonic host boot clock time in nanoseconds."""
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def original_deadline(state: Object) -> float:
    """Read the immutable deadline recorded when this wave was dispatched.

    Parameters
    ----------
    state : dict
        Wave controller checkpoint.

    Returns
    -------
    float
        Original UTC deadline timestamp.
    """
    return float(state.get("kickoff", {}).get("deadline_utc", state["deadline"]))


def open_wave(
    dep: Deployment, args: argparse.Namespace, state: Object, native: Object, path: Path
) -> Object:
    """Reconcile an authenticated wave start without consulting trial results.

    Parameters
    ----------
    dep : Deployment
        Verified host deployment.
    args : argparse.Namespace
        Operator request containing ``owner`` and ``seconds``.
    state : dict
        Current controller ledger.
    native : dict
        Current local cohort snapshot.
    path : Path
        Durable checkpoint path (``controller.json``).

    Returns
    -------
    dict of str to Any
        Opened and armed wave checkpoint.
    """
    from .startup import load_ready
    from .support_control import _arm, _replace

    start, ready, host = load_ready(dep, args.owner)
    scope = start.scope
    require(args.seconds and args.seconds > 0, "positive seconds required")
    if state:
        require(
            state.get("scope") == scope.model_dump()
            and state["seconds"] == args.seconds
            and not state.get("closed")
            and not state.get("held")
            and not state.get("epoch")
            and state["native_bindings"] == host["native_bindings"]
            and state["guidance"]["binding_digest"] == ready.binding_digest
            and state["deadline"] > time.time(),
            "conflicting wave or closed cutoff",
        )
        wire = Kickoff.model_validate(state["kickoff"])
        wire.verify(start)
        require(
            wire.deadline_utc == state["started"] + state["seconds"]
            and wire.wave_id == state["job_id"],
            "changed wave",
        )
    else:
        require(
            not native["cohort"]["deadline"] and not native["cohort"]["active"],
            "existing active wave",
        )
        prompts = {
            aid: digest(dep.root / "prompts" / (aid + ".md")) for aid in start.roster
        }
        require(
            all(
                v
                == hashlib.sha256(KICKOFF.encode()).hexdigest()
                == host["guidance"]["workers"][aid]["materials"]["kickoff"]
                for aid, v in prompts.items()
            ),
            "unapproved kickoff material",
        )
        started = time.time()
        wire = Kickoff(
            version="v1",
            run_id=scope.run_id,
            registration_id=scope.registration_id,
            revision=scope.revision,
            generation=scope.generation,
            roster=start.roster,
            owner=args.owner,
            wave_id="authoring-cohort-" + scope.run_id,
            deadline_utc=started + args.seconds,
        )
        state = {
            "scope": scope.model_dump(),
            "run_id": scope.run_id,
            "revision": scope.revision,
            "owner": args.owner,
            "native_bindings": host["native_bindings"],
            "prompts": prompts,
            "guidance": host["guidance"],
            "target": {
                "kind": "worker-cohort",
                "container_id": scope.container_id,
                "started_at": scope.container_started_at,
                "labels": {
                    "heming.run": scope.run_id,
                    "heming.registration": scope.registration_id,
                    "heming.generation": str(scope.generation),
                },
            },
            "started": started,
            "seconds": args.seconds,
            "deadline": wire.deadline_utc,
            "deadline_revision": 0,
            "boot_id": boot_id(),
            "deadline_boot_ns": boot_ns() + args.seconds * NS,
            "job_id": wire.wave_id,
            "generation": scope.generation,
            "kickoff": wire.model_dump(),
            "epoch": 0,
            "held": False,
            "closed": False,
            "opened": False,
        }
        _replace(path, state)
    if (dep.root / "qualification.json").is_file():
        from .qualification import interrupt

        interrupt(dep)
    _arm(dep, state, path)
    if not state["opened"]:
        require(time.time() < state["deadline"], "cutoff elapsed")
        state["opened"] = True
        _replace(path, state)
    return state


def local_snapshot(dep: Deployment) -> Object:
    """Project the durable wave checkpoint without requiring external services.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.

    Returns
    -------
    dict of str to Any
        Normalized cohort admission snapshot.
    """
    path = dep.root / "controller.json"
    state = document(path) if path.exists() else {}
    deadline = state["deadline"] if state.get("opened") else 0
    return {
        "revision": dep.request.revision,
        "cohort": {
            "deadline": deadline,
            "deadline_revision": state.get("deadline_revision", 0),
            "held": state.get("held", False),
            "epoch": state.get("epoch", 0),
            "active": bool(deadline > time.time() and not state.get("closed")),
        },
        "operations": {},
        "kickoff": state.get("kickoff"),
    }


def progress(dep: Deployment) -> Object:
    """Read redacted setup, optional trial and dispatch summaries without live probes.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.

    Returns
    -------
    dict of str to Any
        Aggregated operator progress summary.
    """
    reports: Object = {}
    for key in ("startup-progress", "readiness", "qualification", "dispatch"):
        path = checked_path(dep.root / (key + ".json"))
        if path.exists():
            reports[key] = json.loads(path.read_bytes())
    prep = checked_path(dep.root / "preparation.json")
    if prep.is_file():
        reports["preparation"] = document(prep)["durations_s"]
    reports.setdefault("qualification", {"outcome": "skipped"})
    if (dep.root / "startup.json").is_file():
        from .startup import current_observation

        start = document(dep.root / "startup.json")
        scope = start["scope"]
        reports["supervision"] = {
            "setup_deadline": start["setup_deadline"],
            "generation": scope["generation"],
        }
        snapshot = reports.get("startup-progress")
        if snapshot and (
            snapshot.get("scope") != scope
            or snapshot.get("started") != start["started"]
        ):
            reports.pop("startup-progress")
            reports["stale"] = True
        if not current_observation(start, snapshot or {}, reports.get("readiness", {})):
            reports.pop("readiness", None)
            reports["stale"] = True
        if "readiness" in reports:
            ledger = dep.root / "controller.json"
            end = document(ledger)["started"] if ledger.exists() else time.time()
            began = reports["readiness"]["observed_at"]
            trials = 0.0
            for trial in (dep.root / "qualification").glob("*/report.json"):
                attempt = document(checked_path(trial))
                if attempt.get("scope") == scope:
                    trials += max(
                        0.0,
                        min(end, attempt.get("finished") or end, attempt["expires"])
                        - max(began, attempt["started"]),
                    )
            reports["elapsed_s"] = {
                "startup_with_retries": max(0.0, began - start["started"]),
                "qualification": trials,
                "operator_wait": max(0.0, end - began - trials),
            }
    pending = checked_path(dep.root / "worker-recovery.json")
    ledger = checked_path(dep.root / "controller.json")
    if ledger.exists() and (stopped := document(ledger).get("stopped_worker")):
        reports.pop("readiness", None)
        reports["stale"] = True
        reports["stopped_worker"] = stopped
    if pending.is_file():
        record = document(pending)
        reports.pop("readiness", None)
        reports["stale"] = True
        reports["pending_recovery"] = {
            key: record[key] for key in ("agent_id", "attempt_id", "action")
        }
        if record.get("cleanup_uncertain") is True:
            reports["pending_recovery"]["cleanup_uncertain"] = True
    return reports


def last_known(dep: Deployment, reason: str) -> Object:
    """Report durable progress without presenting a disconnected view as current.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    reason : str
        Concise staleness explanation.

    Returns
    -------
    dict of str to Any
        Stale progress summary.
    """
    path = dep.root / "controller.json"
    return {
        **progress(dep),
        "wave": document(path) if path.is_file() else {},
        "native": None,
        "stale": True,
        "reason": reason,
    }


def dispatch(dep: Deployment, state: Object) -> Object:
    """Dispatch kickoff once to each verified target outside the controller lock.

    Parameters
    ----------
    dep : Deployment
        Live host deployment.
    state : dict
        Original committed wave checkpoint.

    Returns
    -------
    dict of str to Any
        Wave summary augmented with ``dispatch`` metrics and ``outcome``.
    """
    from .support_control import _kickoff, _replace
    from .support_workers import _check_roster

    retry_until = min(state["deadline"], time.time() + 20.0)

    def send(aid: str) -> str:
        try:
            while True:
                try:
                    _kickoff(dep, state, dep.root / "prompts", only=aid)
                    return "accepted"
                except Blocked as busy:
                    if str(busy) != "worker still busy" or time.time() >= retry_until:
                        raise
                    time.sleep(0.5)
        except (
            ValueError,
            KeyError,
            OSError,
            RuntimeError,
            subprocess.SubprocessError,
        ) as exc:
            return str(exc) if isinstance(exc, Blocked) else "unresolved delivery"

    roster = list(state["prompts"])
    statuses = dict(zip(roster, _check_roster(roster, send, startup=True), strict=True))
    times: list[float] = []
    queued: list[str] = []
    pending: dict[str, str] = {}
    for aid, detail in statuses.items():
        path = dep.root / f"kickoff-{aid}.json"
        receipt = document(path) if path.exists() else {}
        if (
            receipt.get("operation_id")
            and receipt.get("accepted_at")
            and receipt.get("deadline_utc") == original_deadline(state)
        ):
            times.append(receipt["accepted_at"])
            if receipt.get("dispatch") == "queued":
                queued.append(aid)
        elif detail == "accepted":
            detail = "unconfirmed acceptance"
        if detail != "accepted":
            pending[aid] = detail
    start_ts = datetime.fromisoformat(state["target"]["started_at"]).timestamp()
    report: Object = {
        "requested": len(roster),
        "accepted": len(times),
        "pending": pending,
        "queued": queued,
        "first_from_container_s": min(times) - start_ts if times else None,
        "deadline": state["deadline"],
        "first_accepted_at": min(times, default=None),
        "last_accepted_at": max(times, default=None)
        if len(times) == len(roster)
        else None,
        "elapsed_from_container_s": (
            max(times) - start_ts if len(times) == len(roster) else None
        ),
        "dispatch_s": (max(times) - state["started"] if times else None),
    }
    _replace(dep.root / "dispatch.json", report)
    return {
        **state,
        "dispatch": report,
        "outcome": "incomplete" if pending else "started",
    }
