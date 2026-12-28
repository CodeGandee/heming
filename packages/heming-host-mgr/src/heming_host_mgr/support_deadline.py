"""Project authenticated deadline amendments onto the host's existing wave."""

from __future__ import annotations

import argparse
import json
import math
import re
import subprocess
import time
from datetime import datetime
from pathlib import Path

from heming.campaign import UdsClientError, uds_request
from heming.mgr.admin_auth import admin_token

from .deployment import Deployment
from .support_inputs import Blocked, Object, checked_path, require
from .wave import original_deadline

_NS = 1_000_000_000


def _extension(value: str) -> int:
    match = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", value)
    if match:
        hours, minutes, seconds = (int(v or 0) for v in match.groups())
        total = hours * 3600 + minutes * 60 + seconds
        if 0 < total < 253402300799:
            return total
    raise argparse.ArgumentTypeError("provide a positive duration such as 2h18m")


def _absolute(value: str) -> float:
    if re.fullmatch(
        r"\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(?:\.\d+)?(?:[Zz]|[+-]\d\d:[0-5]\d)",
        value,
    ):
        try:
            stamp = datetime.fromisoformat(value.upper()).timestamp()
            if 0 < stamp < 253402300799:
                return stamp
        except (OSError, ValueError, OverflowError):
            pass
    raise argparse.ArgumentTypeError("provide an RFC 3339 timestamp with time zone")


def options(parser: argparse.ArgumentParser) -> None:
    """Register private deadline read and amendment arguments.

    Parameters
    ----------
    parser : argparse.ArgumentParser
        Target argument parser for ``heming-host-mgr run control``.
    """
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--extend",
        type=_extension,
        metavar="2h18m",
        help="Add to the current authoring limit",
    )
    group.add_argument(
        "--set",
        dest="set_deadline",
        type=_absolute,
        metavar="RFC3339",
        help="Set the absolute limit with a time zone",
    )
    parser.add_argument("--reason", help="Audit reason for the deadline change")
    parser.add_argument(
        "--expected-revision", type=int, help="Current deadline revision"
    )


def validate(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Validate the amendment inputs before loading a run or reading credentials.

    Parameters
    ----------
    parser : argparse.ArgumentParser
        Parser used to raise usage errors.
    args : argparse.Namespace
        Parsed CLI namespace.
    """
    change = args.extend is not None or args.set_deadline is not None
    if args.action != "deadline":
        if change or args.reason is not None or args.expected_revision is not None:
            parser.error("deadline options require the deadline action")
        return
    if args.seconds is not None or args.asap or args.attempt_id is not None:
        parser.error("deadline only accepts deadline options")
    if change:
        if not (
            args.owner
            and args.owner.strip()
            and args.reason
            and args.reason.strip()
            and args.expected_revision is not None
            and args.expected_revision >= 0
        ):
            parser.error(
                "a change requires --owner, --reason and a nonnegative --expected-revision"
            )
    elif args.reason is not None or args.expected_revision is not None:
        parser.error("an amendment requires --set or --extend")


def _manager(dep: Deployment, body: Object | None = None) -> Object:
    result = uds_request(
        dep.manager_socket("admin"),
        "PUT" if body is not None else "GET",
        "/v1/lifecycle/deadline",
        body,
        token=admin_token(dep.run),
        timeout_s=30.0,
    ).body
    require(
        type(result.get("revision")) is int
        and result["revision"] >= 0
        and result.get("phase")
        in {"prepared", "active", "hold", "closed", "expired", "pending"}
        and type(result.get("recovery_required")) is bool,
        "invalid manager deadline",
    )
    return result


def _identity(dep: Deployment, state: Object, view: Object) -> None:
    require(
        state.get("opened")
        and state["run_id"] == dep.request.run_id
        and state["revision"] == dep.request.revision
        and state["kickoff"]["wave_id"] == state["job_id"]
        and view["original_deadline_utc"] == original_deadline(state)
        and view["revision"] >= state.get("deadline_revision", 0),
        "missing or conflicting wave identity",
    )


def _project(dep: Deployment, path: Path, state: Object, view: Object) -> None:
    from .support_control import _publish, _replace, _supervise

    _identity(dep, state, view)
    require(view["phase"] != "pending", "deadline amendment pending")
    cutoff = view["enforced_deadline_utc"]
    revision = view["revision"]
    require(
        type(cutoff) in (int, float)
        and math.isfinite(cutoff)
        and cutoff > 0
        and (view["recovery_required"] or cutoff == view["deadline_utc"]),
        "invalid effective cutoff",
    )
    if revision == state.get("deadline_revision", 0):
        require(state["deadline"] == cutoff, "deadline drift")
        return
    if view["recovery_required"]:
        require(view["phase"] in {"expired", "closed"}, "invalid expired correction")
        if cutoff == state["deadline"]:
            return
    require(
        not state.get("drain")
        and (
            not state["closed"]
            or (state.get("pending_close") and view["phase"] == "closed")
        ),
        "enforcement already closed",
    )
    observed = _supervise(dep, state, "status")
    require(
        observed["cohort"] == state["job_id"]
        and observed["armed"]
        and not observed["preflight"]
        and observed["policy_digest"] == state["supervision"]["policy_digest"]
        and observed["original_cutoff"] == original_deadline(state)
        and observed["cutoff"] == cutoff
        and (
            observed["revision"] == revision
            or (view["recovery_required"] and observed["revision"] < revision)
        ),
        "watchdog deadline differs from manager",
    )
    if view["phase"] in {"active", "hold"}:
        require(observed["authoring"] and cutoff > time.time(), "worker cutoff reached")
    state["deadline_boot_ns"] += round((cutoff - state["deadline"]) * _NS)
    state.update(
        deadline=cutoff, deadline_revision=observed["revision"], supervision=observed
    )
    if view["phase"] in {"active", "hold"}:
        require(
            not state["closed"] and state["held"] == (view["phase"] == "hold"),
            "inconsistent authoring phase",
        )
    _publish(dep, state)
    _replace(path, state)


def notice_cutoff(dep: Deployment, wave: Object) -> float:
    """Check the current delivery window without changing the host checkpoint.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    wave : dict
        Current wave checkpoint.

    Returns
    -------
    float
        Authoritative enforced UTC cutoff timestamp.
    """
    view = _manager(dep)
    _identity(dep, wave, view)
    require(
        view["phase"] in {"active", "hold"}
        and not view["recovery_required"]
        and view["enforced_deadline_utc"] == view["deadline_utc"]
        and (view["phase"] == "hold") == wave["held"],
        "notice after cutoff or unconfirmed authoring",
    )
    return float(view["enforced_deadline_utc"])


def refresh(dep: Deployment, path: Path) -> Object | None:
    """Project a confirmed amendment or return its unresolved intent.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    path : Path
        Path to ``controller.json``.

    Returns
    -------
    dict or None
        Pending deadline view if unresolved, otherwise ``None``.
    """
    if path.exists():
        state = json.loads(path.read_bytes())
        if state.get("kickoff") and state.get("opened"):
            view = _manager(dep)
            if view["phase"] == "prepared" and not state.get("deadline_revision"):
                return None
            if view["phase"] == "pending":
                _identity(dep, state, view)
                return view
            _project(dep, path, state, view)
    return None


def pending_control(
    dep: Deployment, path: Path, args: argparse.Namespace, view: Object
) -> Object:
    """Allow observation and explicit shutdown without certifying a partial revision.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    path : Path
        Path to ``controller.json``.
    args : argparse.Namespace
        Parsed control command arguments.
    view : dict
        Pending deadline view returned by the manager.

    Returns
    -------
    dict of str to Any
        Incomplete status or closeout summary.
    """
    from .support_control import _publish, _replace, _supervise
    from .support_pause import stop_continuation
    from .wave import last_known

    if args.action == "status":
        return {
            **last_known(dep, "deadline amendment pending"),
            "deadline": view,
            "outcome": "incomplete",
        }
    require(args.action == "close", "deadline amendment pending")
    state = json.loads(path.read_bytes())
    _identity(dep, state, view)
    require(args.owner and args.owner == state["owner"], "controller owner")
    confirmed = view["enforced_deadline_utc"]
    windows = {
        view["revision"]: confirmed,
        view["revision"] + 1: view["pending"]["deadline_utc"],
    }
    watch = _supervise(dep, state, "status")
    require(
        watch["cohort"] == state["job_id"]
        and watch["original_cutoff"] == original_deadline(state)
        and watch["policy_digest"] == state["supervision"]["policy_digest"]
        and watch["cutoff"] == windows.get(watch["revision"])
        and watch["armed"]
        and not watch["preflight"],
        "unverified pending supervision",
    )
    evidence: Object = {"watchdog_cutoff": watch["cutoff"]}
    state["pending_close"] = evidence
    _replace(path, state)
    try:
        state["closed"] = True
        _replace(path, state)
        _publish(dep, {**state, "deadline": confirmed})
    finally:
        try:
            stop_continuation(dep, {**state, "deadline": watch["cutoff"]})
        finally:
            stopped = _supervise(dep, state, "close")
            require(not stopped["authoring"], "watchdog closure unconfirmed")
    return {"outcome": "incomplete", "wave": state, "deadline": view}


def _target(dep: Deployment, args: argparse.Namespace, view: Object) -> float:
    from .support_control import _replace

    expected = args.expected_revision
    if args.set_deadline is not None:
        return float(args.set_deadline)
    path = checked_path(dep.root / f"deadline-base-{expected}.json")
    if path.is_file():
        saved = json.loads(path.read_bytes())
        require(
            saved["run_id"] == dep.request.run_id
            and saved["expected_revision"] == expected
            and saved["original_deadline_utc"] == view["original_deadline_utc"],
            "foreign extension base",
        )
        base = saved["deadline_utc"]
    else:
        require(expected == view["revision"], "stale deadline revision")
        base = view["deadline_utc"]
        _replace(
            path,
            {
                "run_id": dep.request.run_id,
                "original_deadline_utc": view["original_deadline_utc"],
                "expected_revision": expected,
                "deadline_utc": base,
            },
        )
    return float(base) + int(args.extend)


def control(dep: Deployment, path: Path, args: argparse.Namespace) -> Object:
    """Read or amend the deadline under the host operator lock.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    path : Path
        Path to ``controller.json``.
    args : argparse.Namespace
        Validated deadline command options.

    Returns
    -------
    dict of str to Any
        Current or updated deadline view.
    """
    view = _manager(dep)
    change = args.set_deadline is not None or args.extend is not None
    state = json.loads(path.read_bytes()) if path.is_file() else {}
    if change:
        _identity(dep, state, view)
        require(args.owner == state["owner"], "controller owner")
        if view["phase"] != "pending" and args.expected_revision == view["revision"]:
            _project(dep, path, state, view)
        target = _target(dep, args, view)
        body = {
            "deadline_utc": target,
            "expected_revision": args.expected_revision,
            "reason": args.reason.strip(),
        }
        if view.get("pending"):
            require(view["pending"] == body, "another deadline amendment is pending")
        try:
            view = _manager(dep, body)
        except (UdsClientError, OSError) as error:
            if isinstance(error, UdsClientError) and error.status_code in (
                400,
                401,
                403,
                409,
            ):
                raise Blocked(
                    "deadline rejected, verify revision and live supervision"
                ) from None
            return {
                "outcome": "incomplete",
                "deadline_utc": target,
                "expected_revision": args.expected_revision,
            }
        if view["phase"] != "pending":
            require(
                view["revision"] == args.expected_revision + 1
                and view["deadline_utc"] == target,
                "unconfirmed deadline amendment",
            )
    if view["phase"] == "pending":
        return {**view, "outcome": "incomplete"}
    if view["phase"] != "prepared":
        try:
            _project(dep, path, state, view)
        except (
            OSError,
            ValueError,
            RuntimeError,
            subprocess.SubprocessError,
            KeyError,
        ):
            return {
                **view,
                "outcome": "incomplete",
                "error": "unconfirmed host projection",
            }
    return view
