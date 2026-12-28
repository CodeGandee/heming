"""Run host-only fleet support stages from the selected Docker host."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from uuid import uuid4

from heming.support_installation import ENV_PREFIX

from .deployment import Deployment, save
from .support_inputs import (
    Blocked,
    Object,
    checked_path,
    digest,
    require,
)
from .support_services import provision, up


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="heming-host-mgr support", description=__doc__
    )
    sub = parser.add_subparsers(dest="action", required=True)
    for action in (
        "up",
        "provision",
        "prepare",
        "mounts",
        "attach",
        "inspect",
        "announce",
        "notice-status",
        "operator-inbox",
        "assess",
        "down",
    ):
        cmd = sub.add_parser(action)
        cmd.add_argument("--run-dir", required=True, type=Path)
        cmd.add_argument("--timeout", type=int)
        if action == "announce":
            cmd.add_argument("--notice-id", required=True)
            cmd.add_argument("--body-file", type=Path, required=True)
            cmd.add_argument("--ack", action="store_true")
            cmd.add_argument("--probe", action="store_true")
            cmd.add_argument("--target")
            cmd.add_argument("--channel", choices=("cccc", "filesystem", "stalwart"))
            cmd.add_argument("--reply-to")
            cmd.add_argument("--request-id")
        if action == "notice-status":
            cmd.add_argument("--notice-id")
            cmd.add_argument("--retry-unsent", action="store_true")
        if action in ("assess", "down"):
            cmd.add_argument("--evidence", type=Path, required=True)
    return parser


def _log(path: Path, event: Object) -> None:
    with path.open("a", encoding="utf-8") as stream:
        os.fchmod(stream.fileno(), 0o600)
        fcntl.flock(stream, fcntl.LOCK_EX)
        stream.write(json.dumps({"time": time.time(), **event}, sort_keys=True) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def _paths(args: argparse.Namespace, run: Path) -> tuple[Path, Object]:
    if args.action == "down":
        dep = Deployment.load(run, teardown=True)
        return checked_path(dep.record["logs"]), {}
    record = run / "support/deployment.json"
    return (
        checked_path(json.loads(record.read_bytes())["logs"])
        if record.exists()
        else run / "logs",
        {},
    )


def _execute(args: argparse.Namespace, run: Path, logs: Path, inputs: Object) -> Object:
    del logs, inputs
    with (run / "support/operator.lock").open("a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        dep = Deployment.load(run, teardown=args.action == "down")
        seconds = (
            args.timeout
            if args.timeout is not None
            else int(dep.env.get(f"{ENV_PREFIX}SETUP_SECONDS", "300"))
        )
        require(seconds > 0, "timeout")
        deadline = time.monotonic() + seconds
        if args.action == "up":
            require(
                dep.env or dep.record.get("executors"),
                "inspection has no services to start",
            )
            return up(dep, deadline)
        if args.action == "prepare":
            from .preparation import prepare

            return prepare(dep, deadline)
        if args.action == "provision":
            return provision(dep, deadline)
        if args.action in {"announce", "notice-status", "operator-inbox"}:
            from .support_notices import execute

            return execute(dep, deadline, args)
        if args.action in {"mounts", "attach", "inspect"}:
            from .support_workers import inspect_workers, worker_plan

            if args.action == "mounts":
                return worker_plan(dep, deadline)
            observed = inspect_workers(dep, deadline, attach=args.action == "attach")
            if args.action == "inspect":
                receipt = dep.root / "receipts" / f"inspection-{uuid4().hex}.json"
                save(receipt, observed)
                observed["inspection"] = {
                    "ref": receipt.name,
                    "sha256": digest(receipt),
                }
            return observed
        from .support_checks import check

        return check(dep, deadline, args.action, args.evidence)


def main(argv: Sequence[str] | None = None) -> int:
    """Record a stage attempt and emit one redacted machine-readable result.

    Parameters
    ----------
    argv : Sequence of str or None, optional
        Host command options, or the process arguments by default.

    Returns
    -------
    int
        Zero only when the requested stage completed.
    """
    args = _parser().parse_args(argv)
    run = args.run_dir.absolute()
    result: Object = {"stage": args.action, "run_dir": str(run), "outcome": "blocked"}
    log = None
    try:
        run = checked_path(run)
        logs, inputs = _paths(args, run)
        logs.mkdir(mode=0o700, parents=True, exist_ok=True)
        log = logs / "host-support.jsonl"
        require(not log.is_symlink(), "redirected log")
        result["log"] = str(log)
        _log(log, {**result, **inputs, "outcome": "started"})
        result.update(_execute(args, run, logs, inputs))
        result["outcome"] = "complete"
    except Blocked as exc:
        result["failure"] = str(exc)
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as exc:
        result["failure"] = type(exc).__name__
        if isinstance(exc, OSError) and exc.filename:
            result["path"] = exc.filename
    if log and not log.is_symlink():
        if args.action in {"announce", "notice-status", "operator-inbox"}:
            _log(
                log,
                {
                    k: result[k]
                    for k in ("stage", "run_dir", "outcome", "notice_id", "alerts")
                    if k in result
                },
            )
        else:
            _log(log, result)
    print(json.dumps(result, sort_keys=True))
    return int(result["outcome"] != "complete")


if __name__ == "__main__":
    sys.exit(main())
