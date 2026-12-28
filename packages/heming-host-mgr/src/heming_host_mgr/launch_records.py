"""Private launch evidence and safe operator diagnostics for one prepared project."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from heming.lifecycle import DeploymentScope, Startup

from .support_control import _replace
from .support_inputs import Blocked, Object, checked_path, require

type Operation = Literal[
    "launch",
    "home",
    "state",
    "identity",
    "stat",
    "registry",
    "project",
    "start",
    "restart",
    "rebuild",
]
type Outcome = Literal["rejected", "uncertain", "verification_failed"]

_NATIVE_REASONS = {
    "usage_error": "invalid native arguments",
    "unknown_option": "unsupported native option",
    "missing_parameter": "missing native parameter",
    "invalid_parameter": "invalid native parameter",
    "project_busy": "native project busy",
    "profile_not_found": "native profile missing",
    "launch_rejected": "native launch rejected",
}


class Diagnostic(BaseModel):
    """Redacted outcome of a single failed launch or inspection command."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    operation: Operation
    outcome: Outcome
    elapsed_s: float = Field(ge=0)
    exit_status: int | None = None
    reason: str = Field(max_length=96)

    @field_validator("reason")
    @classmethod
    def _safe_reason(cls, value: str) -> str:
        if value not in _NATIVE_REASONS.values() and value not in {
            "command timed out",
            "command unavailable",
            "verification failed",
            "invalid command response",
            "unexpected launch identity",
            "command failed without a safe native reason",
        }:
            raise ValueError("unrecognized diagnostic")
        return value


class LaunchError(Exception):
    """A command failed with a bounded diagnostic suitable for operator status."""

    def __init__(self, detail: Diagnostic) -> None:
        self.detail = detail
        super().__init__(detail.reason)


def _native_error(raw: bytes) -> Object:
    if not raw or len(raw) > 8192:
        return {}
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return {}
    error = data.get("error") if isinstance(data, dict) else None
    return error if isinstance(error, dict) else {}


def failure(
    operation: Operation,
    began: float,
    *,
    result: subprocess.CompletedProcess[bytes] | None = None,
    error: Exception | None = None,
) -> LaunchError:
    """Classify a failed command without passing through raw subprocess text.

    Parameters
    ----------
    operation : Operation
        Native operation identifier.
    began : float
        Monotonic start timestamp.
    result : subprocess.CompletedProcess or None, optional
        Completed process output if the command returned.
    error : Exception or None, optional
        Exception raised while invoking or validating the command.

    Returns
    -------
    LaunchError
        Redacted launch failure containing a validated :class:`Diagnostic`.
    """
    code = result.returncode if result is not None else None
    outcome: Outcome = (
        "uncertain"
        if operation in ("launch", "restart", "start", "rebuild")
        else "verification_failed"
    )
    if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)):
        reason = "command timed out"
    elif result is None:
        reason = (
            "command unavailable"
            if isinstance(error, OSError)
            else "verification failed"
        )
    elif code == 0:
        reason = "invalid command response"
    else:
        native = _native_error(result.stderr)
        key = native.get("code")
        detail = native.get("reason")
        reason = "command failed without a safe native reason"
        matches = native.get("command_path") == [
            "houmao-mgr",
            "project",
            "agents",
            "launch",
        ]
        if (
            isinstance(key, str)
            and key in _NATIVE_REASONS
            and (operation != "launch" or matches)
        ):
            reason = _NATIVE_REASONS[key]
            if isinstance(detail, str) and detail in _NATIVE_REASONS:
                reason = _NATIVE_REASONS[detail]
            if operation == "launch" and code in (1, 2):
                outcome = "rejected"
    return LaunchError(
        Diagnostic(
            operation=operation,
            outcome=outcome,
            exit_status=code,
            elapsed_s=time.monotonic() - began,
            reason=reason,
        )
    )


class LaunchAttempt(BaseModel):
    """A launch intent and its eventual disposition, including later read failures."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    number: int = Field(gt=0)
    started_at: float
    outcome: Literal["intent", "issued", "accepted", "rejected", "uncertain"] = "intent"
    elapsed_s: float | None = Field(default=None, ge=0)
    failure: Diagnostic | None = None
    checks: list[Diagnostic] = Field(default_factory=list)
    confirmed_at: float | None = None

    @model_validator(mode="after")
    def _disposition(self) -> Self:
        if self.outcome == "rejected" and not (
            self.failure
            and self.failure.operation == "launch"
            and self.failure.outcome == "rejected"
            and self.failure.exit_status in (1, 2)
            and self.failure.reason in _NATIVE_REASONS.values()
        ):
            raise ValueError("missing completed rejection")
        return self


class LaunchRecord(BaseModel):
    """One worker's private attempts bound to the immutable startup identity."""

    model_config = ConfigDict(extra="forbid", strict=True)
    scope: DeploymentScope
    project: str
    agent_id: str
    profile: str
    worker_dir: str
    attempts: list[LaunchAttempt] = Field(default_factory=list)

    @classmethod
    def load(
        cls,
        folder: Path,
        start: Startup,
        aid: str,
        profile: str,
        worker_dir: str,
        *,
        project: str | None = None,
    ) -> Self:
        """Validate the worker's intent and any prior acceptance before replay.

        Parameters
        ----------
        folder : Path
            Private launch-receipts directory.
        start : Startup
            Current startup record.
        aid, profile, worker_dir : str
            Matched roster identity, prepared launch profile, and workdir.

        Returns
        -------
        LaunchRecord
            Loaded or initialized launch record.
        """
        expected = cls(
            scope=start.scope,
            project=project or str(folder.parent / "instantiation/houmao"),
            agent_id=aid,
            profile=profile,
            worker_dir=worker_dir,
        )
        path = checked_path(folder / f"{aid}.intent.json")
        accepted = checked_path(folder / f"{aid}.accepted.json")
        verified = checked_path(folder / f"{aid}.json")
        if not path.exists():
            require(
                not accepted.exists() and not verified.exists(),
                "untracked worker " + aid,
            )
            return expected
        try:
            record = cls.model_validate_json(path.read_bytes())
        except (OSError, ValueError):
            raise Blocked("invalid launch evidence " + aid) from None
        require(
            record.model_copy(update={"attempts": []}) == expected
            and record.attempts
            and all(
                a.outcome == "rejected" and a.confirmed_at is None
                for a in record.attempts[:-1]
            )
            and all(a.number == n for n, a in enumerate(record.attempts, 1)),
            "changed launch intent " + aid,
        )
        if accepted.exists():
            receipt = json.loads(accepted.read_bytes())
            require(
                isinstance(receipt, dict)
                and receipt.get("agent_id") == aid
                and receipt.get("scope") == start.scope.model_dump()
                and receipt.get("attempt") == len(record.attempts),
                "foreign acceptance " + aid,
            )
            if record.attempts[-1].outcome in ("intent", "issued"):
                record.attempts[-1].outcome = "accepted"
        if verified.exists():
            row = json.loads(verified.read_bytes())
            require(
                isinstance(row, dict)
                and row.get("agent_id") == aid
                and row.get("native_id") == aid
                and row.get("worker_dir") == worker_dir
                and row.get("profile") == profile
                and row.get("revision") == start.scope.revision,
                "foreign verification " + aid,
            )
            if record.attempts[-1].confirmed_at is None:
                record.attempts[-1].confirmed_at = verified.stat().st_mtime
        return record

    def persist(self, folder: Path) -> None:
        """Atomically replace only this worker's private launch history."""
        _replace(
            folder / f"{self.agent_id}.intent.json",
            self.model_dump(mode="json"),
        )

    def accepted(self, folder: Path) -> bool:
        """Detect prior acceptance even across an interrupted receipt write."""
        return bool(
            self.attempts
            and (
                self.attempts[-1].outcome == "accepted"
                or self.attempts[-1].confirmed_at is not None
                or (folder / f"{self.agent_id}.accepted.json").is_file()
                or (folder / f"{self.agent_id}.json").is_file()
            )
        )


type RecoveryAction = Literal["start", "restart", "reuse", "rebuild"]


class RecoveryRecord(BaseModel):
    """Intent for one authorized transition of an already verified worker."""

    model_config = ConfigDict(extra="forbid", strict=True)
    scope: DeploymentScope
    owner: str
    attempt_id: str
    agent_id: str
    profile: str
    worker_dir: str
    home: str
    home_inode: int = Field(gt=0)
    manifest_path: str
    context_id: str
    runtime_session_id: str
    tmux_socket: str
    generation: str
    native_session_id: str
    action: RecoveryAction
    refresh: bool
    new_chat: bool
    epoch: int | None
    cutoff: float
    accepted: bool | None = None
    cleanup_uncertain: bool = False


type WorkerState = Literal[
    "waiting", "launching", "verifying", "confirmed", "reconciling", "unresolved"
]

_PENDING = {
    "waiting": "waiting for project launch",
    "launching": "native launch in progress",
    "verifying": "checking public identity",
    "reconciling": "checking native outcome",
}


class LaunchProgress:
    """Publish atomic operator snapshots from the single startup coordinator.

    Parameters
    ----------
    path : Path
        Private snapshot path.
    start : Startup
        Original setup scope.
    retries : int
        Repeated startup attempt count.
    """

    def __init__(self, path: Path, start: Startup, retries: int) -> None:
        self.path = path
        self.start = start
        self.retries = retries
        self.records: dict[str, LaunchRecord] = {}
        self.states: dict[str, WorkerState] = {aid: "waiting" for aid in start.roster}
        self.issues: dict[str, str] = {}
        self.durations: dict[str, float] = {}

    def _worker(self, aid: str) -> Object:
        record = self.records.get(aid)
        history = record.attempts if record else []
        state = self.states[aid]
        return {
            "state": state,
            "pending_reason": self.issues.get(aid, _PENDING.get(state)),
            "attempts": sum(
                a.outcome != "intent" or a.confirmed_at is not None for a in history
            ),
            "history": [a.model_dump(mode="json", exclude_none=True) for a in history],
        }

    def publish(self, phase: str) -> None:
        """Replace the status view without exposing private launch evidence."""
        workers = {aid: self._worker(aid) for aid in self.start.roster}
        now = time.time()
        _replace(
            self.path,
            {
                "phase": phase,
                "scope": self.start.scope.model_dump(),
                "issues": self.issues,
                "workers": workers,
                "launched": sum(state == "confirmed" for state in self.states.values()),
                "retries": self.retries,
                "launch_retries": sum(
                    max(0, w["attempts"] - 1) for w in workers.values()
                ),
                "durations_s": self.durations,
                "roster": len(workers),
                "started": self.start.started,
                "observed_at": now,
                "elapsed_s": max(0.0, now - self.start.started),
            },
        )
