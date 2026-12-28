"""Enforce worker cutoffs independently of the manager and external operator."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import time
from collections.abc import Callable
from pathlib import Path

import click

from .control import (
    INIT_CONFIG,
    INIT_SOCKET,
    SERVICE,
    STATE,
    WATCH_SOCKET,
    Message,
    canonical,
    configuration,
    identifier,
    listen,
    peer,
    request,
    trusted,
)
from .init import _write_json

_POLICY = INIT_CONFIG.with_name("policy.json")
_ERRORS = (ValueError, KeyError, TypeError, OSError, OverflowError)


class Watchdog:
    """Supervise one registration and retain its deadline across reattachment.

    Parameters
    ----------
    config, policy
        Protected PID 1 identity and immutable worker supervision settings.
    state
        Trusted persistent directory shared with the run manager.
    send
        Private operation channel to the active PID 1.
    """

    def __init__(
        self,
        config: Message,
        policy: Message,
        state: Path,
        send: Callable[[Message], Message],
    ) -> None:
        self.identity = {
            "registration": config["registration"],
            "generation": config["generation"],
        }
        self.send = send
        self.policy = policy
        self.store = state / "cohort.json"
        self.status = state / "supervision.json"
        self.digest = hashlib.sha256(canonical(policy).encode()).hexdigest()
        self.data: Message = {
            "armed": False,
            "preflight": False,
            "authoring": False,
            "cutoff": None,
            "cohort": None,
            "cleanup": "unarmed",
            "revision": 0,
            "policy_digest": self.digest,
        }
        if self.store.exists():
            self.data = json.loads(self.store.read_bytes())
            if (
                self.data["registration"] != self.identity["registration"]
                or self.data["generation"] > self.identity["generation"]
                or self.data["policy_digest"] != self.digest
            ):
                raise PermissionError("Foreign supervision state")
        elif self.status.exists():
            raise PermissionError("Missing supervision state")
        self._save()

    def _save(self, **update: object) -> None:
        data = {**self.data, **self.identity, **update}
        _write_json(self.store, data)
        self.data = data

    def observe(self, now: float) -> Message:
        """Close the launch gate before signaling and verify every UID is empty."""
        if self.data["cleanup"] == "active" and now >= self.data["cutoff"]:
            self._close(now)
        row = self.data
        action = "observe"
        if row["cleanup"] == "pending":
            if now >= row["kill_at"]:
                action = "kill"
            elif self.policy["action"] in ("interrupt", "terminate") and not row.get(
                "sent"
            ):
                action = self.policy["action"]
        observed = self.send({**self.identity, "action": action})
        if row["cleanup"] == "pending":
            if observed["workers"] == 0:
                self._save(cleanup="verified")
            elif action != "observe":
                self._save(sent=True)
        result = {
            **self.data,
            **observed,
            "healthy": True,
            "grace_s": self.policy["grace_s"],
            "observed_at": now,
            "supervisor_pid": os.getpid(),
        }
        _write_json(self.status, result)
        return result

    def _close(self, now: float) -> None:
        if self.data["cleanup"] == "active":
            self._save(
                cleanup="pending",
                preflight=False,
                authoring=False,
                kill_at=min(now, self.data["cutoff"]) + self.policy["grace_s"],
            )
            _write_json(self.status, {**self.data, "healthy": False})

    def command(self, payload: Message, now: float) -> Message:
        """Apply one authenticated command, rejecting stale or reopened windows."""
        status = self.observe(now)
        row = self.data
        action = payload["action"]
        if action == "status":
            return status
        cohort = identifier(
            payload.get("wave_id") if action == "revise" else payload.get("cohort")
        )
        if row["cohort"] not in (None, cohort):
            raise PermissionError("Foreign cohort")
        if action == "close":
            self._close(now)
            return self.observe(now)
        target = payload["cutoff"]
        if (
            type(target) not in (int, float)
            or not math.isfinite(target)
            or target <= now
            or row["cleanup"] not in ("unarmed", "active")
        ):
            raise PermissionError("Ineligible cutoff")
        if action == "revise":
            if not row["authoring"] or type(payload["revision"]) is not int:
                raise PermissionError("No authoring window")
            if payload["revision"] == row["revision"] and target == row["cutoff"]:
                return self.observe(now)
            if (
                payload["revision"] != row["revision"] + 1
                or payload["previous_cutoff"] != row["cutoff"]
                or min(row["cutoff"], target) <= now + self.policy["grace_s"]
            ):
                raise PermissionError("Deadline conflict")
            self._save(revision=payload["revision"], cutoff=target)
        elif any(payload.get(key) != value for key, value in self.identity.items()):
            raise PermissionError("Foreign attachment")
        elif (
            action == "qualify"
            and not row["armed"]
            and target <= now + self.policy.get("preflight_s", 300)
        ):
            self._save(
                armed=True,
                preflight=True,
                cleanup="active",
                cohort=cohort,
                cutoff=target,
            )
        elif action == "arm" and row["preflight"]:
            self._save(
                preflight=False, authoring=True, cutoff=target, original_cutoff=target
            )
        elif not (
            target == row["cutoff"]
            and (
                (action == "qualify" and row["preflight"])
                or (action == "arm" and row["authoring"])
            )
        ):
            raise PermissionError("Invalid supervision transition")
        return self.observe(now)


@click.command("watchdog")
def serve() -> None:
    """Monitor the private PID 1 worker census and enforce deadlines."""
    if os.geteuid() != SERVICE:
        raise click.ClickException("Service account required")
    watchdog = Watchdog(
        configuration(), trusted(_POLICY), STATE, lambda msg: request(INIT_SOCKET, msg)
    )
    with listen(WATCH_SOCKET) as server:
        server.settimeout(0.25)
        while True:
            watchdog.observe(time.time())
            try:
                client, _ = server.accept()
            except TimeoutError:
                continue
            with client:
                client.settimeout(0.25)
                try:
                    if peer(client)[1] != SERVICE:
                        raise PermissionError
                    payload = json.loads(client.recv(65536))
                    answer = watchdog.command(payload, time.time())
                except _ERRORS:
                    answer = {"error": "operation rejected"}
                with contextlib.suppress(OSError):
                    client.sendall(canonical(answer).encode())


@click.command("watchdog")
@click.argument("action", type=click.Choice(["status", "qualify", "arm", "close"]))
@click.option("--cohort")
@click.option("--registration")
@click.option("--generation", type=int)
@click.option("--cutoff", type=float)
@click.option("--policy", type=click.Path(path_type=Path))
def control(action: str, policy: Path | None, **kwargs: object) -> None:
    """Inspect or change local worker supervision as the service account."""
    if os.geteuid() != SERVICE or (action in {"qualify", "arm"} and policy != _POLICY):
        raise click.ClickException("Service account and fixed policy required")
    try:
        result = request(WATCH_SOCKET, {"action": action, **kwargs})
    except _ERRORS:
        raise click.ClickException(
            "Supervision unavailable or command denied"
        ) from None
    click.echo(canonical(result))
