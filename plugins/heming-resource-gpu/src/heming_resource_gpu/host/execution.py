"""Host session API. Physical grants are supplied only by the host scheduler."""

from __future__ import annotations

import math
import os
import re
import select
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path

from ..watchdog.ledger import GPU_UUID, NS, boot_id, boot_ns
from .docker import _gpu_runtime
from .jobs import TERMINAL, Record, exclusive, read, receipt, remaining, write
from .profiles import ExecutionProfile, bounded, check_hold, fingerprint, identifier

_SESSION = re.compile("[0-9a-f]{64}")


def _arm(directory: Path) -> None:
    # Serialize open, poll and recovery while starting a guard. Release its
    # lifetime lock before spawning and never probe it during acquisition.
    with exclusive(directory / "startup.lock"):
        try:
            with exclusive(directory / "guard.lock", wait=False):
                if read(directory)["status"] in TERMINAL:
                    return
        except BlockingIOError:
            return
        reader, writer = os.pipe()
        try:
            try:
                child = subprocess.Popen(
                    [
                        sys.executable,
                        "-I",
                        "-m",
                        "heming_resource_gpu.host.guard",
                        str(directory),
                        str(writer),
                    ],
                    env={
                        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                        "HEMING_DOCKER_GPU_RUNTIME": _gpu_runtime(),
                    },
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                    pass_fds=(writer,),
                    start_new_session=True,
                )
            finally:
                os.close(writer)
            threading.Thread(target=child.wait, daemon=True).start()
            poll = select.poll()
            poll.register(reader, select.POLLIN)
            if poll.poll(5000) and os.read(reader, 1) == b"1" and child.poll() is None:
                return
            if read(directory)["status"] not in TERMINAL:
                raise ValueError("Independent host guard unavailable")
        finally:
            os.close(reader)


class ExecutionService:
    """Recover execution sessions independently of the serving process.

    Parameters
    ----------
    root
        Persistent host-owned state root, outside all service mounts.
    arm
        Launch a detached guard for a journaled grant. Tests may advance
        the same guard synchronously using simulated host commands.
    authorize
        Verify an active session before any guard or phase can act on it.
        Receives the current receipt and whether this is the first write.
    """

    def __init__(
        self,
        root: Path,
        *,
        arm: Callable[[Path], None] = _arm,
        authorize: Callable[[Record, bool], None] | None = None,
    ):
        self.root = root.absolute() / "execution"
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.root.lstat()
        if (
            self.root.is_symlink()
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise ValueError("Execution records require private storage")
        self.arm = arm
        self._authorize = authorize

    def validate_open(
        self,
        registration_id: str,
        generation: int,
        profiles: dict[str, Record],
        payload: Record,
        *,
        cancelling: bool = False,
    ) -> None:
        """Check the entire request before entering the host scheduler."""
        if not registration_id or type(generation) is not int or generation < 1:
            raise ValueError("Invalid registration")
        if set(payload) - {
            "job_id",
            "attempt",
            "profile",
            "profile_digest",
            "purpose",
            "timeout_s",
            "wait_s",
            "queue_deadline",
            "grant_authority",
            "operation_id",
            "attempt_id",
        }:
            raise ValueError("Unexpected session property")
        job_id = identifier(payload.get("job_id"))
        if "attempt_id" in payload or re.fullmatch("eval-[a-f0-9]{64}", job_id):
            # A retry receives a new logical attempt. Varying the physical
            # attempt number must never reopen a closed attempt identity.
            attempt_id = payload.get("attempt_id")
            if (
                not isinstance(attempt_id, str)
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_:.-]{0,255}", attempt_id)
                or job_id != "eval-" + fingerprint([registration_id, attempt_id])
                or payload.get("attempt") != 1
            ):
                raise ValueError("Invalid attempt identity")
            identifier(payload.get("operation_id"))
        if (
            type(payload.get("attempt")) is not int
            or not 0 <= payload["attempt"] < 2**31
        ):
            raise ValueError("Invalid attempt")
        profile = ExecutionProfile.from_dict(
            profiles.get(identifier(payload.get("profile")), {})
        )
        p = profile.to_dict()
        if (
            payload.get("profile_digest") != profile.digest
            or payload.get("purpose") not in p["purposes"]
        ):
            raise ValueError("Unregistered profile revision or purpose")
        session_id = fingerprint(
            [registration_id, payload["job_id"], payload["attempt"]]
        )
        # A runtime hold prevents new grants. Cancellation and replay of a
        # lost receipt must still reach the original authoritative session.
        if not cancelling and not (self.root / session_id / "session.json").is_file():
            check_hold(profile, registration_id, payload["purpose"])
        bounded(payload.get("timeout_s"), p["timeout_s"])
        bounded(payload.get("wait_s", 0), 86400, minimum=0)
        if "queue_deadline" in payload:
            bounded(payload["queue_deadline"], 1e12)

    def _create(
        self,
        registration_id: str,
        generation: int,
        profiles: dict[str, Record],
        exchange: Path,
        payload: Record,
        grant: Record | None,
    ) -> tuple[Path, bool]:
        self.validate_open(registration_id, generation, profiles, payload)
        session_id = fingerprint(
            [registration_id, payload["job_id"], payload["attempt"]]
        )
        directory = self.root / session_id
        directory.mkdir(mode=0o700, exist_ok=True)
        with exclusive(directory / "state.lock"):
            if (directory / "session.json").exists():
                record = read(directory)
                if (
                    record["registration"] != registration_id
                    or record["request"] != payload
                    or record["owner_generation"] > generation
                    or record["exchange"] != str(exchange)
                    or (
                        grant is not None
                        and any(
                            record.get(k) != grant.get(k)
                            for k in (
                                "reservation_proof",
                                "expected_hardware",
                                "lease_id",
                                "allocation_id",
                                "allocation_generation",
                                "gpu_uuid",
                                "gpu_index",
                                "deadline_unix_s",
                                "slots",
                            )
                        )
                    )
                ):
                    raise ValueError("Conflicting session replay")
                active = record["status"] not in TERMINAL
                if active and self._authorize:
                    self._authorize(receipt(record), False)
                if generation > record["owner_generation"]:
                    # Only an identical replay via a newly authenticated binding
                    # can resume the session. Its original grant stays pinned.
                    record["owner_generation"] = generation
                    write(directory / "session.json", record)
                return directory, active
            if (
                grant is None
                or not isinstance(grant.get("gpu_uuid"), str)
                or not GPU_UUID.fullmatch(grant["gpu_uuid"])
                or type(grant.get("slots")) is not int
                or grant["slots"] != 1
                or not grant.get("lease_id")
                or not grant.get("allocation_id")
                or type(grant.get("allocation_generation")) is not int
            ):
                raise ValueError("Missing physical reserved grant")
            now = time.time()
            deadline = grant.get("deadline_unix_s")
            if (
                isinstance(deadline, bool)
                or not isinstance(deadline, (float, int))
                or not math.isfinite(deadline)
                or deadline - now > payload["timeout_s"] + 0.001
            ):
                raise ValueError("Invalid grant deadline")
            if (
                not exchange.is_absolute()
                or exchange.is_relative_to(self.root)
                or self.root.is_relative_to(exchange)
            ):
                raise ValueError("Invalid exchange binding")
            record = {
                "version": 1,
                "session_id": session_id,
                "registration": registration_id,
                "generation": generation,
                "owner_generation": generation,
                "request": payload,
                "exchange": str(exchange),
                "profile": ExecutionProfile.from_dict(
                    profiles[payload["profile"]]
                ).to_dict(),
                "boot_id": boot_id(),
                "deadline_boot_ns": boot_ns() + int((deadline - now) * NS),
                "opened_at": now,
                "acquired_at": grant.get("acquired_at", now),
                # Only the host scheduler can supply this capability. It stays
                # inside this lease's private session across caller retries.
                "reservation_proof": grant.get("reservation_proof"),
                "expected_hardware": grant.get("expected_hardware"),
                "gpu_index": grant.get("gpu_index"),
                "finished_at": None,
                "status": "open",
                "closing": None,
                "active": None,
                "phases": {},
                "cleanup_uncertain": False,
                "failure_kind": None,
                "forced": False,
                "clock_state": "initial",
                "clock_verified": False,
                "clock_compliant": True,
                "clock_restored": False,
                "clock_reset_failed": False,
                **{
                    k: grant[k]
                    for k in (
                        "lease_id",
                        "gpu_uuid",
                        "allocation_id",
                        "allocation_generation",
                        "slots",
                        "deadline_unix_s",
                    )
                },
            }
            write(directory / "session.json", record)
            if self._authorize:
                self._authorize(receipt(record), True)
        return directory, True

    def handle(
        self,
        registration_id: str,
        generation: int,
        profiles: dict[str, Record],
        exchange: Path,
        action: str,
        payload: Record,
        *,
        grant: Record | None = None,
    ) -> Record:
        """Admit an idempotent operation for the endpoint-authenticated generation."""
        if action == "open":
            directory, active = self._create(
                registration_id, generation, profiles, exchange, payload, grant
            )
            if active:
                self.arm(directory)
            return receipt(read(directory))
        session = payload.get("session_id")
        if (
            not isinstance(session, str)
            or not _SESSION.fullmatch(session)
            or action not in ("poll", "inspect", "phase", "cancel", "complete")
        ):
            raise ValueError("Unknown session or operation")
        allowed = (
            {"session_id", "phase", "inputs", "private_refs"}
            if action == "phase"
            else {"session_id"}
        )
        if set(payload) - allowed:
            raise ValueError("Unexpected operation property")
        directory = self.root / session
        if not (directory / "session.json").is_file():
            raise ValueError("Unknown session")
        with exclusive(directory / "state.lock"):
            record = read(directory)
            if (
                record["registration"] != registration_id
                or record["owner_generation"] > generation
                or (
                    record["owner_generation"] != generation
                    and action not in ("poll", "inspect")
                )
            ):
                raise ValueError("Session is outside this generation")
            if record["status"] not in TERMINAL and self._authorize:
                self._authorize(receipt(record), False)
            if action == "phase":
                self._phase(record, payload)
            elif action in ("cancel", "complete"):
                if record["closing"] and record["closing"] != action:
                    raise ValueError("Conflicting terminal request")
                if record["status"] not in TERMINAL:
                    if action == "complete" and (
                        record["active"] or not record["phases"]
                    ):
                        raise ValueError("No settled phase to complete")
                    record["closing"] = action
                    record["status"] = "running"
            if action not in ("poll", "inspect"):
                write(directory / "session.json", record)
        if record["status"] not in TERMINAL:
            self.arm(directory)
        return receipt(read(directory))

    @staticmethod
    def _phase(record: Record, payload: Record) -> None:
        phase = identifier(payload.get("phase"))
        profile = ExecutionProfile.from_dict(record["profile"])
        if "inputs" not in payload or not isinstance(payload["inputs"], dict):
            raise ValueError("Missing input digests")
        profile.check_phase(phase, payload["inputs"], payload.get("private_refs", {}))
        phases = record["phases"]
        if phase in phases:
            if phases[phase]["request"] != payload:
                raise ValueError("Conflicting launch replay")
            return
        check_hold(profile, record["registration"], record["request"]["purpose"])
        if (
            record["status"] != "open"
            or record["active"]
            or record["closing"]
            or remaining(record) <= 0
            or record["boot_id"] != boot_id()
        ):
            raise ValueError("Session cannot accept another phase")
        if profile.to_dict()["phases"].index(phase) != len(phases):
            raise ValueError("Phase violates the registered order")
        phases[phase] = {
            "request": payload,
            "token": uuid.uuid4().hex,
            "status": "pending",
            "container_id": None,
            "removed": False,
            "outputs": {},
            "returncode": None,
            "samples": [],
            "started_at": None,
            "finished_at": None,
        }
        record.update(active=phase, status="running")

    def receipts(self, registration_id: str) -> list[Record]:
        """Enumerate the full inventory for startup, inspection or handoff."""
        return [
            receipt(record)
            for file in self.root.glob("*/session.json")
            if (record := read(file.parent))["registration"] == registration_id
        ]

    def lookup(self, registration_id: str, session_id: str) -> Record | None:
        """Read one session without creating files or starting its guard.

        Parameters
        ----------
        registration_id, session_id
            Verified allocation name and deterministic session key.

        Returns
        -------
        dict or None
            Current public receipt, or None before the first session write.
        """
        if not _SESSION.fullmatch(session_id):
            raise ValueError("Invalid session key")
        directory = self.root / session_id
        try:
            record = read(directory)
        except FileNotFoundError:
            return None
        request = record["request"]
        if record["registration"] != registration_id or session_id != fingerprint(
            [registration_id, request["job_id"], request["attempt"]]
        ):
            raise ValueError("Conflicting session identity")
        return receipt(record)

    def rearm(self, session_id: str) -> None:
        """Check a single outstanding guard under the startup and lifetime locks.

        Parameters
        ----------
        session_id
            Verified, fenced session previously observed as nonterminal.
        """
        if not _SESSION.fullmatch(session_id):
            raise ValueError("Invalid session key")
        self.arm(self.root / session_id)

    def recover(self) -> None:
        """Reconcile original guarded jobs after a service restart."""
        for path in self.root.glob("*/session.json"):
            if read(path.parent)["status"] not in TERMINAL:
                self.arm(path.parent)
