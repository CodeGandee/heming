"""Durable revisions and serialized workload decisions for the host watchdog."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .lease_journal import initialize_lease_journal, record_end, record_grant

JsonObject = dict[str, Any]
JobKey = tuple[str, str]
IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
GPU_UUID = re.compile(r"GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
NS = 1_000_000_000


class WatchdogError(RuntimeError):
    """Report a client-visible watchdog operation error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def boot_ns() -> int:
    """Read Linux elapsed time, including time spent suspended."""
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def boot_id() -> str:
    """Read the current Linux boot identifier."""
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def utc_now() -> str:
    """Return the current UTC time for human correlation."""
    return datetime.now(UTC).isoformat()


def canonical(value: object) -> str:
    """Encode a JSON value deterministically for storage and comparisons."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value: object) -> str:
    """Hash the canonical JSON representation of a value."""
    return hashlib.sha256(canonical(value).encode()).hexdigest()


class Ledger:
    """Store host facts in a private SQLite database on local persistent storage.

    Parameters
    ----------
    path
        SQLite file in a directory writable only by the watchdog operator.
    """

    def __init__(self, path: Path) -> None:
        self.path = path.absolute()
        self.boot_id = boot_id()
        with self.transaction() as db:
            initialize_lease_journal(db)
            db.execute("""CREATE TABLE IF NOT EXISTS revisions (
                revision TEXT PRIMARY KEY, digest TEXT NOT NULL,
                settings TEXT NOT NULL, provenance TEXT NOT NULL,
                actor TEXT NOT NULL, activated_at TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS active_policy (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                revision TEXT NOT NULL REFERENCES revisions(revision)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS jobs (
                job_id TEXT NOT NULL, generation TEXT NOT NULL,
                owner_uid INTEGER NOT NULL, boot_id TEXT NOT NULL,
                revision TEXT NOT NULL REFERENCES revisions(revision),
                admission TEXT NOT NULL, state TEXT NOT NULL,
                PRIMARY KEY (job_id, generation)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS amendments (
                job_id TEXT NOT NULL, generation TEXT NOT NULL,
                operation_id TEXT NOT NULL, details TEXT NOT NULL,
                PRIMARY KEY (job_id, generation, operation_id),
                FOREIGN KEY (job_id, generation) REFERENCES jobs(job_id, generation)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS scopes (
                scope_id TEXT PRIMARY KEY,
                job_id TEXT NOT NULL,
                generation TEXT NOT NULL,
                UNIQUE (job_id, generation),
                FOREIGN KEY (job_id, generation) REFERENCES jobs(job_id, generation)
            )""")

    @contextmanager
    def transaction(self, *, write: bool = True) -> Iterator[sqlite3.Connection]:
        """Open a snapshot or immediate write transaction on a private connection."""
        db = sqlite3.connect(self.path, timeout=5)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _revision(db: sqlite3.Connection, revision: str | None = None) -> JsonObject:
        if revision is None:
            row = db.execute(
                "SELECT r.* FROM revisions r JOIN active_policy a USING (revision)"
            ).fetchone()
        else:
            row = db.execute(
                "SELECT * FROM revisions WHERE revision = ?", (revision,)
            ).fetchone()
        if row is None:
            raise WatchdogError("not_found", "Policy revision does not exist")
        return {
            **dict(row),
            "settings": json.loads(row["settings"]),
            "provenance": json.loads(row["provenance"]),
        }

    def active(self, revision: str | None = None) -> JsonObject:
        """Read an active or archived policy revision."""
        with self.transaction(write=False) as db:
            return self._revision(db, revision)

    def install(
        self,
        settings: JsonObject,
        provenance: JsonObject,
        actor: str,
        *,
        expected_revision: str | None = None,
        initial_only: bool = False,
    ) -> JsonObject:
        """Publish validated settings and provenance in one transaction."""
        policy_digest = digest(settings)
        with self.transaction() as db:
            row = db.execute("SELECT revision FROM active_policy").fetchone()
            if row is not None:
                current = self._revision(db, row["revision"])
                if (
                    expected_revision is not None
                    and current["revision"] != expected_revision
                ):
                    raise WatchdogError("conflict", "The active revision changed")
                if initial_only or current["digest"] == policy_digest:
                    return current
                old = current["settings"]
                if (
                    old["executor"] != settings["executor"]
                    or old["host"]["name"] != settings["host"]["name"]
                    or old["host"]["lock_dir"] != settings["host"]["lock_dir"]
                ):
                    raise WatchdogError(
                        "invalid_policy",
                        "Host identity, shared lock directory and executor provisioning require migration",
                    )
            elif expected_revision is not None:
                raise WatchdogError("conflict", "No matching active revision")
            timestamp = utc_now()
            revision = digest(
                [policy_digest, timestamp, row["revision"] if row else None]
            )
            db.execute(
                "INSERT INTO revisions VALUES (?, ?, ?, ?, ?, ?)",
                (
                    revision,
                    policy_digest,
                    canonical(settings),
                    canonical(provenance),
                    actor,
                    timestamp,
                ),
            )
            db.execute(
                "INSERT INTO active_policy VALUES (1, ?) "
                "ON CONFLICT(singleton) DO UPDATE SET revision = excluded.revision",
                (revision,),
            )
            return self._revision(db, revision)

    @staticmethod
    def _job(db: sqlite3.Connection, key: JobKey) -> JsonObject:
        row = db.execute(
            "SELECT * FROM jobs WHERE job_id = ? AND generation = ?", key
        ).fetchone()
        if row is None:
            raise WatchdogError("not_found", "Job generation does not exist")
        return {
            "job_id": row["job_id"],
            "generation": row["generation"],
            "owner_uid": row["owner_uid"],
            "boot_id": row["boot_id"],
            "revision": row["revision"],
            "admission": json.loads(row["admission"]),
            **json.loads(row["state"]),
        }

    @staticmethod
    def _save(db: sqlite3.Connection, job: JsonObject) -> None:
        identity = {
            "job_id",
            "generation",
            "owner_uid",
            "boot_id",
            "revision",
            "admission",
        }
        db.execute(
            "UPDATE jobs SET state = ? WHERE job_id = ? AND generation = ?",
            (
                canonical({k: v for k, v in job.items() if k not in identity}),
                job["job_id"],
                job["generation"],
            ),
        )

    def admit(
        self,
        key: JobKey,
        uid: int,
        admission: JsonObject,
        *,
        profile_override: JsonObject | None = None,
    ) -> JsonObject:
        """Pin the current policy atomically and reject conflicting registrations."""
        with self.transaction() as db:
            row = db.execute(
                "SELECT 1 FROM jobs WHERE job_id = ? AND generation = ?", key
            ).fetchone()
            if row is not None:
                job = self._job(db, key)
                if (job["owner_uid"], job["admission"]) != (uid, admission):
                    raise WatchdogError(
                        "conflict", "Job generation has different registration inputs"
                    )
                return job
            revision = self._revision(db, admission.get("policy_revision"))
            try:
                profile = dict(revision["settings"]["jobs"][admission["policy"]])
            except KeyError:
                raise WatchdogError("invalid", "Unknown job policy") from None
            if profile_override is not None:
                profile.update(profile_override)
            job_state = {
                "profile": profile,
                "host": revision["settings"]["host"]["name"],
                "executor": revision["settings"]["executor"],
                "lock_dir": revision["settings"]["host"]["lock_dir"],
                "gpu_uuids": revision["settings"]["host"]["gpu_uuids"],
                "canhazgpu_admin_socket": revision["settings"]["host"].get(
                    "canhazgpu_admin_socket"
                ),
                "mgr_admin_socket": revision["settings"]["host"].get(
                    "mgr_admin_socket"
                ),
                "admitted_boot_ns": boot_ns(),
                "admitted_at": utc_now(),
                "origin_boot_ns": None,
                "deadline_boot_ns": None,
                "deadline_at": None,
                "start": None,
                "targets": [],
                "guard_ready": False,
                "verdict": None,
                "exit_code": None,
                "exit_reason": None,
                "observed_at": None,
                "stop_requested_at": None,
                "stop_boot_ns": None,
                "exit_at": None,
                "exit_boot_ns": None,
                "cleanup": "not_started",
                "cleanup_error": None,
                "lease_disposition": None,
                "attached": False,
                "retired_targets": [],
            }
            db.execute(
                "INSERT INTO jobs VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    *key,
                    uid,
                    self.boot_id,
                    revision["revision"],
                    canonical(admission),
                    canonical(job_state),
                ),
            )
            return self._job(db, key)

    def register_scope(self, scope_id: str, key: JobKey) -> str:
        """Persist a stable HTTP scope identifier mapped to a job generation."""
        with self.transaction() as db:
            existing = db.execute(
                "SELECT scope_id FROM scopes WHERE job_id = ? AND generation = ?",
                key,
            ).fetchone()
            if existing is not None:
                return str(existing["scope_id"])
            db.execute(
                "INSERT INTO scopes (scope_id, job_id, generation) VALUES (?, ?, ?)",
                (scope_id, *key),
            )
            return scope_id

    def scope_key(self, scope_id: str) -> JobKey:
        """Resolve an HTTP scope identifier to its durable ``(job_id, generation)``."""
        with self.transaction(write=False) as db:
            row = db.execute(
                "SELECT job_id, generation FROM scopes WHERE scope_id = ?",
                (scope_id,),
            ).fetchone()
            if row is None:
                raise WatchdogError("not_found", "Scope does not exist")
            return str(row["job_id"]), str(row["generation"])

    def scope_id_for(self, key: JobKey) -> str | None:
        """Return the registered HTTP scope identifier for a job generation, if any."""
        with self.transaction(write=False) as db:
            row = db.execute(
                "SELECT scope_id FROM scopes WHERE job_id = ? AND generation = ?",
                key,
            ).fetchone()
            return str(row["scope_id"]) if row is not None else None

    def latest_job_for_gpu(self, gpu_uuid: str) -> JsonObject | None:
        """Return the latest durable job record touching ``gpu_uuid``, if any."""
        normalized = (
            "GPU-" + gpu_uuid[4:].lower() if GPU_UUID.fullmatch(gpu_uuid) else gpu_uuid
        )
        with self.transaction(write=False) as db:
            row = db.execute(
                "SELECT job_id, generation FROM jobs "
                "WHERE json_extract(admission, '$.gpu_uuid') = ? "
                "ORDER BY rowid DESC LIMIT 1",
                (normalized,),
            ).fetchone()
            if row is None:
                return None
            return self._job(db, (str(row["job_id"]), str(row["generation"])))

    def touched_gpus(self) -> list[str]:
        """Return sorted distinct GPU UUIDs recorded across jobs and lease grants."""
        with self.transaction(write=False) as db:
            uuids: set[str] = set()
            for row in db.execute(
                "SELECT DISTINCT json_extract(admission, '$.gpu_uuid') AS gpu_uuid "
                "FROM jobs WHERE json_extract(admission, '$.gpu_uuid') IS NOT NULL"
            ):
                if isinstance(row["gpu_uuid"], str):
                    uuids.add(row["gpu_uuid"])
            for row in db.execute("SELECT DISTINCT gpu_uuid FROM lease_grants"):
                if isinstance(row["gpu_uuid"], str):
                    uuids.add(row["gpu_uuid"])
            return sorted(uuids)

    def job(self, key: JobKey) -> JsonObject:
        """Retrieve a durable job generation."""
        with self.transaction(write=False) as db:
            return self._job(db, key)

    def pending(self) -> list[JobKey]:
        """List jobs with guards or targets that may need reconciliation."""
        with self.transaction(write=False) as db:
            return [
                (row["job_id"], row["generation"])
                for row in db.execute(
                    "SELECT job_id, generation FROM jobs "
                    "WHERE json_extract(state, '$.verdict') IS NULL "
                    "OR json_extract(state, '$.cleanup') IN ('pending', 'unresolved') "
                    "OR json_extract(state, '$.lease_disposition') = 'withheld'"
                    " OR json_extract(state, '$.cleanup_fence_error') IN "
                    "('arbiter_unfence_pending', 'arbiter_unfence_unavailable')"
                )
            ]

    def guard_ready(self, key: JobKey, ready: bool) -> None:
        """Record guard startup before the release gate can open."""
        with self.transaction() as db:
            job = self._job(db, key)
            job["guard_ready"] = ready
            self._save(db, job)

    def stage(
        self, key: JobKey, registration: JsonObject, target: JsonObject
    ) -> tuple[JsonObject, bool]:
        """Record the immutable target and inputs before attaching or dispatching."""
        with self.transaction() as db:
            job = self._job(db, key)
            if job["start"] is not None:
                if job["start"] != registration:
                    raise WatchdogError(
                        "conflict", "Job generation has a different start request"
                    )
                return job, False
            if job["verdict"] is not None or job["boot_id"] != self.boot_id:
                raise WatchdogError("conflict", "Job generation cannot start")
            job.update(
                start=registration,
                targets=[target],
                cleanup="pending",
                staged_boot_ns=boot_ns(),
            )
            if gpu_uuid := job["admission"].get("gpu_uuid"):
                record_grant(
                    db,
                    host=job["host"],
                    boot_id=job["boot_id"],
                    gpu_uuid=gpu_uuid,
                    campaign=job["admission"].get("campaign"),
                    owner_uid=job["owner_uid"],
                    job_id=key[0],
                    generation=key[1],
                    granted_boot_ns=registration["lease_boot_ns"],
                    idle_baseline=registration["idle_baseline"],
                )
                job["lease_disposition"] = "withheld"
            elif registration.get("mgr_coordinated"):
                job["lease_disposition"] = "withheld"
            self._save(db, job)
            return job, True

    def attached(self, key: JobKey) -> None:
        """Confirm the original target was safely placed before release."""
        with self.transaction() as db:
            job = self._job(db, key)
            job["attached"] = True
            self._save(db, job)

    def activate(self, key: JobKey) -> JsonObject:
        """Arm a staged job using the existing lease or release clock origin."""
        with self.transaction() as db:
            job = self._job(db, key)
            if (
                not job["guard_ready"]
                or not job["attached"]
                or job["start"] is None
                or job["boot_id"] != self.boot_id
            ):
                raise WatchdogError("setup_failed", "No live guard for this launch")
            if job["origin_boot_ns"] is None and job["verdict"] is None:
                now = boot_ns()
                start = job["start"]
                origin = start.get(
                    "lease_boot_ns", start.get("clock_origin_boot_ns", now)
                )
                if type(origin) is not int or not 0 <= origin <= now:
                    raise WatchdogError(
                        "invalid", "Clock origin must be on this boot and in the past"
                    )
                limit = origin + int(job["profile"]["wall_time_s"] * NS)
                deadline = start.get("deadline_boot_ns", limit)
                if type(deadline) is not int or not 0 <= deadline <= limit:
                    raise WatchdogError(
                        "invalid", "Invalid host cutoff for the admitted budget"
                    )
                job.update(
                    origin_boot_ns=origin,
                    deadline_boot_ns=deadline,
                    deadline_at=_utc_deadline(deadline, now),
                )
                self._expire(job, now)
                self._save(db, job)
            return job

    def add_target(self, key: JobKey, target: JsonObject) -> JsonObject:
        """Fence new phases after expiry and record targets before release."""
        with self.transaction() as db:
            job = self._job(db, key)
            self._expire(job, boot_ns())
            if job["origin_boot_ns"] is not None and job["verdict"] is None:
                if target not in job["targets"]:
                    job["targets"].append(target)
                self._save(db, job)
                return job
            self._save(db, job)
        raise WatchdogError("conflict", "Job generation is not running")

    def retire_target(self, key: JobKey, container_id: str) -> JsonObject:
        """Persist proof that this phase's exact container can be discarded."""
        with self.transaction() as db:
            job = self._job(db, key)
            if not any(
                target.get("container_id") == container_id for target in job["targets"]
            ):
                raise WatchdogError(
                    "not_found", "Container is not registered to this generation"
                )
            if container_id not in job["retired_targets"]:
                job["retired_targets"].append(container_id)
                self._save(db, job)
            return job

    def lease_disposition(self, key: JobKey, disposition: str) -> JsonObject:
        """Update shared-lock disposition separately from workload exit."""
        with self.transaction() as db:
            job = self._job(db, key)
            job["lease_disposition"] = disposition
            self._save(db, job)
            return job

    def cleanup_fence_error(self, key: JobKey, error: str | None) -> None:
        """Record the current barrier to discharging a coordinated scope hold."""
        with self.transaction() as db:
            job = self._job(db, key)
            if job.get("cleanup_fence_error") != error:
                job["cleanup_fence_error"] = error
                self._save(db, job)

    @staticmethod
    def _verdict(
        job: JsonObject, verdict: str, reason: str, *, stop_ns: int | None = None
    ) -> None:
        if job["verdict"] is None:
            timestamp = utc_now()
            job.update(
                verdict=verdict,
                exit_reason=reason,
                observed_at=timestamp,
                terminal_boot_ns=boot_ns(),
            )
            if stop_ns is not None and job["targets"]:
                job.update(stop_requested_at=timestamp, stop_boot_ns=stop_ns)
            coordinated_gpu = bool(
                (job["start"] or {}).get("canhazgpu_grant_digest")
                or (
                    (job["start"] or {}).get("mgr_coordinated")
                    and job["admission"].get("gpu_uuid")
                )
            )
            if (
                verdict in {"time_limit_exceeded", "cancelled"}
                and job["lease_disposition"] == "withheld"
                and coordinated_gpu
            ):
                job["cleanup_fence_required"] = True

    @classmethod
    def _expire(cls, job: JsonObject, now: int) -> None:
        deadline = job["deadline_boot_ns"]
        if (
            deadline is not None
            and now >= deadline
            and job["profile"]["mode"] == "hard_deadline"
        ):
            cls._verdict(job, "time_limit_exceeded", "deadline", stop_ns=now)

    def decide(
        self,
        key: JobKey,
        *,
        action: str = "observe",
        exit_code: int | None = None,
        cleanup_required: bool = False,
        reason: str | None = None,
    ) -> JsonObject:
        """Serialize a host observation, deadline, or authorized stop request."""
        with self.transaction() as db:
            now = boot_ns()
            job = self._job(db, key)
            prior = job.copy()
            if job["boot_id"] != self.boot_id:
                if job["cleanup"] in {"pending", "unresolved"}:
                    job.update(cleanup="unresolved", cleanup_error="host_boot_changed")
                if job["lease_disposition"] == "withheld":
                    job["lease_disposition"] = "unresolved"
                self._verdict(job, "infrastructure_error", "host_boot_changed")
                if job != prior and job["admission"].get("gpu_uuid"):
                    record_end(
                        db,
                        job_id=key[0],
                        generation=key[1],
                        ended_boot_ns=job["exit_boot_ns"],
                        verdict=job["verdict"],
                        cleanup=job["cleanup"],
                    )
            else:
                if (
                    cleanup_required
                    and job["lease_disposition"] == "withheld"
                    and (
                        job["admission"].get("gpu_uuid")
                        or not (job["start"] or {}).get("mgr_coordinated")
                    )
                ):
                    job["cleanup_fence_required"] = True
                self._expire(job, now)
                if action == "complete" and job["origin_boot_ns"] is not None:
                    if job["verdict"] is None:
                        job["exit_code"] = exit_code
                        if exit_code is None:
                            self._verdict(
                                job,
                                "infrastructure_error",
                                "exit_status_unavailable",
                                stop_ns=now if cleanup_required else None,
                            )
                        else:
                            self._verdict(
                                job,
                                "success" if exit_code == 0 else "failure",
                                "process_exit",
                                stop_ns=now if cleanup_required else None,
                            )
                elif action == "cancel":
                    self._verdict(
                        job,
                        "cancelled",
                        reason or "operator_cancelled",
                        stop_ns=now,
                    )
                elif action == "setup_failed":
                    self._verdict(
                        job, "infrastructure_error", "start_gate_failed", stop_ns=now
                    )
            if job != prior:
                self._save(db, job)
            return job

    def stop_for_cleanup(self, key: JobKey) -> JsonObject:
        """Record a stop when verified terminal work leaves a running scope."""
        with self.transaction() as db:
            job = self._job(db, key)
            if job["verdict"] is not None and job["stop_boot_ns"] is None:
                job.update(stop_boot_ns=boot_ns(), stop_requested_at=utc_now())
                self._save(db, job)
            return job

    def notice(self, key: JobKey, *, acknowledged: bool) -> JsonObject:
        """Record delivery and acknowledgement of a due cooperative notice."""
        with self.transaction() as db:
            job = self._job(db, key)
            if not receipt(job)["notice_due"]:
                raise WatchdogError("conflict", "No cooperative notice is due")
            if not job.get("notice_delivered_at"):
                job["notice_delivered_at"] = utc_now()
            if acknowledged and not job.get("notice_acknowledged_at"):
                job["notice_acknowledged_at"] = utc_now()
            self._save(db, job)
            return job

    def cleanup(self, key: JobKey, error: str | None = None) -> JsonObject:
        """Report target exit or unresolved cleanup without rewriting the verdict."""
        with self.transaction() as db:
            job = self._job(db, key)
            if job["cleanup"] == "verified":
                return job
            if error is None and job["boot_id"] == self.boot_id:
                job.update(
                    cleanup="verified",
                    cleanup_error=None,
                    exit_at=utc_now(),
                    exit_boot_ns=boot_ns(),
                )
            else:
                job.update(
                    cleanup="unresolved", cleanup_error=error or "host_boot_changed"
                )
                if job["lease_disposition"] == "withheld" and (
                    job["admission"].get("gpu_uuid")
                    or not (job["start"] or {}).get("mgr_coordinated")
                ):
                    job["cleanup_fence_required"] = True
            if job["admission"].get("gpu_uuid") and job["verdict"] is not None:
                record_end(
                    db,
                    job_id=key[0],
                    generation=key[1],
                    ended_boot_ns=job["exit_boot_ns"],
                    verdict=job["verdict"],
                    cleanup=job["cleanup"],
                )
            self._save(db, job)
            return job

    def amend(
        self, key: JobKey, budget_s: float, actor: str, reason: str, operation_id: str
    ) -> JsonObject:
        """Amend an eligible live exploratory job from its original origin."""
        with self.transaction() as db:
            job = self._job(db, key)
            now = boot_ns()
            old = db.execute(
                "SELECT details FROM amendments WHERE job_id = ? AND generation = ? AND operation_id = ?",
                (*key, operation_id),
            ).fetchone()
            request = {"budget_s": budget_s, "actor": actor, "reason": reason}
            if old is not None:
                if json.loads(old["details"])["request"] != request:
                    raise WatchdogError(
                        "conflict", "Amendment identity has different inputs"
                    )
                return job
            self._expire(job, now)
            if (
                job["boot_id"] == self.boot_id
                and job["verdict"] is None
                and job["origin_boot_ns"] is not None
                and job["profile"]["allow_amendment"]
                and not job["profile"]["ranked"]
            ):
                old_deadline = job["deadline_boot_ns"]
                deadline = job["origin_boot_ns"] + int(budget_s * NS)
                job.update(
                    deadline_boot_ns=deadline, deadline_at=_utc_deadline(deadline, now)
                )
                self._expire(job, now)
                db.execute(
                    "INSERT INTO amendments VALUES (?, ?, ?, ?)",
                    (
                        *key,
                        operation_id,
                        canonical(
                            {
                                "request": request,
                                "old_deadline_boot_ns": old_deadline,
                                "new_deadline_boot_ns": deadline,
                                "amended_at": utc_now(),
                            }
                        ),
                    ),
                )
                self._save(db, job)
                return job
            self._save(db, job)
        raise WatchdogError(
            "conflict", "Only a live amendable exploratory job can change budget"
        )


def _utc_deadline(deadline: int, now: int) -> str:
    return datetime.fromtimestamp(time.time() + (deadline - now) / NS, UTC).isoformat()


def receipt(job: JsonObject) -> JsonObject:
    """Expose verdict and timings without disclosing private target data."""
    origin = job["origin_boot_ns"]
    deadline = job["deadline_boot_ns"]
    return {
        key: job[key]
        for key in (
            "job_id",
            "generation",
            "host",
            "boot_id",
            "revision",
            "admitted_at",
            "origin_boot_ns",
            "deadline_boot_ns",
            "deadline_at",
            "verdict",
            "exit_code",
            "exit_reason",
            "observed_at",
            "stop_requested_at",
            "exit_at",
            "cleanup",
            "cleanup_error",
        )
    } | {
        "gpu_uuid": job["admission"].get("gpu_uuid"),
        "lease_disposition": job.get("lease_disposition"),
        "cleanup_fence_required": bool(job.get("cleanup_fence_required", False)),
        "cleanup_fence_error": job.get("cleanup_fence_error"),
        "notice_delivered_at": job.get("notice_delivered_at"),
        "notice_acknowledged_at": job.get("notice_acknowledged_at"),
        "wall_time_s": (deadline - origin) / NS
        if deadline is not None
        else job["profile"]["wall_time_s"],
        "queue_seconds": max(0, origin - job["admitted_boot_ns"]) / NS
        if origin is not None
        else None,
        "notice_due": (
            deadline is not None
            and job["boot_id"] == boot_id()
            and job["profile"]["mode"] == "cooperative"
            and boot_ns() >= deadline
        ),
    }
