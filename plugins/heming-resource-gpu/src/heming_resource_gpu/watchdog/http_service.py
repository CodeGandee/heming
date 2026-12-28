"""Per-run HTTP/1.1-over-Unix-domain-socket service for Host Watchdog."""

from __future__ import annotations

import fcntl
import http.client
import json
import logging
import math
import os
import re
import signal
import socket
import socketserver
import sqlite3
import stat
import threading
import time
import uuid
from collections.abc import Callable, Collection, Mapping, Sequence
from contextlib import suppress
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler
from importlib.metadata import version
from pathlib import Path
from typing import Any, Self
from urllib.parse import quote, unquote, urlsplit

from heming._run_manifest import update_manifest

from . import guard, maintenance, mgr_client, targets
from .gpu_repair import CudaHelper, HelperResult, helper_deadline
from .gpu_telemetry import GpuSample, NvidiaTelemetry, ObservationUnavailable
from .ledger import (
    GPU_UUID,
    IDENTITY,
    NS,
    JobKey,
    JsonObject,
    Ledger,
    WatchdogError,
    boot_ns,
    canonical,
    digest,
    utc_now,
)
from .policy import (
    ComposedPolicy,
    ExecutorPolicy,
    HostPolicy,
    HostProfile,
    JobPolicy,
    MaintenancePolicy,
    StaleCudaParameters,
)

_LOG = logging.getLogger(__name__)
_MAX_REQUEST_BYTES = 256 * 1024
_MAX_RESPONSE_BYTES = 1024 * 1024
_HOST_SANITIZE = re.compile(r"[^a-zA-Z0-9_-]+")
_DEFAULT_GRACE_S = 2.0
_UNRESOLVED_MAINTENANCE = frozenset(
    {
        "helper_failed",
        "helper_timeout",
        "helper_probe_failed",
        "helper_cleanup_unresolved",
        "calculation_unverified",
        "return_to_service_unverified",
        "attempts_exhausted",
        "operator_reconciliation_required",
        "arbiter_lease_active",
        "arbiter_fence_unavailable",
        "arbiter_fence_rejected",
        "arbiter_unfence_pending",
        "arbiter_unfence_unavailable",
        "arbiter_unfence_rejected",
        "repair_helper_unconfigured",
    }
)


def _service_version() -> str:
    return version("heming-resource-gpu")


def _sanitize_host_name(raw: str | None) -> str:
    candidate = _HOST_SANITIZE.sub("-", (raw or socket.gethostname()).strip()).strip(
        "-_"
    )
    if not candidate or not candidate[0].isalnum():
        return "watchdog-host"
    return candidate[:64]


def _normalize_gpu_uuid(value: object, field: str = "gpu_uuid") -> str:
    if not isinstance(value, str) or not GPU_UUID.fullmatch(value):
        raise WatchdogError("invalid", f"{field} must be a full physical GPU UUID")
    return "GPU-" + value[4:].lower()


def _scope_id_for(job_id: str, generation: int) -> str:
    return "scope-" + digest([job_id, str(generation)])[:24]


def _parse_generation_int(raw: str) -> int:
    try:
        return int(raw)
    except ValueError:
        return 0


def _scope_receipt(scope_id: str, job: JsonObject) -> JsonObject:
    return {
        "scope_id": scope_id,
        "job_id": str(job["job_id"]),
        "generation": _parse_generation_int(str(job["generation"])),
        "gpu_uuid": job["admission"].get("gpu_uuid"),
        "deadline_boot_ns": job["deadline_boot_ns"],
        "verdict": job["verdict"],
        "cleanup": job["cleanup"],
        "cleanup_fence_required": bool(job.get("cleanup_fence_required", False)),
        "lease_disposition": job.get("lease_disposition") or "withheld",
        "exit_code": job.get("exit_code"),
        "exit_reason": job.get("exit_reason"),
        "cleanup_error": job.get("cleanup_error"),
        "cleanup_fence_error": job.get("cleanup_fence_error"),
        "observed_at": job.get("observed_at"),
        "stop_requested_at": job.get("stop_requested_at"),
        "exit_at": job.get("exit_at"),
    }


def _default_policy(
    *,
    host_name: str,
    mgr_admin_socket: Path,
    lock_dir: Path,
    docker_socket: str | None,
    helper_image: str | None,
) -> HostPolicy:
    maintenance_cfg: dict[str, MaintenancePolicy] = {}
    if helper_image is not None and docker_socket is not None:
        maintenance_cfg["gpu"] = MaintenancePolicy(
            handler="stale_cuda_context",
            mode="observation",
            parameters=StaleCudaParameters(helper_image=helper_image),
        )
    return HostPolicy(
        host=HostProfile(
            name=host_name,
            default_reserved_s=120.0,
            gpu_uuids=[],
            lock_dir=str(lock_dir),
            gpu_booking_owner_uid=None,
            canhazgpu_admin_socket=None,
            mgr_admin_socket=str(mgr_admin_socket),
        ),
        executor=ExecutorPolicy(
            kind="docker" if docker_socket is not None else "cgroup",
            docker_socket=docker_socket,
            guard_manager="user",
        ),
        jobs={
            "scope": JobPolicy(
                mode="hard_deadline",
                wall_time_s=120.0,
                grace_s=_DEFAULT_GRACE_S,
                ranked=False,
                allow_amendment=False,
            )
        },
        maintenance=maintenance_cfg,
    )


def _private_dir(path: Path) -> None:
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = path.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError(
            f"Directory must be operator-owned and not group/world writable: {path}"
        )


def _register_manifest_socket(
    manifest_path: Path, run_id: str, socket_path: Path
) -> None:
    with update_manifest(manifest_path, run_id) as data:
        data.setdefault("sockets", {})["watchdog"] = {
            "host_path": str(socket_path),
            "scope": "host_admin",
            "mode": "0600",
        }


@dataclass(frozen=True)
class HttpWatchdogConfig:
    """Runtime settings for the per-run HTTP/1.1-over-UDS Watchdog service.

    Attributes
    ----------
    socket_path : Path
        Unix domain socket bound with mode ``0600``.
    mgr_admin_socket : Path
        Per-run ``heming-run-mgr`` admin Unix domain socket.
    run_id : str
        Per-run identifier returned by ``/v1/health`` and ``/v1/audit``.
    state_dir : Path
        Private operator-owned state directory for the durable SQLite ledger.
    database_path : Path
        SQLite ledger path inside ``state_dir`` (or explicit override).
    host_name : str
        Normalized host identifier stored in ledger records.
    docker_socket : str or None
        Optional Docker daemon Unix socket path.
    helper_image : str or None
        Optional pinned ``sha256:...`` CUDA repair helper image.
    poll_s : float
        Scope supervisor polling interval in seconds.
    fence_retry_s : float
        Retry interval in seconds when waiting for ``heming-run-mgr`` lease
        drain or idle recovery.
    idle_sample_interval_s : float
        Delay between repeated idle telemetry samples in seconds.
    idle_samples : int
        Number of consecutive idle samples required before unfencing.
    repair_poll_s : float
        Poll interval for background lease drain before repair dispatch.
    repair_timeout_s : float
        Bounded timeout in seconds for a CUDA repair helper attempt.
    drain_timeout_s : float
        Maximum time in seconds to drain active HTTP requests on shutdown.
    request_timeout_s : float
        Per-connection HTTP read/write timeout in seconds.
    run_manifest_path : Path or None
        Optional path to ``<run-dir>/run-manifest.json`` for socket registration.
    composed_policy : ComposedPolicy or None
        Optional explicit Hydra policy overriding default host/job settings.
    """

    socket_path: Path
    mgr_admin_socket: Path
    run_id: str
    state_dir: Path
    database_path: Path
    host_name: str
    docker_socket: str | None = None
    helper_image: str | None = None
    poll_s: float = 0.05
    fence_retry_s: float = 0.25
    idle_sample_interval_s: float = 0.25
    idle_samples: int = 2
    repair_poll_s: float = 0.25
    repair_timeout_s: float = 30.0
    drain_timeout_s: float = 5.0
    request_timeout_s: float = 15.0
    run_manifest_path: Path | None = None
    composed_policy: ComposedPolicy | None = None


class WatchdogHttpApp:
    """Application controller for the per-run HTTP-over-UDS Watchdog daemon.

    Parameters
    ----------
    config : HttpWatchdogConfig
        Service configuration, socket locations, and retry intervals.
    heming_mgr : mgr_client.HemingMgrAdminClient or None, optional
        Optional preconfigured ``heming-run-mgr`` HTTP/UDS admin client.
    telemetry_factory : Callable[[Collection[str]], NvidiaTelemetry] or None, optional
        Factory producing GPU telemetry observers (injectable for tests).
    helper_factory : Callable[[str, str, str, str], CudaHelper] or None, optional
        Factory producing bounded CUDA repair helpers (injectable for tests).
    """

    def __init__(
        self,
        config: HttpWatchdogConfig,
        *,
        heming_mgr: mgr_client.HemingMgrAdminClient | None = None,
        telemetry_factory: Callable[[Collection[str]], NvidiaTelemetry] | None = None,
        helper_factory: Callable[[str, str, str, str], CudaHelper] | None = None,
    ) -> None:
        self.config = config
        self.heming_mgr = heming_mgr or mgr_client.HemingMgrAdminClient(
            config.mgr_admin_socket
        )
        self.telemetry_factory = telemetry_factory or NvidiaTelemetry
        self.helper_factory = helper_factory
        self._lock = threading.Lock()
        self._gpu_locks: dict[str, threading.Lock] = {}
        self._scope_threads: dict[JobKey, tuple[threading.Thread, threading.Event]] = {}
        self._repair_threads: list[threading.Thread] = []
        self._stop_event = threading.Event()
        self._ledger: Ledger | None = None

    @property
    def ledger(self) -> Ledger:
        """Return the initialized durable SQLite ledger."""
        if self._ledger is None:
            raise RuntimeError("WatchdogHttpApp has not been started")
        return self._ledger

    def start(self) -> None:
        """Initialize private durable state and recover any pending scopes."""
        _private_dir(self.config.state_dir.absolute())
        _private_dir(self.config.database_path.absolute().parent)
        db_path = self.config.database_path.absolute()
        fd = os.open(db_path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
            ):
                raise ValueError(
                    "Watchdog ledger must be a private operator-owned regular file"
                )
        finally:
            os.close(fd)

        ledger = Ledger(db_path)
        with ledger.transaction() as db:
            maintenance._initialize(db)

        if self.config.composed_policy is not None:
            settings = dict(self.config.composed_policy.settings)
            host_settings = dict(settings["host"])  # type: ignore[call-overload]
            host_settings["canhazgpu_admin_socket"] = None
            host_settings["mgr_admin_socket"] = str(
                self.config.mgr_admin_socket.absolute()
            )
            settings["host"] = host_settings
            jobs_settings = dict(settings.get("jobs", {}))  # type: ignore[call-overload]
            jobs_settings.setdefault(
                "scope",
                asdict(
                    JobPolicy(
                        mode="hard_deadline",
                        wall_time_s=120.0,
                        grace_s=_DEFAULT_GRACE_S,
                        ranked=False,
                        allow_amendment=False,
                    )
                ),
            )
            settings["jobs"] = jobs_settings
            provenance: JsonObject = {
                "source": self.config.composed_policy.source,
                "overrides": list(self.config.composed_policy.overrides),
            }
        else:
            policy = _default_policy(
                host_name=self.config.host_name,
                mgr_admin_socket=self.config.mgr_admin_socket.absolute(),
                lock_dir=self.config.state_dir.absolute() / "locks",
                docker_socket=self.config.docker_socket,
                helper_image=self.config.helper_image,
            )
            settings = asdict(policy)
            provenance = {"source": "http-default", "overrides": []}

        ledger.install(
            settings,
            provenance,
            f"uid:{os.geteuid()}",
            initial_only=True,
        )
        self._ledger = ledger

        for key in ledger.pending():
            self._ensure_supervisor(key)

    def close(self) -> None:
        """Stop all background scope supervisors and repair threads cleanly."""
        self._stop_event.set()
        with self._lock:
            scope_items = list(self._scope_threads.values())
            repair_threads = list(self._repair_threads)
        for _, wake_event in scope_items:
            wake_event.set()
        for thread, _ in scope_items:
            thread.join(timeout=2.0)
        for thread in repair_threads:
            thread.join(timeout=2.0)

    def _gpu_lock(self, gpu_uuid: str) -> threading.Lock:
        key = gpu_uuid.lower()
        with self._lock:
            lock = self._gpu_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._gpu_locks[key] = lock
            return lock

    def _management_clients(self) -> tuple[str, ...]:
        clients = set(StaleCudaParameters().management_clients)
        active = self.ledger.active()["settings"]
        for handler in active.get("maintenance", {}).values():
            params = handler.get("parameters", {})
            for client in params.get("management_clients", ()):
                if isinstance(client, str):
                    clients.add(client)
        return tuple(sorted(clients))

    def _check_idle_repeated(self, gpu_uuid: str) -> tuple[bool, list[GpuSample]]:
        telemetry = self.telemetry_factory(self._management_clients())
        samples: list[GpuSample] = []
        count = max(2, self.config.idle_samples)
        try:
            for index in range(count):
                if index > 0 and self._stop_event.wait(
                    self.config.idle_sample_interval_s
                ):
                    return False, samples
                samples.append(telemetry.sample(gpu_uuid))
        except (OSError, ValueError, ObservationUnavailable):
            return False, samples
        first_pci = samples[0].pci
        ok = all(
            sample.gpu_uuid.lower() == gpu_uuid.lower()
            and sample.pci == first_pci
            and sample.occupants == frozenset()
            and sample.utilization == 0
            and 0 <= sample.used_mib <= 4
            for sample in samples
        )
        return ok, samples

    def _idle_checker(self, gpu_uuid: str) -> bool:
        ok, _ = self._check_idle_repeated(gpu_uuid)
        return ok

    def _ensure_supervisor(self, key: JobKey) -> None:
        with self._lock:
            existing = self._scope_threads.get(key)
            if existing is not None and existing[0].is_alive():
                existing[1].set()
                return
            wake_event = threading.Event()
            thread = threading.Thread(
                name=f"watchdog-scope-{key[0]}-{key[1]}",
                target=self._run_supervisor,
                args=(key, wake_event),
                daemon=True,
            )
            self._scope_threads[key] = (thread, wake_event)
            thread.start()

    def _wake_supervisor(self, key: JobKey) -> None:
        with self._lock:
            entry = self._scope_threads.get(key)
            if entry is not None:
                entry[1].set()

    def _run_supervisor(self, key: JobKey, wake_event: threading.Event) -> None:
        try:
            guard.supervise(
                self.ledger,
                key,
                stop_event=self._stop_event,
                wake_event=wake_event,
                idle_checker=self._idle_checker,
                mgr_admin_socket=str(self.config.mgr_admin_socket.absolute()),
                poll_s=self.config.poll_s,
                fence_retry_s=self.config.fence_retry_s,
            )
        except WatchdogError:
            _LOG.exception("Permanent ledger error supervising scope %s", key)
            with suppress(WatchdogError):
                self.ledger.lease_disposition(key, "unresolved")
        except (OSError, RuntimeError, ValueError, sqlite3.Error):
            _LOG.exception("Unexpected error supervising scope %s", key)
        finally:
            with self._lock:
                entry = self._scope_threads.get(key)
                if entry is not None and entry[0] is threading.current_thread():
                    self._scope_threads.pop(key, None)

    def health(self) -> JsonObject:
        """Return ``GET /v1/health`` service metadata."""
        return {
            "service": "heming-watchdog",
            "version": _service_version(),
            "run_id": self.config.run_id,
            "status": "ok",
            "pid": os.getpid(),
        }

    def create_scope(self, payload: JsonObject) -> JsonObject:
        """Register and arm a coordinated wall-time scope without local GPU locks.

        Parameters
        ----------
        payload : JsonObject
            Validated ``POST /v1/scopes`` request object.

        Returns
        -------
        JsonObject
            Durable scope receipt (idempotent on identical ``job_id`` +
            ``generation``).
        """
        raw_job_id = payload.get("job_id")
        if (
            not isinstance(raw_job_id, str)
            or not raw_job_id
            or "\0" in raw_job_id
            or not IDENTITY.fullmatch(raw_job_id)
        ):
            raise WatchdogError(
                "invalid", "job_id must be a valid non-empty identifier"
            )
        raw_generation = payload.get("generation")
        if type(raw_generation) is not int or raw_generation < 0:
            raise WatchdogError("invalid", "generation must be a non-negative integer")
        raw_gpu_uuid = payload.get("gpu_uuid")
        gpu_uuid = (
            _normalize_gpu_uuid(raw_gpu_uuid) if raw_gpu_uuid is not None else None
        )
        raw_deadline_s = payload.get("deadline_s")
        if (
            isinstance(raw_deadline_s, bool)
            or not isinstance(raw_deadline_s, (int, float))
            or not math.isfinite(raw_deadline_s)
            or not 0 < raw_deadline_s <= 31_536_000
        ):
            raise WatchdogError(
                "invalid", "deadline_s must be a positive finite duration"
            )
        deadline_s = float(raw_deadline_s)
        cutoff = payload.get("deadline_boot_ns")
        if cutoff is not None and (type(cutoff) is not int or cutoff <= 0):
            raise WatchdogError(
                "invalid", "deadline_boot_ns must be a positive integer"
            )
        raw_grace_s = payload.get("grace_s")
        if raw_grace_s is None:
            grace_s = _DEFAULT_GRACE_S
        elif (
            isinstance(raw_grace_s, bool)
            or not isinstance(raw_grace_s, (int, float))
            or not math.isfinite(raw_grace_s)
            or not 0 <= raw_grace_s <= 3600
        ):
            raise WatchdogError(
                "invalid", "grace_s must be null or a finite duration in [0, 3600]"
            )
        else:
            grace_s = float(raw_grace_s)

        raw_target = payload.get("target")
        if not isinstance(raw_target, dict):
            raise WatchdogError("invalid", "target must be a JSON object")
        normalized_target_input: JsonObject = {
            "kind": raw_target.get("kind"),
            "cgroup_path": raw_target.get("cgroup_path"),
            "container_id": raw_target.get("container_id"),
            "pid": raw_target.get("pid"),
            "start_ticks": raw_target.get("start_ticks"),
        }

        if "labels" in raw_target or "started_at" in raw_target:
            if raw_target.get("kind") != "container":
                raise WatchdogError(
                    "invalid", "Container identity on a different target"
                )
            normalized_target_input.update(
                labels=raw_target.get("labels"), started_at=raw_target.get("started_at")
            )
        key: JobKey = (raw_job_id, str(raw_generation))
        scope_id = _scope_id_for(raw_job_id, raw_generation)
        admission: JsonObject = {
            "policy": "scope",
            "deadline_s": deadline_s,
            "grace_s": grace_s,
            "target_request": normalized_target_input,
        }
        if gpu_uuid is not None:
            admission["gpu_uuid"] = gpu_uuid
        if cutoff is not None:
            admission["deadline_boot_ns"] = cutoff

        uid = os.geteuid()
        with self._lock:
            existing_scope_id = self.ledger.scope_id_for(key)
            if existing_scope_id is not None:
                job = self.ledger.job(key)
                if (job["owner_uid"], job["admission"]) != (uid, admission):
                    raise WatchdogError(
                        "conflict",
                        "Scope already exists for job_id and generation with different inputs",
                    )
                decided = self.ledger.decide(key)
                return _scope_receipt(existing_scope_id, decided)

            prepared_target = targets.prepare_http_target(
                normalized_target_input,
                docker_socket=self.config.docker_socket,
            )
            now = boot_ns()
            registration: JsonObject = {
                "mgr_coordinated": True,
                "manual_completion": True,
                "lease_boot_ns": now,
                "idle_baseline": {
                    "utilization": 0,
                    "used_mib": 0,
                    "compute_pids": [],
                },
                "target": normalized_target_input,
            }
            if cutoff is not None:
                if cutoff <= now:
                    raise WatchdogError("invalid", "host cutoff already elapsed")
                registration["deadline_boot_ns"] = min(
                    cutoff, now + int(deadline_s * NS)
                )
            self.ledger.admit(
                key,
                uid,
                admission,
                profile_override={"wall_time_s": deadline_s, "grace_s": grace_s},
            )
            self.ledger.register_scope(scope_id, key)
            self.ledger.stage(key, registration, prepared_target)
            self.ledger.guard_ready(key, True)
            self.ledger.attached(key)
            job = self.ledger.activate(key)

        self._ensure_supervisor(key)
        return _scope_receipt(scope_id, job)

    def get_scope(self, scope_id: str) -> JsonObject:
        """Read the authoritative status receipt for an existing scope."""
        key = self.ledger.scope_key(scope_id)
        job = self.ledger.decide(key)
        return _scope_receipt(scope_id, job)

    def complete_scope(self, scope_id: str, payload: JsonObject) -> JsonObject:
        """Report workload completion while preserving authoritative timeout verdicts.

        Parameters
        ----------
        scope_id : str
            Registered scope identifier.
        payload : JsonObject
            Request containing ``exit_code`` (``int | None``) and
            ``cleanup_required`` (``bool``).

        Returns
        -------
        JsonObject
            Updated durable scope receipt.
        """
        key = self.ledger.scope_key(scope_id)
        exit_code = payload.get("exit_code")
        if exit_code is not None and (
            type(exit_code) is not int or not -255 <= exit_code <= 255
        ):
            raise WatchdogError(
                "invalid", "exit_code must be null or an integer in [-255, 255]"
            )
        cleanup_required = payload.get("cleanup_required", False)
        if type(cleanup_required) is not bool:
            raise WatchdogError("invalid", "cleanup_required must be a boolean")

        job = self.ledger.decide(
            key,
            action="complete",
            exit_code=exit_code,
            cleanup_required=cleanup_required,
        )
        # Fast-path clean exits so immediate back-to-back callers observe verified
        # release without waiting on a supervisor poll tick.
        if (
            job["verdict"] in {"success", "failure", "infrastructure_error"}
            and not job.get("cleanup_fence_required")
            and job["cleanup"] == "pending"
        ):
            scope_targets = [
                target
                for target in job["targets"]
                if target.get("container_id") not in job["retired_targets"]
            ]
            try:
                if guard._verify_exit(self.ledger, key, scope_targets):
                    updated = self.ledger.job(key)
                    guard._settle_lease(
                        self.ledger,
                        key,
                        updated,
                        idle_checker=self._idle_checker,
                        mgr_admin_socket=str(self.config.mgr_admin_socket.absolute()),
                    )
                    job = self.ledger.job(key)
            except targets.PermanentTargetError:
                job = self.ledger.job(key)

        self._wake_supervisor(key)
        return _scope_receipt(scope_id, job)

    def cancel_scope(self, scope_id: str, payload: JsonObject) -> JsonObject:
        """Cancel a registered scope and trigger cleanup fencing via ``heming-run-mgr``.

        Parameters
        ----------
        scope_id : str
            Registered scope identifier.
        payload : JsonObject
            Request containing optional ``reason`` (``str | None``).

        Returns
        -------
        JsonObject
            Updated durable scope receipt.
        """
        key = self.ledger.scope_key(scope_id)
        reason = payload.get("reason")
        if reason is not None and (
            not isinstance(reason, str) or "\0" in reason or len(reason) > 1024
        ):
            raise WatchdogError(
                "invalid", "reason must be null or a valid string up to 1024 chars"
            )
        job = self.ledger.decide(key, action="cancel", reason=reason)
        self._wake_supervisor(key)
        return _scope_receipt(scope_id, job)

    def _record_maintenance_incident(
        self,
        *,
        incident_id: str,
        gpu_uuid: str,
        token: str,
        disposition: str,
        fence_error: str | None = None,
    ) -> None:
        revision = self.ledger.active()["revision"]
        with self.ledger.transaction() as db:
            db.execute(
                """
                INSERT INTO maintenance_incidents (
                    id, handler, host, boot_id, gpu_uuid, lease_id, trigger,
                    revision, disposition, lock_dir, hold_token, observed_at,
                    fence_socket, fence_error, fence_backend
                ) VALUES (?, 'stale_cuda_context', ?, ?, ?, NULL, 'http_repair',
                          ?, ?, ?, ?, ?, ?, ?, 'heming_mgr')
                ON CONFLICT(id) DO UPDATE SET
                    disposition = excluded.disposition,
                    observed_at = excluded.observed_at,
                    fence_error = excluded.fence_error
                """,
                (
                    incident_id,
                    self.config.host_name,
                    self.ledger.boot_id,
                    gpu_uuid,
                    revision,
                    disposition,
                    str(self.config.state_dir.absolute() / "locks"),
                    token,
                    utc_now(),
                    str(self.config.mgr_admin_socket.absolute()),
                    fence_error,
                ),
            )

    def _update_maintenance_incident(
        self,
        incident_id: str,
        *,
        disposition: str,
        fence_error: str | None,
        recovery_disposition: str | None = None,
        after_samples: list[GpuSample] | None = None,
    ) -> None:
        with self.ledger.transaction() as db:
            if after_samples is not None:
                db.execute(
                    "UPDATE maintenance_incidents SET after_samples = ? WHERE id = ?",
                    (
                        canonical([asdict(sample) for sample in after_samples]),
                        incident_id,
                    ),
                )
            if recovery_disposition is not None:
                db.execute(
                    "UPDATE maintenance_incidents SET recovery_disposition = ? WHERE id = ?",
                    (recovery_disposition, incident_id),
                )
            db.execute(
                "UPDATE maintenance_incidents "
                "SET disposition = ?, fence_error = ?, observed_at = ? WHERE id = ?",
                (disposition, fence_error, utc_now(), incident_id),
            )

    def _run_repair_helper(
        self, incident_id: str, gpu_uuid: str
    ) -> HelperResult | None:
        helper_image = self.config.helper_image
        if helper_image is None and self.helper_factory is None:
            return None
        image = helper_image or ("sha256:" + "0" * 64)
        token = uuid.uuid4().hex
        revision = self.ledger.active()["revision"]
        with self.ledger.transaction() as db:
            db.execute(
                """
                INSERT INTO maintenance_attempts (
                    token, incident_id, revision, image, dispatched_at, disposition
                ) VALUES (?, ?, ?, ?, ?, 'preparing')
                """,
                (token, incident_id, revision, image, utc_now()),
            )
        if self.helper_factory is not None:
            helper = self.helper_factory(token, self.config.host_name, gpu_uuid, image)
        else:
            helper = CudaHelper(
                token,
                self.config.host_name,
                gpu_uuid,
                image,
                self.config.docker_socket,
            )
        target: str | None = None
        telemetry = self.telemetry_factory(self._management_clients())
        try:
            deadline = helper_deadline(self.config.repair_timeout_s)
            target = helper.prepare(self.config.repair_timeout_s)
            with self.ledger.transaction() as db:
                db.execute(
                    "UPDATE maintenance_attempts SET target = ?, disposition = 'starting' "
                    "WHERE token = ?",
                    (target, token),
                )
            result = helper.run(target, telemetry, deadline)
        except (OSError, ValueError, ObservationUnavailable):
            result = helper.stop(target, "helper_probe_failed")
        with self.ledger.transaction() as db:
            db.execute(
                "UPDATE maintenance_attempts "
                "SET disposition = ?, exited = ?, exit_code = ? WHERE token = ?",
                (result.outcome, int(result.exited), result.exit_code, token),
            )
        if (
            result.outcome == "calculation_verified"
            and result.exited
            and target is not None
        ):
            with suppress(OSError, ValueError, ObservationUnavailable):
                helper.remove(target)
        return result

    def _execute_repair_and_unfence(
        self,
        incident_id: str,
        gpu_uuid: str,
        reason: str,
        fence_result: mgr_client.FenceResult,
    ) -> JsonObject:
        helper_result = self._run_repair_helper(incident_id, gpu_uuid)
        attempts = self._attempts_for(incident_id)
        if helper_result is not None and (
            helper_result.outcome != "calculation_verified" or not helper_result.exited
        ):
            self._update_maintenance_incident(
                incident_id,
                disposition=helper_result.outcome,
                fence_error=None,
            )
            return {
                "incident_id": incident_id,
                "gpu_uuid": gpu_uuid,
                "reason": reason,
                "disposition": helper_result.outcome,
                "fenced": True,
                "lease_active": False,
                "remaining_owners": sorted(fence_result.fences),
                "fence_error": None,
                "observed_at": utc_now(),
                "attempts": attempts,
            }

        idle_ok, after_samples = self._check_idle_repeated(gpu_uuid)
        if not idle_ok:
            self._update_maintenance_incident(
                incident_id,
                disposition="return_to_service_unverified",
                fence_error=None,
                after_samples=after_samples,
            )
            return {
                "incident_id": incident_id,
                "gpu_uuid": gpu_uuid,
                "reason": reason,
                "disposition": "return_to_service_unverified",
                "fenced": True,
                "lease_active": False,
                "remaining_owners": sorted(fence_result.fences),
                "fence_error": None,
                "observed_at": utc_now(),
                "attempts": attempts,
            }

        target_disposition = "recovered" if helper_result is not None else "healthy"
        self._update_maintenance_incident(
            incident_id,
            disposition=target_disposition,
            fence_error="arbiter_unfence_pending",
            recovery_disposition=target_disposition,
            after_samples=after_samples,
        )
        try:
            unfence = self.heming_mgr.unfence_watchdog(gpu_uuid)
        except mgr_client.HemingMgrAdminError as exc:
            error_code = (
                "arbiter_unfence_rejected"
                if exc.is_permanent
                else "arbiter_unfence_unavailable"
            )
            self._update_maintenance_incident(
                incident_id,
                disposition=error_code,
                fence_error=error_code,
            )
            return {
                "incident_id": incident_id,
                "gpu_uuid": gpu_uuid,
                "reason": reason,
                "disposition": error_code,
                "fenced": True,
                "lease_active": False,
                "remaining_owners": sorted(fence_result.fences),
                "fence_error": error_code,
                "observed_at": utc_now(),
                "attempts": attempts,
            }

        self._update_maintenance_incident(
            incident_id,
            disposition=target_disposition,
            fence_error=None,
            recovery_disposition=target_disposition,
        )
        return {
            "incident_id": incident_id,
            "gpu_uuid": gpu_uuid,
            "reason": reason,
            "disposition": target_disposition,
            "fenced": unfence.fenced,
            "lease_active": False,
            "remaining_owners": list(unfence.remaining_owners),
            "fence_error": None,
            "observed_at": utc_now(),
            "attempts": attempts,
        }

    def _drain_and_repair_async(
        self, incident_id: str, gpu_uuid: str, reason: str
    ) -> None:
        while not self._stop_event.wait(self.config.repair_poll_s):
            with self._gpu_lock(gpu_uuid):
                try:
                    fenced = self.heming_mgr.fence_watchdog(gpu_uuid, reason)
                except mgr_client.HemingMgrAdminError as exc:
                    if exc.is_permanent:
                        self._update_maintenance_incident(
                            incident_id,
                            disposition="arbiter_fence_rejected",
                            fence_error="arbiter_fence_rejected",
                        )
                        return
                    self._update_maintenance_incident(
                        incident_id,
                        disposition="arbiter_fence_unavailable",
                        fence_error="arbiter_fence_unavailable",
                    )
                    continue
                if fenced.lease_active:
                    continue
                self._execute_repair_and_unfence(incident_id, gpu_uuid, reason, fenced)
                return

    def _attempts_for(self, incident_id: str) -> list[JsonObject]:
        with self.ledger.transaction(write=False) as db:
            return [
                dict(row)
                for row in db.execute(
                    "SELECT token, revision, image, target, dispatched_at, "
                    "disposition, exited, exit_code "
                    "FROM maintenance_attempts WHERE incident_id = ? ORDER BY rowid",
                    (incident_id,),
                )
            ]

    def maintenance_repair(self, payload: JsonObject) -> tuple[int, JsonObject]:
        """Fence a GPU via ``heming-run-mgr`` under ``watchdog``, drain, repair, and unfence.

        Parameters
        ----------
        payload : JsonObject
            Request containing ``gpu_uuid`` and optional ``reason``.

        Returns
        -------
        tuple[int, JsonObject]
            ``(200, receipt)`` if repair completed synchronously or ``(202, receipt)``
            if the GPU is fenced and waiting asynchronously for an active lease
            to drain.
        """
        gpu_uuid = _normalize_gpu_uuid(payload.get("gpu_uuid"))
        raw_reason = payload.get("reason")
        if raw_reason is not None and (
            not isinstance(raw_reason, str)
            or "\0" in raw_reason
            or len(raw_reason) > 1024
        ):
            raise WatchdogError(
                "invalid", "reason must be null or a valid string up to 1024 chars"
            )
        reason = raw_reason or "Watchdog maintenance repair"
        incident_id = "repair-" + uuid.uuid4().hex[:24]
        token = uuid.uuid4().hex

        with self._gpu_lock(gpu_uuid):
            try:
                fenced = self.heming_mgr.fence_watchdog(gpu_uuid, reason)
            except mgr_client.HemingMgrAdminError as exc:
                if exc.status_code == 404:
                    raise WatchdogError("not_found", str(exc)) from None
                if exc.is_permanent:
                    raise WatchdogError("invalid", str(exc)) from None
                self._record_maintenance_incident(
                    incident_id=incident_id,
                    gpu_uuid=gpu_uuid,
                    token=token,
                    disposition="arbiter_fence_unavailable",
                    fence_error="arbiter_fence_unavailable",
                )
                raise WatchdogError("unavailable", str(exc)) from None

            if fenced.lease_active:
                self._record_maintenance_incident(
                    incident_id=incident_id,
                    gpu_uuid=gpu_uuid,
                    token=token,
                    disposition="arbiter_lease_active",
                    fence_error=None,
                )
                thread = threading.Thread(
                    name=f"watchdog-repair-{incident_id}",
                    target=self._drain_and_repair_async,
                    args=(incident_id, gpu_uuid, reason),
                    daemon=True,
                )
                with self._lock:
                    self._repair_threads = [
                        item for item in self._repair_threads if item.is_alive()
                    ]
                    self._repair_threads.append(thread)
                thread.start()
                return 202, {
                    "incident_id": incident_id,
                    "gpu_uuid": gpu_uuid,
                    "reason": reason,
                    "disposition": "arbiter_lease_active",
                    "fenced": True,
                    "lease_active": True,
                    "remaining_owners": sorted(fenced.fences),
                    "fence_error": None,
                    "observed_at": utc_now(),
                    "attempts": [],
                }

            self._record_maintenance_incident(
                incident_id=incident_id,
                gpu_uuid=gpu_uuid,
                token=token,
                disposition="repair_dispatched",
                fence_error=None,
            )
            receipt = self._execute_repair_and_unfence(
                incident_id, gpu_uuid, reason, fenced
            )
            return 200, receipt

    def audit(self, payload: JsonObject) -> JsonObject:
        """Combine Watchdog's durable ledger with ``heming-run-mgr``'s ``GET /v1/audit``.

        Parameters
        ----------
        payload : JsonObject
            Request containing optional ``gpu_uuids`` filter list.

        Returns
        -------
        JsonObject
            Audit report with ``devices`` list and aggregate ``summary``.
        """
        raw_uuids = payload.get("gpu_uuids")
        requested_uuids: list[str] | None = None
        if raw_uuids is not None:
            if not isinstance(raw_uuids, list):
                raise WatchdogError(
                    "invalid", "gpu_uuids must be null or a list of GPU UUIDs"
                )
            requested_uuids = [
                _normalize_gpu_uuid(item, f"gpu_uuids[{idx}]")
                for idx, item in enumerate(raw_uuids)
            ]

        mgr_devices: dict[str, JsonObject] = {}
        mgr_run_id: str | None = None
        mgr_state: str | None = None
        mgr_error: str | None = None
        try:
            mgr_audit = self.heming_mgr.audit()
            mgr_run_id = str(mgr_audit["run_id"])
            mgr_state = str(mgr_audit["state"])
            for entry in mgr_audit["devices"]:
                raw = entry.get("gpu_uuid")
                if isinstance(raw, str):
                    normalized = (
                        "GPU-" + raw[4:].lower() if GPU_UUID.fullmatch(raw) else raw
                    )
                    mgr_devices[normalized.lower()] = {
                        **entry,
                        "gpu_uuid": normalized,
                    }
        except mgr_client.HemingMgrAdminError as exc:
            mgr_error = str(exc)

        if requested_uuids is not None:
            ordered_uuids = list(dict.fromkeys(requested_uuids))
        else:
            all_uuids: set[str] = {entry["gpu_uuid"] for entry in mgr_devices.values()}
            all_uuids.update(self.ledger.touched_gpus())
            with self.ledger.transaction(write=False) as db:
                for row in db.execute(
                    "SELECT DISTINCT gpu_uuid FROM maintenance_incidents"
                ):
                    if isinstance(row["gpu_uuid"], str):
                        all_uuids.add(row["gpu_uuid"])
            ordered_uuids = sorted(all_uuids)

        devices_out: list[JsonObject] = []
        counts = {
            "verified_release": 0,
            "subsequent_legitimate_use": 0,
            "unresolved": 0,
            "fenced": 0,
        }

        for gpu_uuid in ordered_uuids:
            mgr_dev = mgr_devices.get(gpu_uuid.lower())
            latest_job = self.ledger.latest_job_for_gpu(gpu_uuid)
            with self.ledger.transaction(write=False) as db:
                incidents = [
                    dict(row)
                    for row in db.execute(
                        "SELECT id AS incident_id, trigger, disposition, observed_at, "
                        "fence_error, recovery_disposition "
                        "FROM maintenance_incidents WHERE gpu_uuid = ? ORDER BY rowid",
                        (gpu_uuid,),
                    )
                ]
            latest_incident = incidents[-1] if incidents else None

            fences: dict[str, str] = {}
            if isinstance(mgr_dev, dict) and isinstance(mgr_dev.get("fences"), dict):
                fences = {str(k): str(v) for k, v in mgr_dev["fences"].items()}
            if fences:
                counts["fenced"] += 1

            lease_active = bool(mgr_dev.get("lease_active")) if mgr_dev else False
            mgr_status = mgr_dev.get("status") if mgr_dev else None
            last_holder = mgr_dev.get("last_holder") if mgr_dev else None
            last_quality = mgr_dev.get("last_quality") if mgr_dev else None

            disposition = "unresolved"
            owner: str | None = None
            reason = "unknown"

            if mgr_error is not None:
                reason = "heming_mgr_audit_unavailable"
                owner = "watchdog"
            elif fences:
                owner = "watchdog" if "watchdog" in fences else min(fences)
                reason = fences[owner]
            elif latest_job is not None and (
                latest_job.get("cleanup") == "unresolved"
                or latest_job.get("lease_disposition") == "unresolved"
                or latest_job.get("cleanup_fence_error") is not None
            ):
                reason = str(
                    latest_job.get("cleanup_fence_error")
                    or latest_job.get("cleanup_error")
                    or "scope_unresolved"
                )
                owner = str(latest_job["job_id"])
            elif latest_incident is not None and (
                latest_incident.get("fence_error") is not None
                or latest_incident.get("disposition") in _UNRESOLVED_MAINTENANCE
            ):
                reason = str(
                    latest_incident.get("fence_error")
                    or latest_incident.get("disposition")
                )
                owner = "watchdog"
            elif lease_active:
                disposition = "subsequent_legitimate_use"
                reason = "active_heming_mgr_lease"
                owner = str(last_holder) if last_holder else "active_lease"
            elif mgr_dev is None:
                reason = "device_unknown_to_heming_mgr"
                owner = "watchdog"
            elif mgr_status == "EXTERNAL_BUSY":
                reason = "external_busy"
                owner = "external"
            elif mgr_status in {"IDLE", "STANDBY"}:
                if latest_job is None or (
                    latest_job.get("cleanup") == "verified"
                    and latest_job.get("lease_disposition") == "released"
                ):
                    disposition = "verified_release"
                    reason = "heming_mgr_idle"
                else:
                    reason = "scope_exit_unverified"
                    owner = str(latest_job["job_id"])
            else:
                reason = str(mgr_status or "unknown").lower()
                owner = "watchdog"

            counts[disposition] += 1
            latest_scope_summary: JsonObject | None = None
            if latest_job is not None:
                key: JobKey = (str(latest_job["job_id"]), str(latest_job["generation"]))
                sid = self.ledger.scope_id_for(key)
                latest_scope_summary = {
                    "scope_id": sid,
                    "job_id": latest_job["job_id"],
                    "generation": _parse_generation_int(str(latest_job["generation"])),
                    "verdict": latest_job["verdict"],
                    "cleanup": latest_job["cleanup"],
                    "cleanup_fence_required": bool(
                        latest_job.get("cleanup_fence_required", False)
                    ),
                    "lease_disposition": latest_job.get("lease_disposition"),
                }

            devices_out.append(
                {
                    "gpu_uuid": gpu_uuid,
                    "disposition": disposition,
                    "reason": reason,
                    "owner": owner,
                    "heming_mgr_status": mgr_status,
                    "lease_active": lease_active,
                    "fences": fences,
                    "last_holder": last_holder,
                    "last_quality": last_quality,
                    "incidents": incidents,
                    "latest_scope": latest_scope_summary,
                }
            )

        summary: JsonObject = {
            "run_id": self.config.run_id,
            "heming_mgr_run_id": mgr_run_id,
            "heming_mgr_state": mgr_state,
            "heming_mgr_error": mgr_error,
            "total": len(devices_out),
            "verified_release": counts["verified_release"],
            "subsequent_legitimate_use": counts["subsequent_legitimate_use"],
            "unresolved": counts["unresolved"],
            "fenced": counts["fenced"],
            "clean": counts["unresolved"] == 0 and mgr_error is None,
        }
        return {"devices": devices_out, "summary": summary}


def _http_status_for_error(code: str) -> int:
    mapping = {
        "invalid": 400,
        "invalid_policy": 400,
        "forbidden": 403,
        "not_found": 404,
        "conflict": 409,
        "setup_failed": 422,
        "unavailable": 503,
        "runtime_unavailable": 503,
    }
    return mapping.get(code, 500)


class _UnixThreadingHTTPServer(socketserver.ThreadingUnixStreamServer):
    """Stdlib multi-threaded HTTP/1.1 server listening on an ``AF_UNIX`` socket."""

    daemon_threads = True
    request_queue_size = 64
    server_name = "localhost"
    server_port = 0

    def __init__(self, socket_path: Path, app: WatchdogHttpApp) -> None:
        self.app = app
        self.shutting_down = False
        self._active_lock = threading.Lock()
        self._active_requests = 0
        self._active_zero = threading.Condition(self._active_lock)
        old_umask = os.umask(0o177)
        try:
            super().__init__(str(socket_path), _WatchdogHTTPHandler)
        finally:
            os.umask(old_umask)
        os.chmod(socket_path, 0o600)

    def begin_request(self) -> bool:
        """Track an active request unless shutdown has started."""
        with self._active_lock:
            if self.shutting_down:
                return False
            self._active_requests += 1
            return True

    def end_request(self) -> None:
        """Mark one active request complete and notify any draining caller."""
        with self._active_lock:
            self._active_requests = max(0, self._active_requests - 1)
            if self._active_requests == 0:
                self._active_zero.notify_all()

    def begin_shutdown(self, drain_timeout_s: float) -> None:
        """Stop admitting new requests and wait up to ``drain_timeout_s`` to drain."""
        deadline = time.monotonic() + drain_timeout_s
        with self._active_lock:
            self.shutting_down = True
            while self._active_requests > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._active_zero.wait(remaining)


class _WatchdogHTTPHandler(BaseHTTPRequestHandler):
    """HTTP/1.1 JSON router for ``heming-host-mgr watchdog serve``."""

    protocol_version = "HTTP/1.1"
    server: _UnixThreadingHTTPServer  # type: ignore[assignment]

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(self.server.app.config.request_timeout_s)

    def address_string(self) -> str:
        return "unix"

    def log_message(self, format: str, *args: object) -> None:
        _LOG.debug(format, *args)

    def _send_json(self, status: int, body: JsonObject) -> None:
        encoded = json.dumps(body, allow_nan=False, separators=(",", ":")).encode(
            "utf-8"
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(encoded)
        self.close_connection = True

    def _read_json_body(self, *, allow_empty: bool = False) -> JsonObject:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            if allow_empty:
                return {}
            raise WatchdogError("invalid", "Content-Length header is required")
        try:
            length = int(raw_length)
        except ValueError:
            raise WatchdogError("invalid", "Invalid Content-Length header") from None
        if length < 0:
            raise WatchdogError("invalid", "Negative Content-Length header")
        if length > _MAX_REQUEST_BYTES:
            raise _PayloadTooLargeError("Request body exceeds maximum allowed size")
        if length == 0:
            if allow_empty:
                return {}
            raise WatchdogError("invalid", "Request body must be a JSON object")
        raw = self.rfile.read(length)
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise WatchdogError("invalid", "Request body must be valid JSON") from None
        if not isinstance(decoded, dict):
            raise WatchdogError("invalid", "Request body must be a JSON object")
        return decoded

    def _handle_request(self, method: str) -> None:
        if not self.server.begin_request():
            self._send_json(
                503,
                {"error": "unavailable", "message": "Service is shutting down"},
            )
            return
        try:
            path = urlsplit(self.path).path.rstrip("/") or "/"
            segments = [unquote(part) for part in path.lstrip("/").split("/") if part]
            status, body = self._route(method, segments)
            self._send_json(status, body)
        except _PayloadTooLargeError as exc:
            self._send_json(413, {"error": "payload_too_large", "message": str(exc)})
        except WatchdogError as exc:
            self._send_json(
                _http_status_for_error(exc.code),
                {"error": exc.code, "message": str(exc)},
            )
        except Exception:  # noqa: BLE001
            _LOG.exception("Unhandled error handling %s %s", method, self.path)
            self._send_json(
                500,
                {"error": "internal_error", "message": "Internal watchdog error"},
            )
        finally:
            self.server.end_request()

    def _route(self, method: str, segments: list[str]) -> tuple[int, JsonObject]:
        app = self.server.app
        if segments == ["v1", "health"]:
            if method != "GET":
                return 405, {"error": "method_not_allowed", "message": "Use GET"}
            return 200, app.health()

        if segments == ["v1", "scopes"]:
            if method != "POST":
                return 405, {"error": "method_not_allowed", "message": "Use POST"}
            return 201, app.create_scope(self._read_json_body())

        if len(segments) == 3 and segments[:2] == ["v1", "scopes"]:
            if method != "GET":
                return 405, {"error": "method_not_allowed", "message": "Use GET"}
            return 200, app.get_scope(segments[2])

        if len(segments) == 4 and segments[:2] == ["v1", "scopes"]:
            scope_id, action = segments[2], segments[3]
            if action == "complete":
                if method != "POST":
                    return 405, {"error": "method_not_allowed", "message": "Use POST"}
                return 200, app.complete_scope(
                    scope_id, self._read_json_body(allow_empty=True)
                )
            if action == "cancel":
                if method != "POST":
                    return 405, {"error": "method_not_allowed", "message": "Use POST"}
                return 200, app.cancel_scope(
                    scope_id, self._read_json_body(allow_empty=True)
                )

        if segments == ["v1", "maintenance", "repair"]:
            if method != "POST":
                return 405, {"error": "method_not_allowed", "message": "Use POST"}
            return app.maintenance_repair(self._read_json_body())

        if segments == ["v1", "audit"]:
            if method != "POST":
                return 405, {"error": "method_not_allowed", "message": "Use POST"}
            return 200, app.audit(self._read_json_body(allow_empty=True))

        return 404, {"error": "not_found", "message": "Unknown endpoint"}

    def do_GET(self) -> None:
        self._handle_request("GET")

    def do_POST(self) -> None:
        self._handle_request("POST")

    def do_DELETE(self) -> None:
        self._handle_request("DELETE")

    def do_PUT(self) -> None:
        self._handle_request("PUT")


class _PayloadTooLargeError(Exception):
    """Signal a request payload exceeding the configured byte bound."""


class WatchdogHttpServer:
    """Managed lifecycle wrapper for the HTTP/1.1-over-UDS Watchdog server.

    Parameters
    ----------
    config : HttpWatchdogConfig
        Service configuration.
    heming_mgr : mgr_client.HemingMgrAdminClient or None, optional
        Optional injected ``heming-run-mgr`` admin client.
    telemetry_factory : Callable[[Collection[str]], NvidiaTelemetry] or None, optional
        Optional injected telemetry factory.
    helper_factory : Callable[[str, str, str, str], CudaHelper] or None, optional
        Optional injected CUDA repair helper factory.
    """

    def __init__(
        self,
        config: HttpWatchdogConfig,
        *,
        heming_mgr: mgr_client.HemingMgrAdminClient | None = None,
        telemetry_factory: Callable[[Collection[str]], NvidiaTelemetry] | None = None,
        helper_factory: Callable[[str, str, str, str], CudaHelper] | None = None,
    ) -> None:
        self.config = config
        self.app = WatchdogHttpApp(
            config,
            heming_mgr=heming_mgr,
            telemetry_factory=telemetry_factory,
            helper_factory=helper_factory,
        )
        self._lock_file: Any = None
        self._httpd: _UnixThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._serving = False
        self._closed = False

    def bind(self) -> None:
        """Prepare state, claim the socket lock, bind ``0600`` UDS, and start app."""
        socket_path = self.config.socket_path.absolute()
        _private_dir(socket_path.parent)
        lock_path = socket_path.with_suffix(".lock")
        lock_handle = lock_path.open("a")
        try:
            try:
                fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise WatchdogError(
                    "conflict", "Watchdog socket already has an active service"
                ) from None
            if socket_path.is_socket():
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                    try:
                        probe.connect(str(socket_path))
                    except ConnectionRefusedError:
                        socket_path.unlink(missing_ok=True)
                    else:
                        raise WatchdogError("conflict", "Watchdog socket is in use")
            elif socket_path.exists():
                raise WatchdogError(
                    "conflict", f"Non-socket file exists at {socket_path}"
                )
            self.app.start()
            self._httpd = _UnixThreadingHTTPServer(socket_path, self.app)
            if self.config.run_manifest_path is not None:
                _register_manifest_socket(
                    self.config.run_manifest_path,
                    self.config.run_id,
                    socket_path,
                )
            self._lock_file = lock_handle
        except BaseException:
            lock_handle.close()
            raise

    def start_background(self) -> None:
        """Bind and start serving in a background daemon thread."""
        self.bind()
        assert self._httpd is not None
        self._serving = True
        self._thread = threading.Thread(
            name="watchdog-http-server",
            target=self._serve_loop,
            daemon=True,
        )
        self._thread.start()

    def _serve_loop(self) -> None:
        assert self._httpd is not None
        try:
            self._httpd.serve_forever(poll_interval=0.1)
        finally:
            self._serving = False

    def serve_forever(self) -> None:
        """Bind and serve until shutdown is triggered or ``SIGTERM``/``SIGINT`` arrives."""
        self.bind()
        assert self._httpd is not None
        stop_requested = threading.Event()

        def _trigger_shutdown() -> None:
            if self._httpd is not None and self._serving:
                self._httpd.begin_shutdown(self.config.drain_timeout_s)
                self._httpd.shutdown()

        previous_handlers: dict[signal.Signals, Any] = {}
        if threading.current_thread() is threading.main_thread():

            def _handle_signal(_signum: int, _frame: object) -> None:
                if not stop_requested.is_set():
                    stop_requested.set()
                    threading.Thread(target=_trigger_shutdown, daemon=True).start()

            for sig in (signal.SIGTERM, signal.SIGINT):
                previous_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _handle_signal)
        self._serving = True
        try:
            self._httpd.serve_forever(poll_interval=0.1)
        finally:
            self._serving = False
            for sig, handler in previous_handlers.items():
                signal.signal(sig, handler)
            self.close()

    def close(self) -> None:
        """Gracefully drain requests, stop supervisors, close server, and unlink socket."""
        if self._closed:
            return
        self._closed = True
        try:
            if self._httpd is not None:
                self._httpd.begin_shutdown(self.config.drain_timeout_s)
                if self._serving:
                    self._httpd.shutdown()
                if self._thread is not None and self._thread.is_alive():
                    self._thread.join(timeout=self.config.drain_timeout_s)
                self._httpd.server_close()
        finally:
            self.app.close()
            self.config.socket_path.absolute().unlink(missing_ok=True)
            if self._lock_file is not None:
                with suppress(OSError):
                    self._lock_file.close()
                self._lock_file = None

    def __enter__(self) -> Self:
        self.start_background()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _discover_run_id(mgr_admin_socket: Path, explicit_run_id: str | None) -> str:
    if explicit_run_id:
        return explicit_run_id
    try:
        info = mgr_client.HemingMgrAdminClient(
            mgr_admin_socket,
            timeout_s=2.0,
            backoff_s=(),
            retry_budget_s=2.0,
        ).health()
        discovered = info.get("run_id")
        if isinstance(discovered, str) and discovered:
            return discovered
    except mgr_client.HemingMgrAdminError:
        pass
    return "watchdog-" + uuid.uuid4().hex[:12]


def serve_http(
    *,
    socket_path: Path,
    mgr_admin_socket: Path,
    run_id: str | None = None,
    state_dir: Path | None = None,
    database: Path | None = None,
    composed: ComposedPolicy | None = None,
    host_name: str | None = None,
    docker_socket: Path | None = None,
    helper_image: str | None = None,
    run_manifest: Path | None = None,
) -> None:
    """Run the per-run HTTP/1.1-over-UDS Watchdog service until stopped.

    Parameters
    ----------
    socket_path : Path
        Unix domain socket path to bind with mode ``0600``.
    mgr_admin_socket : Path
        Per-run ``heming-run-mgr`` admin socket for GPU fencing and audits.
    run_id : str or None, optional
        Run identifier; auto-discovered from ``heming-run-mgr`` ``/v1/health`` if omitted.
    state_dir : Path or None, optional
        Private state directory; defaults to a sibling directory beside ``socket_path``.
    database : Path or None, optional
        Explicit SQLite ledger path; defaults to ``<state_dir>/watchdog.sqlite3``.
    composed : ComposedPolicy or None, optional
        Optional Hydra policy to combine with ``heming-run-mgr`` coordination.
    host_name : str or None, optional
        Optional host name override.
    docker_socket : Path or None, optional
        Optional Docker daemon Unix socket path.
    helper_image : str or None, optional
        Optional pinned ``sha256:...`` CUDA repair helper image.
    run_manifest : Path or None, optional
        Optional ``run-manifest.json`` file to update with this service's socket.
    """
    resolved_socket = socket_path.absolute()
    resolved_state = (
        state_dir.absolute()
        if state_dir is not None
        else (resolved_socket.parent / f"{resolved_socket.stem}-state")
    )
    resolved_db = (
        database.absolute()
        if database is not None
        else (resolved_state / "watchdog.sqlite3")
    )
    resolved_run_id = _discover_run_id(mgr_admin_socket.absolute(), run_id)
    resolved_host = _sanitize_host_name(
        host_name or (composed.policy.host.name if composed is not None else None)
    )
    resolved_docker: str | None = None
    if docker_socket is not None:
        resolved_docker = str(docker_socket.absolute())
    elif composed is not None and composed.policy.executor.docker_socket is not None:
        resolved_docker = composed.policy.executor.docker_socket
    elif Path("/var/run/docker.sock").is_socket():
        resolved_docker = "/var/run/docker.sock"

    config = HttpWatchdogConfig(
        socket_path=resolved_socket,
        mgr_admin_socket=mgr_admin_socket.absolute(),
        run_id=resolved_run_id,
        state_dir=resolved_state,
        database_path=resolved_db,
        host_name=resolved_host,
        docker_socket=resolved_docker,
        helper_image=helper_image,
        run_manifest_path=run_manifest.absolute() if run_manifest is not None else None,
        composed_policy=composed,
    )
    server = WatchdogHttpServer(config)
    server.serve_forever()


class WatchdogHttpError(RuntimeError):
    """Report a failed or rejected HTTP/UDS request to ``watchdog-service``."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


class _WatchdogUnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


class WatchdogHttpClient:
    """Stdlib HTTP/1.1-over-UDS client for ``heming-host-mgr watchdog serve``.

    Parameters
    ----------
    socket_path : str or Path
        Unix domain socket exposed by ``heming-host-mgr watchdog serve``.
    timeout_s : float, optional
        Per-request socket timeout in seconds.
    backoff_s : Sequence[float], optional
        Transient retry backoff schedule for ``OSError`` / ``503`` responses.
    """

    def __init__(
        self,
        socket_path: str | Path,
        *,
        timeout_s: float = 10.0,
        backoff_s: Sequence[float] = (0.1, 0.25),
    ) -> None:
        self.socket_path = str(socket_path)
        self.timeout_s = float(timeout_s)
        self.backoff_s = tuple(float(d) for d in backoff_s)

    def request_raw(
        self,
        method: str,
        path: str,
        body: Mapping[str, object] | None = None,
        *,
        retryable: bool = True,
    ) -> tuple[int, JsonObject]:
        """Send one JSON request and return ``(http_status, json_body)``."""
        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(
                dict(body), allow_nan=False, separators=(",", ":")
            ).encode("utf-8")
        headers: dict[str, str] = {
            "Host": "localhost",
            "Accept": "application/json",
            "Connection": "close",
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(payload))
        delays = self.backoff_s if retryable else ()
        last_exc: Exception | None = None
        for attempt in range(len(delays) + 1):
            conn = _WatchdogUnixHTTPConnection(self.socket_path, timeout=self.timeout_s)
            try:
                conn.request(method, path, body=payload, headers=headers)
                resp = conn.getresponse()
                raw = resp.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_RESPONSE_BYTES:
                    raise WatchdogHttpError("Oversized response from watchdog-service")
                parsed = json.loads(raw.decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise WatchdogHttpError(
                        "Expected JSON object from watchdog-service"
                    )
                if resp.status == 503 and attempt < len(delays):
                    last_exc = WatchdogHttpError(
                        str(parsed.get("message") or "Service unavailable"),
                        status_code=503,
                        error_code=str(parsed.get("error") or "unavailable"),
                    )
                else:
                    return resp.status, parsed
            except (OSError, http.client.HTTPException) as exc:
                last_exc = exc
                if attempt == len(delays):
                    raise WatchdogHttpError(
                        f"Watchdog transport error: {exc}"
                    ) from None
            finally:
                conn.close()
            time.sleep(delays[attempt])
        raise WatchdogHttpError(str(last_exc or "Watchdog request failed"))

    def _call(
        self,
        method: str,
        path: str,
        body: Mapping[str, object] | None = None,
    ) -> tuple[int, JsonObject]:
        status, data = self.request_raw(method, path, body)
        if not 200 <= status < 300:
            error_code = data.get("error")
            message = data.get("message")
            raise WatchdogHttpError(
                str(message or error_code or f"HTTP {status}"),
                status_code=status,
                error_code=str(error_code) if isinstance(error_code, str) else None,
            )
        return status, data

    def health(self) -> JsonObject:
        """Query ``GET /v1/health``."""
        _, data = self._call("GET", "/v1/health")
        return data

    def create_scope(
        self,
        *,
        job_id: str,
        generation: int,
        deadline_s: float,
        target: Mapping[str, object],
        deadline_boot_ns: int | None = None,
        gpu_uuid: str | None = None,
        grace_s: float | None = None,
    ) -> JsonObject:
        """Register a wall-time supervision scope via ``POST /v1/scopes``."""
        _, data = self._call(
            "POST",
            "/v1/scopes",
            {
                "job_id": job_id,
                "generation": generation,
                "gpu_uuid": gpu_uuid,
                "deadline_s": deadline_s,
                "deadline_boot_ns": deadline_boot_ns,
                "grace_s": grace_s,
                "target": dict(target),
            },
        )
        return data

    def get_scope(self, scope_id: str) -> JsonObject:
        """Query ``GET /v1/scopes/{scope_id}``."""
        _, data = self._call("GET", f"/v1/scopes/{quote(scope_id, safe='')}")
        return data

    def complete_scope(
        self,
        scope_id: str,
        *,
        exit_code: int | None = 0,
        cleanup_required: bool = False,
    ) -> JsonObject:
        """Complete a scope via ``POST /v1/scopes/{scope_id}/complete``."""
        _, data = self._call(
            "POST",
            f"/v1/scopes/{quote(scope_id, safe='')}/complete",
            {"exit_code": exit_code, "cleanup_required": cleanup_required},
        )
        return data

    def cancel_scope(self, scope_id: str, *, reason: str | None = None) -> JsonObject:
        """Cancel a scope via ``POST /v1/scopes/{scope_id}/cancel``."""
        _, data = self._call(
            "POST",
            f"/v1/scopes/{quote(scope_id, safe='')}/cancel",
            {"reason": reason},
        )
        return data

    def maintenance_repair(
        self, *, gpu_uuid: str, reason: str | None = None
    ) -> tuple[int, JsonObject]:
        """Trigger GPU repair via ``POST /v1/maintenance/repair``."""
        return self._call(
            "POST",
            "/v1/maintenance/repair",
            {"gpu_uuid": gpu_uuid, "reason": reason},
        )

    def audit(self, *, gpu_uuids: Sequence[str] | None = None) -> JsonObject:
        """Query ``POST /v1/audit``."""
        _, data = self._call(
            "POST",
            "/v1/audit",
            {"gpu_uuids": list(gpu_uuids) if gpu_uuids is not None else None},
        )
        return data
