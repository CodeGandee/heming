"""Authenticated local operator and executor operations for the watchdog."""

from __future__ import annotations

import fcntl
import logging
import math
import os
import socket
import stat
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import asdict
from pathlib import Path

from . import canhazgpu, targets
from .client import VERSION, ClientError, request
from .guard import GuardManager, guard_address, verify_completion
from .holds import DeviceLock, ScopeHold
from .ledger import (
    GPU_UUID,
    IDENTITY,
    JobKey,
    JsonObject,
    Ledger,
    WatchdogError,
    boot_ns,
    digest,
    receipt,
)
from .maintenance import MaintenanceScheduler
from .policy import ComposedPolicy, redact_overrides, validate_policy
from .protocol import Server

_LOG = logging.getLogger(__name__)
_SCOPE_SETTLE_S = 2.0
_SCOPE_POLL_S = 0.025
_ADMIN = {"config_active", "config_diff", "config_apply", "amend", "run"}
_EXECUTOR = {
    "admit",
    "start",
    "phase",
    "phase_end",
    "complete",
    "observe_exit",
    "policy_profile",
    "notice",
}
_READ = {"status", "receipt", "cancel"}


def _string(data: JsonObject, field: str) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value or "\0" in value:
        raise WatchdogError("invalid", f"{field} must be a nonempty string")
    return value


def _identity(data: JsonObject, field: str) -> str:
    value = _string(data, field)
    if not IDENTITY.fullmatch(value):
        raise WatchdogError("invalid", f"Invalid {field}")
    return value


def _diff(old: JsonObject, new: JsonObject, path: str = "") -> JsonObject:
    changes: JsonObject = {}
    for key in sorted(old.keys() | new.keys()):
        name = f"{path}.{key}" if path else key
        before, after = old.get(key), new.get(key)
        if isinstance(before, dict) and isinstance(after, dict):
            changes.update(_diff(before, after, name))
        elif before != after:
            changes[name] = {"before": before, "after": after}
    return changes


def _provenance(source: object, overrides: object) -> JsonObject:
    if (
        not isinstance(source, str)
        or not source
        or len(source) > 4096
        or "\0" in source
    ):
        raise WatchdogError("invalid", "Invalid policy source path")
    if not isinstance(overrides, (tuple, list)) or any(
        not isinstance(item, str) or len(item) > 4096 for item in overrides
    ):
        raise WatchdogError("invalid", "Invalid policy override provenance")
    return {"source": source, "overrides": list(redact_overrides(overrides))}


class Service:
    """Dispatch authorized operations against a host ledger.

    Parameters
    ----------
    ledger
        Host-local durable state and active policy.
    executor_uids, participant_uids
        Separate Linux identities authorized for trusted adapter and own-job operations.
    """

    def __init__(
        self, ledger: Ledger, executor_uids: set[int], participant_uids: set[int]
    ) -> None:
        self.ledger = ledger
        self.operator = os.geteuid()
        self.executors = executor_uids.copy()
        self.participants = participant_uids.copy()
        if self.executors & self.participants or self.operator in self.participants:
            raise ValueError(
                "Executor, operator, and participant permissions must be disjoint"
            )
        self.manager = GuardManager()
        self.maintenance = MaintenanceScheduler(ledger)
        self.launch_lock = threading.Lock()

    def dispatch(
        self, uid: int, operation: str, params: JsonObject, fds: tuple[int, ...] = ()
    ) -> JsonObject:
        """Authorize and execute a versioned request validated by the socket server."""
        operator = uid == self.operator
        executor = uid in self.executors or operator
        if not executor and uid not in self.participants:
            raise WatchdogError(
                "forbidden", "Peer UID is outside the configured watchdog roles"
            )
        if (
            not operator
            and operation in _ADMIN
            or not executor
            and operation in _EXECUTOR
        ):
            raise WatchdogError(
                "forbidden", "Operation requires a trusted watchdog role"
            )
        if operation not in {"run", "start"} and fds:
            raise WatchdogError("invalid", "Unexpected file descriptors")
        if operation == "hello":
            return {"protocol_version": VERSION, "boot_id": self.ledger.boot_id}
        if operation == "resources.audit":
            if not executor:
                raise WatchdogError(
                    "forbidden", "Resource audit requires a trusted executor"
                )
            return {"devices": self.maintenance.audit(_identity(params, "campaign"))}
        if operation in {"maintenance.inspect", "maintenance.reconcile"}:
            if not operator:
                raise WatchdogError(
                    "forbidden", "Maintenance inspection requires the operator"
                )
            if operation == "maintenance.inspect":
                uuid = params.get("gpu_uuid")
                if uuid is not None and not isinstance(uuid, str):
                    raise WatchdogError("invalid", "Invalid physical UUID")
                return {"incidents": self.maintenance.inspect(uuid)}
            return {
                "disposition": self.maintenance.reconcile(
                    _identity(params, "gpu_uuid"), _identity(params, "incident_id")
                )
            }
        if operation in {"config_active", "config_diff", "config_apply"}:
            return self._config(uid, operation, params)
        if operation == "policy_profile":
            active = self.ledger.active()
            policy = active["settings"]["jobs"].get(_identity(params, "policy"))
            if policy is None:
                raise WatchdogError("not_found", "Job policy does not exist")
            return {"revision": active["revision"], "policy": policy}
        if operation not in _EXECUTOR | _READ | {"run", "amend"}:
            raise WatchdogError("invalid", "Unknown watchdog operation")
        key = _identity(params, "job_id"), _identity(params, "generation")
        if operation == "admit":
            return receipt(self._admit(key, uid, params))
        if operation == "run":
            return self._run(key, uid, params, fds)
        job = self.ledger.job(key)
        if not operator and job["owner_uid"] != uid:
            raise WatchdogError("forbidden", "Job generation belongs to another owner")
        if operation == "start":
            return self._start(key, params, fds)
        if operation == "phase":
            return self._phase(key, params)
        if operation == "phase_end":
            container_id = _string(params, "container_id")
            if container_id in job["retired_targets"]:
                return receipt(job)
            for target in job["targets"]:
                if target.get("container_id") == container_id:
                    try:
                        if targets.exited(target):
                            return receipt(self.ledger.retire_target(key, container_id))
                    except (OSError, subprocess.SubprocessError):
                        break
            raise WatchdogError("conflict", "Cannot verify the registered phase exited")
        if operation == "complete":
            if not job.get("start") or not job["start"].get("manual_completion"):
                raise WatchdogError(
                    "forbidden", "This generation requires host-observed completion"
                )
            code = params.get("exit_code")
            if type(code) is not int or not -255 <= code <= 255:
                raise WatchdogError("invalid", "Invalid exit code")
            cleanup_required = params.get("cleanup_required", False)
            if type(cleanup_required) is not bool:
                raise WatchdogError("invalid", "cleanup_required must be a boolean")
            job = self.ledger.decide(
                key,
                action="complete",
                exit_code=code,
                cleanup_required=cleanup_required,
            )
        elif operation == "observe_exit":
            try:
                job = verify_completion(self.ledger, key)
            except (OSError, subprocess.SubprocessError):
                raise WatchdogError(
                    "runtime_unavailable", "Cannot verify the original target"
                ) from None
        elif operation == "cancel":
            job = self.ledger.decide(key, action="cancel")
        elif operation == "notice":
            ack = params.get("acknowledged", False)
            if type(ack) is not bool:
                raise WatchdogError("invalid", "acknowledged must be a boolean")
            job = self.ledger.notice(key, acknowledged=ack)
        elif operation == "amend":
            budget = params.get("budget_s")
            if (
                isinstance(budget, bool)
                or not isinstance(budget, (int, float))
                or not math.isfinite(budget)
                or not 0 < budget <= 31_536_000
            ):
                raise WatchdogError(
                    "invalid", "budget_s must be positive and at most one year"
                )
            job = self.ledger.amend(
                key,
                budget,
                f"uid:{uid}",
                _string(params, "reason"),
                _identity(params, "operation_id"),
            )
        else:
            job = self.ledger.decide(key)
        result = receipt(job)
        if result["gpu_uuid"]:
            result["maintenance"] = self.maintenance.receipt_for(*key)
        return result

    def _config(self, uid: int, operation: str, params: JsonObject) -> JsonObject:
        if operation == "config_active":
            return self.ledger.active()
        settings = params.get("settings")
        if not isinstance(settings, dict):
            raise WatchdogError("invalid", "Policy settings must be an object")
        try:
            settings = asdict(validate_policy(settings))
        except ValueError as exc:
            raise WatchdogError("invalid_policy", str(exc)) from None
        provenance = _provenance(params.get("source"), params.get("overrides"))
        if operation == "config_diff":
            active = self.ledger.active()
            return {
                "active_revision": active["revision"],
                "digest": digest(settings),
                "changes": _diff(active["settings"], settings),
            }
        expected = params.get("expected_revision")
        if expected is not None and not isinstance(expected, str):
            raise WatchdogError("invalid", "expected_revision must be a string")
        result = self.ledger.install(
            settings, provenance, f"uid:{uid}", expected_revision=expected
        )
        self.maintenance.wake()
        return result

    def _admit(self, key: JobKey, uid: int, params: JsonObject) -> JsonObject:
        admission = {"policy": _identity(params, "policy")}
        for field in ("policy_revision", "campaign", "gpu_uuid"):
            value = params.get(field)
            if value is not None:
                admission[field] = _identity(params, field)
        if "gpu_uuid" in admission and not GPU_UUID.fullmatch(admission["gpu_uuid"]):
            raise WatchdogError("invalid", "A full physical GPU UUID is required")
        if "gpu_uuid" in admission:
            admission["gpu_uuid"] = "GPU-" + admission["gpu_uuid"][4:].lower()
        return self.ledger.admit(key, uid, admission)

    @staticmethod
    def _target(params: JsonObject, job: JsonObject) -> JsonObject:
        target = params.get("target")
        if not isinstance(target, dict):
            raise WatchdogError("invalid", "Missing execution target")
        try:
            return targets.prepare_target(target, job["executor"])
        except (OSError, subprocess.SubprocessError, ValueError):
            raise WatchdogError(
                "setup_failed", "Cannot verify or provision the requested target"
            ) from None

    def _start(
        self, key: JobKey, params: JsonObject, fds: tuple[int, ...]
    ) -> JsonObject:
        allowed = (
            "target",
            "lease_boot_ns",
            "idle_baseline",
            "clock_origin_boot_ns",
            "deadline_boot_ns",
            "manual_completion",
            "lock_dir",
        )
        registration = {field: params[field] for field in allowed if field in params}
        grant = (
            _string(params, "canhazgpu_grant") if "canhazgpu_grant" in params else None
        )
        if grant is not None:
            if len(grant) > 256:
                raise WatchdogError("invalid", "Invalid coordinated lease grant")
            registration["canhazgpu_grant_digest"] = digest(grant)
        with self.launch_lock, ExitStack() as scope_gate:
            job = self.ledger.job(key)
            if job["start"] is not None:
                if registration != job["start"]:
                    raise WatchdogError(
                        "conflict", "Job generation has a different start request"
                    )
                return receipt(self.ledger.decide(key)) | {"release": False}
            if job["verdict"] is not None or job["boot_id"] != self.ledger.boot_id:
                raise WatchdogError("conflict", "Job generation cannot start")
            gpu_uuid = job["admission"].get("gpu_uuid")
            mgr_socket = job.get("mgr_admin_socket")
            if mgr_socket is not None:
                registration["mgr_coordinated"] = True
            if (
                gpu_uuid
                and mgr_socket is None
                and (
                    type(registration.get("lease_boot_ns")) is not int
                    or not isinstance(registration.get("idle_baseline"), dict)
                    or not isinstance(registration.get("lock_dir"), str)
                )
            ):
                raise WatchdogError(
                    "invalid", "GPU targets require a trusted lease grant"
                )
            if gpu_uuid and mgr_socket is not None:
                if "lease_boot_ns" not in registration:
                    registration["lease_boot_ns"] = boot_ns()
                if "idle_baseline" not in registration:
                    registration["idle_baseline"] = {}
                if (
                    type(registration["lease_boot_ns"]) is not int
                    or not isinstance(registration["idle_baseline"], dict)
                    or not 0 <= registration["lease_boot_ns"] <= boot_ns()
                    or (job["gpu_uuids"] and gpu_uuid not in job["gpu_uuids"])
                ):
                    raise WatchdogError(
                        "invalid", "Lease grant is outside the admitted host policy"
                    )
            elif gpu_uuid and (
                registration["lock_dir"] != job["lock_dir"]
                or gpu_uuid not in job["gpu_uuids"]
                or not 0 <= registration["lease_boot_ns"] <= boot_ns()
            ):
                raise WatchdogError(
                    "invalid", "Lease grant is outside the admitted host policy"
                )
            if not gpu_uuid and "lease_boot_ns" in registration:
                raise WatchdogError(
                    "invalid", "GPU lease requires a physical UUID at admission"
                )
            if "deadline_boot_ns" in registration and (
                gpu_uuid or not job["admission"].get("campaign")
            ):
                raise WatchdogError(
                    "invalid", "Explicit cutoffs are for unleased campaign targets"
                )
            device = scope_gate.enter_context(
                self._start_device(job, registration, gpu_uuid, fds, grant)
            )
            target = self._target(params, job)
            try:
                self.ledger.stage(key, registration, target)
            except BaseException:
                with suppress(OSError):
                    targets.remove_empty(target)
                raise
            try:
                if device is not None:
                    device.publish_scope(
                        ScopeHold(job["host"], gpu_uuid, *key, job["boot_id"])
                    )
                scope_gate.close()
                self.manager.arm(
                    self.ledger, key, job["executor"].get("guard_manager", "user")
                )
                targets.attach(target)
                self.ledger.attached(key)
                job = self.ledger.activate(key)
            except (WatchdogError, OSError, subprocess.SubprocessError):
                failed = self.ledger.decide(key, action="setup_failed")
                if not failed["guard_ready"]:
                    self.ledger.cleanup(key, "guard_unavailable")
                raise WatchdogError(
                    "setup_failed", "Cannot open gate for this generation"
                ) from None
            return receipt(job) | {"release": job["verdict"] is None}

    @contextmanager
    def _start_device(
        self,
        job: JsonObject,
        registration: JsonObject,
        gpu_uuid: str | None,
        fds: tuple[int, ...],
        grant: str | None,
    ) -> Iterator[DeviceLock | None]:
        if job.get("mgr_admin_socket") is not None:
            if fds:
                raise WatchdogError(
                    "invalid",
                    "Manager-coordinated scopes must not pass local flock descriptors",
                )
            # The run manager owns GPU lease exclusivity; never create or check .watchdog-scope locks.
            yield None
            return
        admin_socket = job.get("canhazgpu_admin_socket")
        if grant is None:
            if gpu_uuid and admin_socket and job["profile"]["ranked"]:
                raise WatchdogError(
                    "invalid", "Coordinated GPU start requires a reserved lease grant"
                )
            yield self._locked_device(job, gpu_uuid, fds)
            return
        if not gpu_uuid or not admin_socket or fds:
            raise WatchdogError(
                "invalid",
                "A coordinated GPU start requires a configured arbiter and no lock descriptor",
            )
        self._verify_canhazgpu_grant(admin_socket, registration, job, gpu_uuid, grant)
        lock_dir = Path(job["lock_dir"])
        try:
            lock_dir.mkdir(parents=True, mode=0o755, exist_ok=True)
        except OSError:
            raise WatchdogError(
                "setup_failed", "Cannot provision the local GPU scope directory"
            ) from None
        device = DeviceLock(lock_dir, gpu_uuid)
        stop_at = time.monotonic() + _SCOPE_SETTLE_S
        while True:
            with device.try_lock() as lock:
                if lock is not None:
                    if device.held or device.scheduler_reserved:
                        break
                    if not device.scope_reserved:
                        yield device
                        return
                    if not self._prior_scope_settling(job, device):
                        break
            remaining = stop_at - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(_SCOPE_POLL_S, remaining))
        raise WatchdogError("conflict", "Physical UUID is reserved for reconciliation")

    def _prior_scope_settling(self, job: JsonObject, device: DeviceLock) -> bool:
        scope = device.read_scope()
        if scope is None or (scope.host, scope.gpu_uuid, scope.boot_id) != (
            job["host"],
            job["admission"]["gpu_uuid"],
            job["boot_id"],
        ):
            return False
        try:
            prior = self.ledger.job((scope.job_id, scope.generation))
        except WatchdogError:
            return False
        return (
            prior["boot_id"] == scope.boot_id
            and prior["host"] == scope.host
            and prior["admission"].get("gpu_uuid") == scope.gpu_uuid
            and (
                (prior["verdict"] is not None and prior["cleanup"] == "verified")
                or (
                    prior["verdict"] in {"success", "failure"}
                    and prior["cleanup"] == "pending"
                    and bool((prior["start"] or {}).get("canhazgpu_grant_digest"))
                )
            )
            and prior["lease_disposition"] == "withheld"
            and not prior.get("cleanup_fence_required")
        )

    @staticmethod
    def _verify_canhazgpu_grant(
        admin_socket: str,
        registration: JsonObject,
        job: JsonObject,
        gpu_uuid: str,
        grant: str,
    ) -> None:
        target = registration.get("target")
        if not isinstance(target, dict) or target.get("kind") != "cgroup":
            raise WatchdogError(
                "invalid", "A coordinated grant requires a gated cgroup process"
            )
        pid, start_ticks = target.get("pid"), target.get("start_ticks")
        if (
            type(pid) is not int
            or pid <= 1
            or type(start_ticks) is not int
            or start_ticks <= 0
        ):
            raise WatchdogError(
                "invalid", "A host PID and its start ticks are required"
            )
        try:
            result = canhazgpu.call(
                admin_socket,
                "verify_grant",
                {
                    "grant": grant,
                    "gpu_uuid": gpu_uuid,
                    "pid": pid,
                    "start_ticks": start_ticks,
                    "boot_id": job["boot_id"],
                },
            )
        except canhazgpu.CanhazgpuError:
            raise WatchdogError(
                "setup_failed", "Cannot verify the coordinated reserved grant"
            ) from None
        if result.get("verified") is not True:
            raise WatchdogError(
                "conflict", "The coordinated reserved grant does not match the job"
            )

    @staticmethod
    def _locked_device(
        job: JsonObject, gpu_uuid: str | None, fds: tuple[int, ...]
    ) -> DeviceLock | None:
        if gpu_uuid is None:
            if fds:
                raise WatchdogError(
                    "invalid", "An unleased job must not send a lock descriptor"
                )
            return None
        if len(fds) != 1:
            raise WatchdogError(
                "invalid", "The executor must pass its held physical UUID lock"
            )
        device = DeviceLock(Path(job["lock_dir"]), gpu_uuid)
        try:
            peer_lock = os.fstat(fds[0])
            expected = device.lock_path.stat(follow_symlinks=False)
            if not stat.S_ISREG(expected.st_mode) or (
                peer_lock.st_dev,
                peer_lock.st_ino,
            ) != (expected.st_dev, expected.st_ino):
                raise WatchdogError(
                    "invalid", "Lease descriptor does not match the physical UUID"
                )
            with device.try_lock() as available:
                if available is not None:
                    raise WatchdogError(
                        "conflict", "No owner holds the physical UUID lock"
                    )
            # This succeeds only on the held description passed by the executor,
            # or if a foreign holder has released it in the meantime.
            fcntl.flock(fds[0], fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise WatchdogError(
                "conflict", "Cannot verify exclusive physical UUID ownership"
            ) from None
        if device.held or device.scope_reserved:
            raise WatchdogError(
                "conflict", "Physical UUID is reserved for reconciliation"
            )
        return device

    def _phase(self, key: JobKey, params: JsonObject) -> JsonObject:
        with self.launch_lock:
            job = self.ledger.decide(key)
            if (
                job["verdict"] is not None
                or not job.get("start")
                or not job["start"].get("manual_completion")
            ):
                raise WatchdogError(
                    "conflict", "Phase requires a running multi-phase job"
                )
            requested = params.get("target")
            if not isinstance(requested, dict) or requested.get("kind") != "docker":
                raise WatchdogError(
                    "invalid", "Only an immutable Docker target can be added as a phase"
                )
            if params.get("launch") is not True:
                raise WatchdogError(
                    "invalid", "An owned Docker phase must be launched by the watchdog"
                )
            for prior in job["targets"]:
                if prior.get("container_id") == requested.get("container_id"):
                    if prior["labels"] != requested.get("labels"):
                        raise WatchdogError(
                            "conflict", "Docker phase ownership labels changed"
                        )
                    return receipt(job)
            target = self._target(params, job)
            self.ledger.add_target(key, target)
            try:
                targets.start_docker(target)
            except (OSError, subprocess.SubprocessError):
                self.ledger.decide(key, action="setup_failed")
                raise WatchdogError(
                    "setup_failed", "Cannot launch the registered Docker phase"
                ) from None
            return receipt(self.ledger.decide(key))

    def _run(
        self, key: JobKey, uid: int, params: JsonObject, fds: tuple[int, ...]
    ) -> JsonObject:
        argv, env = params.get("argv"), params.get("env")
        cwd = _string(params, "cwd")
        if (
            len(fds) != 3
            or not isinstance(argv, list)
            or not argv
            or any(not isinstance(arg, str) or "\0" in arg for arg in argv)
            or not isinstance(env, dict)
            or any(
                not isinstance(k, str)
                or "=" in k
                or "\0" in k
                or not isinstance(v, str)
                or "\0" in v
                for k, v in env.items()
            )
            or not Path(cwd).is_absolute()
        ):
            raise WatchdogError(
                "invalid",
                "Expected an argv, absolute cwd, environment and stdio descriptors",
            )
        native: JsonObject = {"argv": argv, "env": env, "cwd": cwd}
        with self.launch_lock:
            job = self.ledger.admit(
                key,
                uid,
                {
                    "policy": _identity(params, "policy"),
                    "native": digest(native),
                },
            )
            if job["start"] is not None or job["verdict"] is not None:
                return receipt(self.ledger.decide(key))
            try:
                self.manager.arm(
                    self.ledger, key, job["executor"].get("guard_manager", "user")
                )
                return request(
                    guard_address(self.ledger, key), "launch", native, fds=fds
                )
            except (ClientError, WatchdogError, OSError):
                current = self.ledger.job(key)
                if current["origin_boot_ns"] is not None:
                    return receipt(self.ledger.decide(key))
                self.ledger.decide(key, action="setup_failed")
                raise WatchdogError(
                    "setup_failed",
                    "Cannot launch native command in an independent scope",
                ) from None


def _private_directory(directory: Path) -> None:
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = directory.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError(
            f"Directory must be operator-owned and protected from peer writes: {directory}"
        )


def serve(
    *,
    socket_path: Path,
    database: Path,
    composed: ComposedPolicy,
    executor_uids: set[int],
    participant_uids: set[int],
    socket_gid: int | None,
) -> None:
    """Run a host-local service with separate peer roles.

    Parameters
    ----------
    socket_path
        Unix socket in an operator-owned directory.
    database
        Private persistent SQLite file on this host.
    composed
        Initial policy for a new database. An existing database retains its
        active revision.
    executor_uids, participant_uids
        Disjoint Linux UIDs for trusted adapters and own-job operations.
    socket_gid
        Optional group allowed to connect to the socket. The service
        authenticates the peer UID for every operation.
    """
    _private_directory(database.absolute().parent)
    _private_directory(socket_path.absolute().parent)
    socket_path = socket_path.absolute()
    database = database.absolute()
    with socket_path.with_suffix(".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise WatchdogError(
                "conflict", "Watchdog socket already has a service"
            ) from None
        if socket_path.is_socket():
            # Probe before unlinking in case another service owns this path.
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as existing:
                try:
                    existing.connect(str(socket_path))
                except ConnectionRefusedError:
                    socket_path.unlink()
                else:
                    raise WatchdogError("conflict", "Watchdog socket is in use")
        fd = os.open(database, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
            ):
                raise ValueError("Ledger must be a private operator-owned regular file")
        finally:
            os.close(fd)
        ledger = Ledger(database)
        ledger.install(
            composed.settings,
            _provenance(composed.source, composed.overrides),
            f"uid:{os.geteuid()}",
            initial_only=True,
        )
        service = Service(ledger, executor_uids, participant_uids)

        def recover() -> None:
            for key in ledger.pending():
                job = ledger.decide(key)
                if job["boot_id"] == ledger.boot_id and job["targets"]:
                    try:
                        service.manager.ensure(
                            ledger, key, job["executor"].get("guard_manager", "user")
                        )
                    except WatchdogError:
                        ledger.cleanup(key, "guard_unavailable")
                        _LOG.warning(
                            "Independent guard unavailable for %s generation %s", *key
                        )

        with Server(str(socket_path), service.dispatch) as server:
            try:
                socket_path.chmod(0o660 if socket_gid is not None else 0o600)
                if socket_gid is not None:
                    os.chown(socket_path, -1, socket_gid)
                service.maintenance.start()
                threading.Thread(target=recover, daemon=True).start()
                server.serve_forever()
            finally:
                service.maintenance.close()
                socket_path.unlink(missing_ok=True)
