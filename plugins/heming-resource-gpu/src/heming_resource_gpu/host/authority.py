"""Durable registration and allocation ownership, independent of run lifetimes."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
import threading
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from time import monotonic
from uuid import uuid4

from heming.mgr.config import ServeConfig
from heming.mgr.state import StateError
from heming.mgr.storage import ManagerStore, StorageError

from ..signaling import CudaSignalBackend, FakeSignalBackend
from ..telemetry import FakeGPUProvider, GPUProvider, NvidiaSmiProvider
from .contracts import (
    Attachment,
    BindRequest,
    Document,
    PoolRequest,
    Registration,
    Request,
    UnbindRequest,
    fingerprint,
    parse_contract,
)
from .gpu_policy import GpuPolicy
from .identity import Runtime
from .inventory import Inventory
from .profiles import (
    ExecutionProfile,
    ObservationConflict,
    ObservationUnavailable,
    observe_native_runtimes,
)
from .qualification import transition
from .scheduler import Pool
from .workaround_policy import WorkaroundPolicy
from .workaround_recovery import outstanding
from .workarounds import Coordinator

type Reservation = Callable[[str, str, list[str]], None]
_LOG = logging.getLogger(__name__)


def reservation_helper(path: Path) -> Reservation:
    """Use a trusted, idempotent external exclusion service, keyed by allocation."""
    if (
        not path.is_absolute()
        or path.resolve(strict=True) != path
        or path.stat().st_mode & 0o022
        or path.stat().st_uid not in (0, os.getuid())
    ):
        raise ValueError("unsafe reservation helper")

    def call(action: str, key: str, uuids: list[str]) -> None:
        body = {"action": action, "allocation_id": key, "uuids": uuids}
        response = subprocess.run(
            [str(path)],
            input=json.dumps(body),
            text=True,
            capture_output=True,
            timeout=10,
            check=True,
        )
        if json.loads(response.stdout) != {**body, "confirmed": True}:
            raise ValueError("external exclusion uncertain")

    return call


def short_root(root: Path) -> Path:
    """Choose a private short socket root outside persistent storage when needed."""
    if len(os.fsencode(root)) < 62:
        return root / "sockets"
    return Path("/tmp") / (
        "heming-"
        + str(os.geteuid())
        + "-"
        + hashlib.sha256(os.fsencode(root.resolve())).hexdigest()[:18]
    )


class Authority:
    """Serialize registration mutations while keeping physical queues independent."""

    def __init__(
        self,
        root: Path,
        *,
        provider: GPUProvider | None = None,
        runtime: Runtime | None = None,
        reservation: Reservation | None = None,
        reservation_id: str = "exclusive",
        helper_image: str | None = None,
        workarounds: Path | None = None,
        gpu_policy: GpuPolicy | None = None,
        excluded: frozenset[str] = frozenset(),
    ) -> None:
        self.gpu_policy = gpu_policy or GpuPolicy()
        self.root = root.absolute()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if (
            self.root.resolve() != self.root
            or self.root.stat().st_uid != os.getuid()
            or self.root.stat().st_mode & 0o077
        ):
            raise StorageError("unsafe host store")
        self.sockets = short_root(self.root)
        self.sockets.mkdir(mode=0o700, exist_ok=True)
        if (
            self.sockets.resolve() != self.sockets
            or self.sockets.stat().st_uid != os.getuid()
            or self.sockets.stat().st_mode & 0o077
        ):
            raise StorageError("unsafe socket root")
        self.lock = threading.RLock()
        self.draining = False
        self.transferring: set[str] = set()
        self.provider = provider or NvidiaSmiProvider(
            timeout_s=self.gpu_policy.gpu_health.probe_timeout_seconds
        )
        self.runtime = runtime or Runtime()
        self.excluded = excluded
        self.backend = (
            FakeSignalBackend(self.provider)
            if isinstance(self.provider, FakeGPUProvider)
            else CudaSignalBackend()
        )
        self.reservation = reservation
        self.helper_image = helper_image
        self.pools: dict[str, Pool] = {}
        self.on_register: Callable[[str, int], None] = lambda name, uid: None
        marker = self.root / "initialized"
        marker_was_present = marker.exists()
        if marker.exists() and not (self.root / "manager-state/binding.json").is_file():
            raise StorageError("missing initialized host ledger")
        self.store = ManagerStore(self.root, ServeConfig(run_id="host"))
        try:
            authority = {
                "provider": reservation_id,
                "external": reservation is not None,
            }
            if not marker.exists():
                self.store.put_documents(
                    {("installation", "authority"): authority}, "initialized"
                )
                marker.touch(mode=0o600)
            elif self.store.documents("installation").get("authority") != authority:
                raise StorageError("reservation authority mismatch")
            self.inventory = Inventory(self, existing=marker_was_present)
            self.policy = WorkaroundPolicy(self.store, workarounds)
            self.workarounds = Coordinator(self)
            self.inventory.restore()
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        """Stop resource monitors without surrendering operator allocations."""
        if hasattr(self, "inventory"):
            self.inventory.stop()
        if hasattr(self, "workarounds"):
            self.workarounds.close()
        for pool in self.pools.values():
            pool.close()
        self.pools.clear()
        self.backend.release_all()
        self.store.close()

    def records(self) -> dict[str, Document]:
        """Read committed registrations under the service writer lock."""
        return self.store.documents("registrations")

    def socket_dir(self, name: str) -> Path:
        """Derive the dedicated read-only mount source."""
        return self.sockets / fingerprint(name)[:20]

    def pool(self, name: str, r: Document) -> Pool:
        """Load a single physical scheduler for the verified allocation."""
        with self.lock:
            if self.draining:
                raise StateError(503, "host_draining")
            if (
                not r.get("allocated")
                or r.get("pending")
                or r.get("active_qualification")
            ):
                raise ValueError("allocation unavailable")
            if name not in self.pools and self.inventory.unverified.intersection(
                r["member_generations"]
            ):
                raise StateError(409, "reservation_unverified")
            if name not in self.pools:
                self.pools[name] = Pool(
                    self.root
                    / "pools"
                    / (
                        fingerprint([r["allocation_id"], name])
                        if r.get("qualification_parent")
                        else r["allocation_id"]
                    ),
                    name,
                    r,
                    self.provider,
                    self.runtime,
                    self.helper_image,
                    gpu_policy=self.gpu_policy,
                    backend=self.backend,
                    unverified=self.inventory.unverified,
                    verify_membership=self.inventory.verify,
                    checkpoints={
                        u: self.inventory.members[u].checkpoint
                        for u in r["member_generations"]
                    },
                )
            return self.pools[name]

    def pool_admin(self, req: PoolRequest) -> Document:
        """Handle membership operations authenticated by the private socket."""
        return self.inventory.execute(req)

    def scope(self, pool: Pool) -> Document | None:
        """Identify the current physical monitor for background maintenance."""
        if (
            self.pools.get(pool.name) is not pool
            or self.draining
            or self.inventory.busy.intersection(pool.member_generations)
            or self.inventory.unverified.intersection(pool.member_generations)
        ):
            return None
        if pool.unbound:
            u = next(iter(pool.member_generations))
            m = self.inventory.members[u]
            if (
                m.state == "managed"
                and not m.binding
                and m.generation == pool.member_generations[u]
            ):
                return m.monitor()
            return None
        r = self.records().get(pool.name)
        if (
            r
            and r.get("allocated")
            and not r.get("pending")
            and not r.get("active_qualification")
            and r["member_generations"] == pool.member_generations
        ):
            return r
        return None

    def check_transfer(self, pool: Pool) -> None:
        """Reject a transition while an operation or helper still owns a device."""
        if pool.inflight:
            raise StateError(409, "active_requests")
        for u in pool.member_generations:
            for handler in self.policy.registry:
                row = self.workarounds.history.current(u, handler)
                if row and outstanding(row):
                    raise StateError(409, "cleanup_unverified")

    def _reserve(self, action: str, r: Document) -> None:
        if action != "verify":
            raise ValueError("only host membership can change reservations")
        self.inventory.verify(r["member_generations"])

    def _gpu_settings(self) -> Document:
        return {
            "gpu_policy": self.gpu_policy.model_dump(mode="json"),
            "gpu_policy_fingerprint": self.gpu_policy.fingerprint,
        }

    def _public(self, name: str, r: Document) -> Document:
        reg = parse_contract(Registration, r["registration"])
        return {
            "contract_digest": fingerprint(r["registration"]),
            "registration": name,
            "run_id": reg.run_id,
            "fleet_id": reg.fleet_id,
            **({"service_role": reg.service_role} if reg.service_role else {}),
            "generation": r["generation"],
            "attachment": r.get("attachment"),
            "socket_dir": str(self.socket_dir(name)),
            "allocation": r.get("allocation"),
            "allocation_id": r.get("allocation_id"),
            "allocation_generation": r.get("allocation_generation"),
            "allocated": r.get("allocated", False),
            "legacy_binding": r.get("legacy_binding", False),
            "authority_verified": bool(
                r.get("allocated")
                and not r.get("pending")
                and r.get("member_generations")
                and all(
                    (member := self.inventory.members.get(u)) is not None
                    and member.state == "managed"
                    and member.generation == generation
                    and u not in self.inventory.busy
                    and u not in self.inventory.unverified
                    for u, generation in r["member_generations"].items()
                )
            ),
            "member_generations": r.get("member_generations", {}),
            "active_qualification": r.get("active_qualification"),
            "last_qualification": r.get("last_qualification"),
            "qualification_parent": r.get("qualification_parent"),
            "pending": r.get("pending"),
            "visible": r.get("visible", []),
            "profiles": {
                k: ExecutionProfile.from_dict(v).digest for k, v in reg.profiles.items()
            },
        }

    def _status(self, name: str) -> Document:
        # A resource transition may be waiting on this pool's writer. Take
        # the lifetime pin here, then read physical state outside this lock.
        with self.lock:
            if self.draining:
                raise StateError(503, "host_draining")
            record = self.records().get(name)
            if not record:
                raise ValueError("unknown registration")
            result = self._public(name, record)
            result.update(self._gpu_settings())
            pool = self.pools.get(name)
            if pool is None or name in self.transferring:
                return result
            pool.enter()
        try:
            result["physical"] = pool.state.get_status()
            return result
        finally:
            pool.leave()

    def admin(self, req: Request) -> Document:
        """Apply an explicit operator request or replay its original outcome."""
        name, op, data = req.registration, req.operation, req.payload
        if op in {"bind", "unbind"}:
            return self._binding(req)
        if op == "status":
            return self._status(name)
        with self.lock:
            if self.draining:
                raise StateError(503, "host_draining")
            entries = self.records()
            r = entries.get(name, {})
            key = fingerprint([name, req.request_id])
            digest = fingerprint(req.model_dump())
            prev = self.store.documents("operations").get(key)
            if prev:
                if prev["digest"] != digest:
                    raise ValueError("conflicting request")
                if op == "register":
                    # A bind/ACL failure may have happened after SQL commit.
                    self.on_register(name, r["registration"]["service_uid"])
                return prev["result"]
            if name in self.transferring or (
                op == "qualification.open" and data.get("scope") in self.transferring
            ):
                raise StateError(409, "transfer_pending")
            if req.generation != r.get("generation", 0):
                raise ValueError("stale generation")
            if r.get("pending") and r["pending"] != digest:
                raise ValueError("reconcile pending allocation operation")
            if r and op in {"qualification.open", "qualification.close"}:
                if r["registration"].get("service_role"):
                    raise PermissionError
                return transition(self, req, entries, key, digest)
            if (
                r.get("active_qualification")
                or r.get("qualification_closed")
                or (
                    r.get("qualification_parent")
                    and not (op == "detach" or op == "attach" and not r["generation"])
                )
            ):
                raise ValueError("Exclusive qualification scope")
            if op == "register":
                if r:
                    raise ValueError("registration exists")
                reg = parse_contract(Registration, data)
                if name.startswith("probe-") != reg.operator_probe or (
                    reg.operator_probe
                    and (
                        set(reg.profiles) != {"scored"}
                        or set(reg.mounts) != {"/run/heming/exchange"}
                        or reg.schedule_revision
                    )
                ):
                    raise ValueError("Invalid qualification identity")
                for profile in reg.profiles.values():
                    ExecutionProfile.from_dict(profile)
                registrations = [(reg, False)]
                for entry in entries.values():
                    if entry.get("qualification_closed"):
                        continue
                    detached = entry["generation"] > 0 and not any(
                        entry.get(field)
                        for field in (
                            "attachment",
                            "allocated",
                            "pending",
                            "active_qualification",
                        )
                    )
                    registrations.append(
                        (parse_contract(Registration, entry["registration"]), detached)
                    )
                private = [
                    self.root,
                    self.sockets,
                    *(
                        Path(binding["path"]).resolve()
                        for item, _ in registrations
                        for profile in item.profiles.values()
                        for binding in profile.get("private_bindings", {}).values()
                    ),
                ]
                private.extend(
                    Path(p["runtime"][key]).resolve()
                    for registration, _ in registrations
                    for p in registration.profiles.values()
                    for key in ("prefix", "source_root", "scorer_prefix")
                    if key in p.get("runtime", {})
                )
                for item, detached in registrations:
                    # Retained registrations outlive their run-owned worker files.
                    # Only a released, absent project may be missing. Still check
                    # the declared paths for redirection and private overlaps.
                    reclaimed = {
                        path
                        for root, scope in item.python_projects.items()
                        if detached and scope == "per-run" and not Path(root).exists()
                        for path in (root, str(Path(root) / "wheels"))
                    }
                    for source, _ in item.mounts.values():
                        location = Path(source).resolve(strict=source not in reclaimed)
                        if str(location) != source or any(
                            location.is_relative_to(p) or p.is_relative_to(location)
                            for p in private
                        ):
                            raise ValueError("private host mount")
                for other in entries.values():
                    peer = parse_contract(Registration, other["registration"])
                    if (
                        peer.network == reg.network
                        or reg.run_id is not None
                        and (peer.fleet_id, peer.run_id)
                        == (
                            reg.fleet_id,
                            reg.run_id,
                        )
                    ):
                        raise ValueError("duplicate registration identity")
                    reg.validate_peer_mounts(peer)
                r = {"registration": data, "generation": 1 if reg.operator_probe else 0}
            elif not r:
                raise ValueError("unknown registration")
            elif r["registration"].get("operator_probe"):
                raise PermissionError
            elif op in ("attach", "replace", "detach"):
                if r["registration"].get("service_role"):
                    raise PermissionError
                if name in self.pools and self.pools[name].inflight:
                    raise ValueError("active scoped request")
                attached = (
                    parse_contract(Attachment, r["attachment"])
                    if r.get("attachment")
                    else None
                )
                if attached and (op == "attach" or not self.runtime.gone(attached)):
                    raise ValueError("previous generation still present")
                if op == "detach":
                    if not attached or data != {"container_id": attached.container_id}:
                        raise ValueError("wrong attachment")
                    r["attachment"] = None
                else:
                    if set(data) != {"container_id"} or (
                        op == "replace" and not attached
                    ):
                        raise ValueError("invalid attachment")
                    reg = parse_contract(Registration, r["registration"])
                    if reg.allocation_digest not in (
                        None,
                        fingerprint(None),
                    ) and not r.get("allocated"):
                        raise StateError(409, "stale_allocation")
                    if r.get("allocated"):
                        self._reserve("verify", r)
                    attachment = self.runtime.attach(
                        data["container_id"],
                        reg,
                        name,
                        req.generation + 1,
                        r.get("visible", []),
                        self.socket_dir(name),
                    )
                    r.update(
                        attachment=attachment.model_dump(),
                        generation=attachment.generation,
                    )
            else:
                raise ValueError("unsupported administration operation")
            result = self._public(name, r)
            self.store.put_documents(
                {
                    ("registrations", name): r,
                    ("operations", key): {"digest": digest, "result": result},
                },
                op,
                registration=name,
            )
            if op == "register":
                self.on_register(name, reg.service_uid)
            return result

    def _binding(self, req: Request) -> Document:
        name, data = req.registration, req.payload
        key, digest = fingerprint([name, req.request_id]), fingerprint(req.model_dump())
        binding = req.operation == "bind"
        with self.lock:
            if self.draining:
                raise StateError(503, "host_draining")
            r = self.records()[name]
            prev = self.store.documents("operations").get(key)
            if prev:
                if prev["digest"] != digest:
                    raise ValueError("conflicting request")
                if (
                    binding
                    and r.get("allocated")
                    and not r.get("active_qualification")
                    and prev["result"]["allocation_id"] == r["allocation_id"]
                ):
                    self.pool(name, r)
                return prev["result"]
            if (
                r.get("qualification_parent")
                or r.get("active_qualification")
                or r.get("qualification_closed")
            ):
                raise ValueError("exclusive qualification scope")
            if (
                r["generation"] != req.generation
                or r.get("pending")
                or name in self.transferring
            ):
                raise StateError(409, "stale_allocation")
            if binding:
                request = BindRequest.parse(data)
                alloc = request.allocation
                sealed = r["registration"].get("allocation_digest")
                if sealed and fingerprint(alloc.model_dump()) != sealed:
                    raise ValueError("allocation diverges from sealed manifest")
                expected = r["registration"].get("eligible_uuids")
                if (
                    expected is not None
                    and list(alloc.placement().reserved) != expected
                ):
                    raise ValueError(
                        "allocation diverges from registered reserved selection"
                    )
                if r.get("allocated") or r.get("attachment"):
                    raise ValueError("ownership conflict")
                r.update(
                    legacy_binding=False,
                    allocation=data["allocation"],
                    allocation_id=uuid4().hex,
                    last_qualification=None,
                    allocation_generation=r.get("allocation_generation", 0) + 1,
                    visible=alloc.visible(),
                    member_generations=request.member_generations,
                )
            else:
                if any(
                    d["owner"] == name and not d.get("released")
                    for d in self.store.documents("delegations").values()
                ):
                    raise StateError(409, "outstanding_claims")
                if r.get("attachment"):
                    raise StateError(409, "allocation_attached")
                try:
                    UnbindRequest.model_validate(data)
                except ValueError:
                    raise StateError(409, "stale_allocation") from None
                if not r.get("allocated") or any(r[k] != v for k, v in data.items()):
                    raise StateError(409, "stale_allocation")
            selected = r["member_generations"]
            if self.inventory.busy.intersection(selected):
                raise StateError(409, "transfer_pending")
            scopes = []
            for u in sorted(selected):
                m = self.inventory.members.get(u)
                if m is None or m.generation != selected[u] or m.state != "managed":
                    raise StateError(409, "stale_membership")
                if binding and m.binding:
                    raise StateError(409, "member_bound")
                if not binding and (
                    not m.binding
                    or m.binding.registration != name
                    or m.binding.allocation_id != r["allocation_id"]
                ):
                    raise StateError(409, "stale_allocation")
                scope = m.scope if binding else name
                if scope not in scopes:
                    scopes.append(scope)
            for scope in scopes:
                if scope not in self.pools:
                    raise StateError(409, "reservation_unverified")
                self.check_transfer(self.pools[scope])
            self.inventory.busy.update(selected)
            self.transferring.add(name)
            reserved = True
        try:
            # New admissions and maintenance cannot pin the transferring set.
            # Peer registrations continue while helpers and signals settle.
            self._reserve("verify", r)
            with ExitStack() as stack:
                checkpoints = {}
                for scope in scopes:
                    pool = self.pools[scope]
                    # Docker checks can block. The transfer pin excludes new
                    # claims without holding the registration or pool lock.
                    pool.state.reconcile_worker_cleanup()
                    pool.verify_drained(physical=False)
                    stack.enter_context(pool.handoff(retire=False))
                    checkpoints.update(pool.state.physical_checkpoint())
                with self.lock:
                    if self.draining:
                        raise StateError(503, "host_draining")
                    self.inventory.busy.difference_update(selected)
                    reserved = False
                    r.update(allocated=binding, pending=None)
                    if not binding:
                        r.update(visible=[])
                    result = self._public(name, r)
                    self.inventory.commit_binding(
                        {
                            ("registrations", name): r,
                            ("operations", key): {"digest": digest, "result": result},
                        },
                        name,
                        r,
                        checkpoints,
                        req.operation,
                    )
                    for scope in scopes:
                        self.pools.pop(scope).close(retire=False)
                    if binding:
                        self.pool(name, r)
                    else:
                        self.inventory.monitor_free()
                    return result
        finally:
            with self.lock:
                self.transferring.discard(name)
                if reserved:
                    self.inventory.busy.difference_update(selected)

    def _profiles(self, req: Request, pid: int, uid: int) -> Document:
        """Observe a snapshot outside the lock and recheck ownership before disclosure."""
        started = monotonic()
        wait, probe = 0.0, 0.0
        try:
            with self.lock:
                wait = monotonic() - started
                if self.draining:
                    raise StateError(503, "host_draining")
                record = self.records().get(req.registration)
                if (
                    not record
                    or record["generation"] != req.generation
                    or not record.get("attachment")
                ):
                    raise PermissionError
                cfg = parse_contract(Registration, record["registration"])
                if cfg.operator_probe or cfg.service_uid != uid:
                    raise PermissionError
                attachment = parse_contract(Attachment, record["attachment"])
                peer = self.runtime.member(attachment, pid, uid)
                if req.registration in self.transferring:
                    raise StateError(409, "transfer_pending")
                pool = self.pools.get(req.registration)

            batch = req.operation == "profile.batch"
            payload = req.payload
            if batch:
                if set(payload) != {"profiles", "observe_runtime"}:
                    raise ValueError("Incomplete profile request")
                names = payload["profiles"]
            else:
                if payload.keys() - {"profile", "observe_runtime"}:
                    raise ValueError("Unexpected profile parameters")
                names = [payload["profile"]]
            observe = payload.get("observe_runtime", False)
            if (
                type(observe) is not bool
                or not isinstance(names, list)
                or not 1 <= len(names) <= 4
                or any(
                    not isinstance(name, str) or name not in cfg.profiles
                    for name in names
                )
                or len(set(names)) != len(names)
            ):
                raise ValueError("Invalid selected profiles")
            selected = {
                name: ExecutionProfile.from_dict(cfg.profiles[name]) for name in names
            }
            result: Document = {
                name: {"profile": profile.public(), "profile_digest": profile.digest}
                for name, profile in selected.items()
            }
            if observe:
                before = monotonic()
                try:
                    unavailable = None
                    if pool is not None and not record.get("qualification_parent"):
                        # Only an established physical allocation can attest to
                        # the loss of a previously qualified device.
                        unavailable = {
                            gpu["uuid"]: "device_missing"
                            if gpu["admission"].get("health_reason") == "device_missing"
                            else "quarantined"
                            for gpu in pool.state.get_status()["gpus"]
                            if gpu["uuid"] in (cfg.eligible_uuids or [])
                            and gpu.get("admission", {}).get("health") == "red"
                        }
                    observations = observe_native_runtimes(
                        selected,
                        cfg.eligible_uuids or [],
                        unavailable=unavailable,
                        timeout_s=self.gpu_policy.gpu_health.probe_timeout_seconds,
                    )
                    if observations.keys() != selected.keys():
                        raise ValueError("Incomplete observation")
                    for name, observed in observations.items():
                        result[name]["runtime"] = observed
                except ObservationUnavailable:
                    raise StateError(503, "runtime_unavailable") from None
                except ObservationConflict:
                    raise StateError(409, "runtime_conflict") from None
                except ValueError:
                    raise StateError(502, "runtime_protocol") from None
                finally:
                    probe = monotonic() - before
            before = monotonic()
            with self.lock:
                wait += monotonic() - before
                if self.draining:
                    raise StateError(503, "host_draining")
                if req.registration in self.transferring:
                    raise StateError(409, "transfer_pending")
                if (
                    self.records().get(req.registration) != record
                    or self.runtime.member(attachment, pid, uid) != peer
                ):
                    raise PermissionError
                return {"profiles": result} if batch else result[names[0]]
        finally:
            _LOG.info(
                "host stage=%s request=%s lock_wait_ms=%.2f observation_ms=%.2f elapsed_ms=%.2f",
                req.operation,
                req.request_id,
                wait * 1000,
                probe * 1000,
                (monotonic() - started) * 1000,
            )

    def handle(
        self, req: Request, endpoint: str | None, pid: int, uid: int
    ) -> Document:
        """Derive authority from the accepting socket and verified kernel peer."""
        if "force" in req.payload and req.operation.startswith(
            ("resource.", "maintenance.")
        ):
            raise PermissionError
        if req.operation in {"profile.get", "profile.batch"}:
            if req.registration != endpoint:
                raise PermissionError
            return self._profiles(req, pid, uid)
        if endpoint is None:
            if uid != os.geteuid():
                raise PermissionError
            if req.operation.startswith("workaround."):
                if self.draining or req.registration != "host" or req.generation:
                    raise PermissionError
                action = req.operation.partition(".")[2]
                if action == "inspect":
                    return self.workarounds.history.inspect(req.payload)
                return self.policy.handle(action, req.payload)
            if not req.operation.startswith(("job.", "maintenance.", "resource.")):
                return self.admin(req)
            if not (
                req.registration.startswith("probe-")
                and req.operation
                in {"job.open", "job.phase", "job.complete", "job.cancel_pending"}
            ) and req.operation not in {
                "job.poll",
                "job.cleanup",
                "job.cancel",
                "maintenance.audit",
                "maintenance.repair",
                "resource.status",
                "resource.fence",
                "resource.unfence",
                "resource.queue",
            }:
                raise PermissionError
        elif req.registration != endpoint or req.operation.startswith("workaround."):
            raise PermissionError
        with self.lock:
            if self.draining:
                raise StateError(503, "host_draining")
            r = self.records().get(req.registration)
            if not r or r["generation"] != req.generation:
                raise PermissionError
            cfg = parse_contract(Registration, r["registration"])
            if cfg.operator_probe:
                if endpoint is not None or (
                    req.operation == "job.open"
                    and req.payload.get("purpose") != "admin-test"
                ):
                    raise PermissionError
            elif endpoint is None and req.operation in {
                "job.open",
                "job.phase",
                "job.complete",
                "job.cancel_pending",
            }:
                raise PermissionError
            if endpoint is not None:
                if not r.get("attachment") or cfg.service_uid != uid:
                    raise PermissionError
                self.runtime.member(
                    parse_contract(Attachment, r["attachment"]), pid, uid
                )
                if req.operation == "health":
                    return {
                        "run_id": cfg.run_id,
                        "generation": req.generation,
                        "role": "host",
                        "version": "v1",
                    }
                if req.operation.startswith("maintenance."):
                    raise PermissionError
            if not r.get("allocated") and not r.get("pending") and not req.payload:
                # No scheduler or provider access for a CPU-only registration.
                if req.operation == "resource.status":
                    return {
                        **self._gpu_settings(),
                        "run_id": cfg.run_id,
                        "state": "active",
                        "effective_state": "active",
                        "gpus": [],
                        "slots": {},
                        "leases": [],
                        "queue_depth": 0,
                    }
                if req.operation == "resource.audit":
                    return {"devices": []}
                if req.operation == "resource.queue":
                    return {"queue": []}
                if req.operation == "resource.slots":
                    return {"slots": {}}
            if req.registration in self.transferring:
                raise StateError(409, "transfer_pending")
            pool = self.pool(req.registration, r)
            pool.enter()
        try:
            if req.operation in {"resource.claim", "job.open"}:
                self.workarounds.notify(pool, "lease_request")
            result = pool.handle(req, r, admin=endpoint is None)
            if req.operation == "resource.status":
                result.update(self._gpu_settings())
            return result
        finally:
            pool.leave()
