"""Run-local SQL intents for physical GPU operations owned by the host authority."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, replace
from http.client import HTTPException
from pathlib import Path
from typing import Any
from uuid import uuid4

from heming.mgr.guidance import Guidance
from heming.mgr.proc import LinuxProcReader
from heming.mgr.state import ClaimRequest as LogicalClaim
from heming.mgr.state import StateError
from heming.mgr.storage import ManagerStore

from .gpu_state import ClaimRequest, GpuRunState, GpuServeConfig
from .host.client import HostClient, HostError
from .host.contracts import Document, fingerprint


def worker_gpu_view(data: Document, caller: str, config: GpuServeConfig) -> None:
    """Restrict a fresh host status or queue response to one worker in place.

    Parameters
    ----------
    data
        Run-local response with physical GPU status or queue observations.
    caller
        Authenticated logical worker identity.
    config
        Protected preferences and resolved permissions for this registration.
    """
    data.pop("gpu_policy", None)
    data.pop("gpu_policy_fingerprint", None)
    allow = config.worker_allow_yellow.get(caller, True)
    data["allow_yellow"] = allow
    by_uuid = {gpu["uuid"]: gpu for gpu in data.get("gpus", [])}
    order = config.gpu_order.workers if config.gpu_order else list(by_uuid)
    visible: list[Document] = []
    for uuid in order:
        gpu = by_uuid.get(uuid)
        if gpu is None:
            continue
        pins = gpu.get("pins") or {}
        admission = gpu.get("admission", {})
        if (
            pins.get("role") not in (None, "agent", "worker")
            or not admission.get("worker_allowed", True)
            or admission.get("owner", pins.get("owner")) not in (None, caller)
        ):
            continue
        if "fences" in gpu:
            gpu["fences"] = dict.fromkeys(gpu["fences"], "held")
        if admission:
            if not allow:
                admission["worker_eligible"] = admission.get("green_eligible", False)
                admission["worker_reason"] = admission.get("green_reason")
            gpu["admission"] = {
                key: value
                for key, value in admission.items()
                if key
                in {
                    "health",
                    "health_reason",
                    "worker_eligible",
                    "worker_reason",
                    "green_eligible",
                    "green_reason",
                    "strict_eligible",
                    "strict_reason",
                    "cooldown_remaining_s",
                    "sample_age_s",
                    "reserved_bytes",
                    "sm_active",
                    "sm_pct",
                    "external_bytes",
                    "external_pct",
                }
            }
        visible.append(gpu)
    data["gpus"] = visible
    allowed = {gpu["uuid"] for gpu in visible}
    for row in data.get("leases", []):
        if row["holder"] != caller:
            row.pop("note", None)
        pairs = [
            (uuid, index)
            for uuid, index in zip(row["gpu_uuids"], row["gpu_indices"], strict=False)
            if uuid in allowed
        ]
        row["gpu_uuids"] = [uuid for uuid, _ in pairs]
        row["gpu_indices"] = [index for _, index in pairs]
    for row in data.get("queue", []):
        if row["holder"] != caller:
            row.pop("note", None)
        row["partial_gpu_uuids"] = [u for u in row["partial_gpu_uuids"] if u in allowed]


class Forwarder:
    """Persist a run-local SQL intent before forwarding a physical GPU operation."""

    def __init__(
        self,
        store: ManagerStore,
        state: GpuRunState | GpuServeConfig,
        settings: Document,
    ) -> None:
        self.store = store
        self.state = state
        self.config = state if isinstance(state, GpuServeConfig) else state.config
        self.host = HostClient(
            Path(settings["socket"]),
            settings["registration"],
            settings["generation"],
            role=settings.get("role", "agent"),
            purpose=settings.get("purpose"),
        )
        self.supervision = Path(settings["supervision_file"])
        self.lock = threading.RLock()
        self.proc = LinuxProcReader()
        self.generation = self.host.generation
        self.live: set[str] = set()
        self.authorize_worker: Callable[[str], tuple[str, int, float]]
        if (
            not self.config.agent_tokens
            or type(self.generation) is not int
            or self.generation < 1
        ):
            raise ValueError("invalid scoped service configuration")

    def health(self) -> Document:
        """Report loss of contact without inferring worker exit."""
        try:
            data = json.loads(self.supervision.read_bytes())
            if (
                data.get("registration") == self.host.registration
                and data["generation"] == self.generation
                and 0 <= time.time() - data["observed_at"] < 5
            ):
                return {
                    k: data.get(k)
                    for k in (
                        "healthy",
                        "authoring",
                        "preflight",
                        "cutoff",
                        "generation",
                        "policy_digest",
                        "cleanup",
                        "cohort",
                        "progress",
                    )
                }
        except (OSError, ValueError, TypeError, KeyError):
            pass
        return {"healthy": False, "authoring": False, "cleanup": "unresolved"}

    def amend_window(self, wire: Document) -> Document:
        """Send a revision already journaled by the run deadline coordinator."""
        return HostClient(
            self.host.path,
            self.host.registration,
            self.host.generation,
            timeout=8,
            role=self.host.role,
            purpose=self.host.purpose,
        ).call("resource.amend_window", **wire)

    def _rpc(self, op: str, req_id: str, params: Document) -> Document:
        try:
            return self.host.call("resource." + op, request_id=req_id, **params)
        except HostError as exc:
            raise StateError(exc.status, exc.code) from None
        except (OSError, HTTPException, ValueError):
            raise StateError(503, "host_unavailable") from None

    def _record(self, key: str, record: Document, event: str) -> None:
        result = record.get("result", {})
        params = record["params"]
        evidence = {
            field: result[field]
            for field in ("status", "quality", "contended", "foreign_process_count")
            if field in result
        }
        if record["action"] == "claim":
            evidence["purpose"] = "profile" if params["profile"] else "worker"
        self.store.put_documents(
            {("host_operations", key): record},
            event,
            operation_id=key,
            operation=record["action"],
            lease_id=result.get("lease_id", params.get("lease_id")),
            **evidence,
        )

    def _complete(
        self, key: str, record: Document, *, recover: bool = False
    ) -> Document:
        action = record["action"]
        try:
            if recover and action == "claim":
                response = self._rpc(
                    "resolve",
                    key,
                    {"claim_id": key, "generation": record["generation"]},
                )
            else:
                response = self._rpc(action, key, record["params"])
        except StateError as exc:
            if exc.status_code < 500:
                self._record(key, {**record, "error": exc.error_code}, "host_refusal")
            raise
        result = response["data"] if action == "claim" else response
        legacy_delivery = action == "claim" and not record.get("resumable")
        self._record(
            key,
            {**record, "result": result, "pending_delivery": legacy_delivery},
            "host_result",
        )
        if legacy_delivery and not recover:
            self.live.add(result["lease_id"])
        return response

    def recover(self) -> None:
        """Find interrupted intents and return unacknowledged worker grants."""
        with self.lock:
            for key, record in self.store.documents("host_operations").items():
                if record.get("error") or record.get("resumable"):
                    continue
                if "result" not in record:
                    try:
                        self._complete(key, record, recover=True)
                    except StateError as exc:
                        if exc.status_code >= 500:
                            raise
                        continue
                    record = self.store.documents("host_operations")[key]
                if record.get("pending_delivery"):
                    lease = record["result"]["lease_id"]
                    if lease not in self.live:
                        self.delivery(lease, False)

    def call(self, op: str, **params: Any) -> Document:
        """Forward queries directly and journal changes with ordered audit events."""
        key = uuid4().hex
        if op in ("status", "queue", "slots", "slot", "lease", "audit"):
            return self._rpc(op, key, params)
        with self.lock:
            self.recover()
            record = {"action": op, "params": params, "generation": self.generation}
            self._record(key, record, "host_intent")
            return self._complete(key, record)

    def delivery(self, lease_id: str, confirmed: bool) -> None:
        """Commit reply delivery or return an undelivered reservation safely."""
        with self.lock:
            self.live.discard(lease_id)
            for key, record in self.store.documents("host_operations").items():
                if (
                    record.get("pending_delivery")
                    and record["result"].get("lease_id") == lease_id
                ):
                    if not confirmed:
                        self._rpc(
                            "release",
                            key + "-return",
                            {
                                "lease_id": lease_id,
                                "caller_id": record["params"]["holder"],
                                "from_admin": False,
                                "quality": "degraded",
                            },
                        )
                    self._record(
                        key,
                        {**record, "pending_delivery": False},
                        "host_delivered" if confirmed else "host_returned",
                    )
                    return

    def status(self, local: Document) -> Document:
        """Keep run lifecycle readable during host or local supervision loss."""
        local["supervision"] = self.health()
        try:
            result = self.call("status")
        except StateError:
            return {**local, "physical": "unavailable", "stale": True}
        return {
            **local,
            **{k: result[k] for k in ("gpus", "slots", "leases", "queue_depth")},
            **{
                k: result[k]
                for k in ("gpu_policy", "gpu_policy_fingerprint")
                if k in result
            },
            "effective_state": result["effective_state"]
            if local["state"] == "active"
            else local["state"],
            "physical": "connected",
            "stale": False,
        }

    def get_audit(self) -> Document:
        """Combine the local lifecycle with the allocation's physical audit."""
        if isinstance(self.state, GpuServeConfig):
            raise StateError(403, "forbidden")
        return {**self.state.get_audit(), "devices": self.call("audit")["devices"]}

    def _physical_id(self, key: str) -> str:
        return "worker-" + fingerprint([self.generation, key])

    def cancel_claim(self, key: str, caller_id: str) -> Document:
        """Withdraw the original request even if its acknowledgement was lost."""
        with self.lock:
            self.store.put_documents(
                {("withdrawn", key): {"holder": caller_id}},
                "claim_withdrawn",
                operation_id=key,
            )
            return self.cancel_lease(
                self._physical_id(key),
                caller_id=caller_id,
                from_admin=False,
                remember_missing=True,
            )

    def _verify(self, data: Document) -> None:
        if data["status"] not in ("granted", "queued") or data.get("recovery_hold"):
            return
        holder = data["holder"]
        try:
            current = self.authorize_worker(holder)
            if current[:2] != (data["window_id"], data["control_epoch"]) or (
                data["authorized_until"] > current[2]
            ):
                raise StateError(409, "stale_control")
        except StateError as exc:
            if exc.status_code < 500:
                self.call("withdraw", windows=[data["window_id"]])
            raise

    def reconcile_workers(self) -> None:
        """Revoke all obsolete windows together on hold, drain, and publication."""
        with self.lock:
            windows: dict[str, set[str]] = {}
            records = self.store.documents("host_operations")
            for record in records.values():
                if record["action"] != "claim" or record.get("error"):
                    continue
                params = record["params"]
                windows.setdefault(params["holder"], set()).add(params["window_id"])
            stale: set[str] = set()
            for holder, known in windows.items():
                try:
                    known.discard(self.authorize_worker(holder)[0])
                except StateError as exc:
                    if exc.status_code >= 500:
                        raise
                stale.update(known)
            if stale:
                pending = {
                    self._physical_id(key): record["params"]["holder"]
                    for key, record in records.items()
                    if record["action"] == "claim"
                    and not record.get("error")
                    and "result" not in record
                    and record["params"]["window_id"] in stale
                }
                self.call("withdraw", windows=sorted(stale), pending=pending)

    def claim_lease(
        self, req: ClaimRequest, *, retry_of: str | None = None
    ) -> tuple[int, Document]:
        """Bind the socket peer, verified controls, and absolute acquisition budget."""
        reserved_slot = self.config.reserved_slot_name
        if (
            req.from_admin_socket
            or req.role != "agent"
            or (
                req.allow_yellow
                and (
                    req.profile
                    or not self.config.worker_allow_yellow.get(req.holder, True)
                )
            )
            or reserved_slot in (req.slots or {})
        ):
            raise StateError(403, "forbidden")
        process = self.proc.read_process(req.peer_host_pid or 0)
        if not process or not process.nspids:
            raise StateError(403, "invalid_worker")
        peer = {
            "pid": process.pid,
            "start_ticks": process.start_ticks,
            "boot_id": self.proc.boot_id(),
            "namespace": process.pid_namespace,
        }
        key = req.stable_id or uuid4().hex
        with self.lock:
            if key in self.store.documents("withdrawn"):
                raise StateError(409, "cancelled")
            window, epoch, until = self.authorize_worker(req.holder)
            claim = replace(
                req,
                stable_id=None,
                clean_vram=req.profile,
                idle_profile="strict" if req.profile else "normal",
                window_id=window,
                control_epoch=epoch,
                authorized_until=until,
            )
            params = {"peer": peer, **asdict(claim)}
            # Only the host may derive an attachment from the observed peer.
            params.pop("worker_scope", None)
            old = self.store.documents("host_operations").get(key)
            if old:
                if (
                    old["generation"] != self.generation
                    or old["action"] != "claim"
                    or any(
                        value != old["params"].get(k)
                        for k, value in params.items()
                        if k != "authorized_until"
                    )
                ):
                    raise StateError(409, "conflicting_claim")
                if old.get("error"):
                    raise StateError(409, old["error"])
                if "result" in old:
                    current = self.get_lease(
                        self._physical_id(key), caller_id=req.holder, from_admin=False
                    )
                    if current["status"] not in ("queued", "granted"):
                        raise StateError(409, "closed_claim")
                    return 200 if current["status"] == "granted" else 202, current
                record = old
            else:
                deadline = until
                if req.queue_timeout_s:
                    deadline = min(deadline, time.time() + req.queue_timeout_s)
                if retry_of:
                    previous = self.get_lease(
                        retry_of, caller_id=req.holder, from_admin=False
                    )
                    if (
                        previous["status"] != "released"
                        or previous["window_id"] != window
                        or previous["profile"] != req.profile
                        or previous["allow_yellow"] != req.allow_yellow
                    ):
                        raise StateError(409, "invalid_retry")
                    deadline = min(deadline, previous["queue_expires_at"])
                if deadline <= time.time():
                    raise StateError(409, "acquisition_expired")
                record = {
                    "action": "claim",
                    "params": {**params, "queue_deadline": deadline},
                    "generation": self.generation,
                    "resumable": bool(req.stable_id),
                }
                self._record(key, record, "host_intent")
            result = self._complete(key, record)
        self._verify(result["data"])
        return result["code"], result["data"]

    def get_queue(self) -> Document:
        """Forward queue inspection to the physical owner."""
        return self.call("queue")

    def get_slots(self) -> Document:
        """Forward slot inspection to the physical owner."""
        return self.call("slots")

    def get_slot(self, name: str) -> Document:
        """Forward single-slot inspection to the physical owner."""
        return self.call("slot", name=name)

    def set_slot(self, name: str, capacity: int) -> Document:
        """Forward slot capacity updates to the physical owner."""
        if name == self.config.reserved_slot_name:
            raise StateError(403, "derived_capacity")
        return self.call("set_slot", name=name, capacity=capacity)

    def delete_slot(self, name: str) -> Document:
        """Forward slot deletion to the physical owner."""
        if name == self.config.reserved_slot_name:
            raise StateError(403, "derived_capacity")
        return self.call("delete_slot", name=name)

    def get_lease(self, lease_id: str, **params: Any) -> Document:
        """Forward lease inspection to the physical owner."""
        data = self.call("lease", lease_id=lease_id, **params)
        self._verify(data)
        return data

    def release_lease(self, lease_id: str, **params: Any) -> Document:
        """Forward lease release to the physical owner."""
        return self.call("release", lease_id=lease_id, **params)

    def cancel_lease(self, lease_id: str, **params: Any) -> Document:
        """Forward lease cancellation to the physical owner."""
        return self.call("cancel", lease_id=lease_id, **params)

    def heartbeat_lease(self, lease_id: str, **params: Any) -> Document:
        """Forward lease heartbeat to the physical owner."""
        identity = {
            "caller_id": params["caller_id"],
            "from_admin": params["from_admin"],
        }
        self.get_lease(lease_id, **identity)
        result = self.call("heartbeat", lease_id=lease_id, **params)
        state = self.get_lease(lease_id, **identity)
        if state["status"] != "granted" or state.get("recovery_hold"):
            result["alive"] = False
        return result

    def report_contention(self, lease_id: str, **params: Any) -> Document:
        """Forward contention reports to the physical owner."""
        params.pop("cooldown_s", None)
        return self.call("contention", lease_id=lease_id, **params)

    def fence_gpu(self, gpu_ref: str, owner: str, reason: str) -> Document:
        """Forward GPU fencing to the physical owner."""
        return self.call("fence", gpu_ref=gpu_ref, owner=owner, reason=reason)

    def unfence_gpu(self, gpu_ref: str, owner: str) -> Document:
        """Forward GPU unfencing to the physical owner."""
        return self.call("unfence", gpu_ref=gpu_ref, owner=owner)


class ManagedLeases(Forwarder):
    """Translate managed worker operations into authenticated physical leases."""

    def __init__(
        self, store: ManagerStore, guidance: Guidance, settings: Document
    ) -> None:
        placement = settings["placement"]
        self.units = placement["device_ids"]
        permissions = placement["permissions"]
        if (
            set(permissions) != set(guidance.state.config.agent_tokens)
            or not self.units
        ):
            raise ValueError("incomplete worker authorization")
        super().__init__(
            store,
            GpuServeConfig(
                agent_tokens=guidance.state.config.agent_tokens,
                worker_allow_yellow=permissions,
            ),
            settings,
        )
        self.guidance = guidance
        self.authorize_worker = self._authorize

    def _authorize(self, member: str) -> tuple[str, int, float]:
        self.guidance.operation_window(member)
        return self.guidance.authorize_worker(member)

    def has_claim(self, key: str) -> bool:
        """Identify the original stable request even after a lost reply."""
        return self.store.document("host_operations", key) is not None

    def owns(self, lease_id: str) -> bool:
        """Recognize the physical namespace independently of local slot claims."""
        return lease_id.startswith("worker-")

    def view(self, member: str, action: str) -> Document:
        """Filter host inventory to the authenticated caller and visible devices."""
        self._authorize(member)
        view = self.call(action)
        if action == "queue":
            return {"queue": [r for r in view["queue"] if r["holder"] == member]}
        worker_gpu_view(view, member, self.config)
        return {
            "gpus": view["gpus"],
            "leases": [r for r in view["leases"] if r["holder"] == member],
        }

    def busy(self, member: str) -> bool:
        """Require physical return before accepting new task work."""
        return any(r["holder"] == member for r in self.call("queue")["queue"]) or any(
            r["holder"] == member for r in self.call("status")["leases"]
        )

    def outstanding(self) -> int:
        """Count queued and granted work for administrative drain checks."""
        return len(self.call("queue")["queue"]) + len(self.call("status")["leases"])

    def _project(self, data: Document) -> Document:
        if data.get("status") == "granted":
            units = data["gpu_uuids"]
            if (
                len(units) != 1
                or units[0] not in self.units
                or data.get("recovery_hold")
            ):
                raise StateError(409, "invalid_worker_grant")
            data = {
                **data,
                "resource_ids": units,
                "env": {"CUDA_VISIBLE_DEVICES": units[0]},
            }
        return data

    def acquire(self, req: LogicalClaim, retry: str | None) -> tuple[int, Document]:
        """Admit a single physical device with a bounded wait and stable identity."""
        if (
            req.resources != 1
            or req.role != "agent"
            or req.slots
            or req.metadata
            or not req.stable_id
            or req.wait_s
            or req.ttl_s is not None
            or (retry and not self.owns(retry))
        ):
            raise StateError(403, "forbidden")
        for ids in (
            req.resource_ids,
            req.eligible_resource_ids,
            req.exclude_resource_ids,
        ):
            if ids is not None and (
                len(set(ids)) != len(ids) or not set(ids) <= set(self.units)
            ):
                raise StateError(400, "invalid_physical_uuid")
        strict = req.strict or req.idle_profile == "strict"
        code, data = self.claim_lease(
            ClaimRequest(
                holder=req.holder,
                gpus=1,
                gpu_ids=list(req.resource_ids) if req.resource_ids else None,
                eligible_uuids=req.eligible_resource_ids,
                exclude_uuids=list(req.exclude_resource_ids or []),
                profile=strict,
                allow_yellow=not strict and self.config.worker_allow_yellow[req.holder],
                wait_s=0,
                nonblock=req.nonblock,
                queue_timeout_s=req.queue_timeout_s,
                stable_id=req.stable_id,
                peer_host_pid=req.peer_host_pid,
                track_delivery=False,
                note=req.note,
            ),
            retry_of=retry,
        )
        self._verify(data)
        return code, self._project(data)

    def follow(
        self, member: str, method: str, path: list[str], body: Document
    ) -> Document:
        """Recheck ownership and window before use and allow return after expiry."""
        self.guidance.operation_member(member)
        identity: Document = {"caller_id": member, "from_admin": False}
        lease = path[0]
        if len(path) == 1 and method == "GET":
            return self._project(self.get_lease(lease, **identity))
        if len(path) == 1 and method == "DELETE":
            return self.cancel_lease(lease, **identity)
        if method == "POST" and path[1:] == ["heartbeat"]:
            return self.heartbeat_lease(lease, **identity)
        if method == "POST" and path[1:] == ["release"]:
            return self.release_lease(
                lease,
                quality=body.get("quality", "good"),
                cleanup_uncertain=bool(body.get("cleanup_uncertain")),
                reason=body.get("reason"),
                **identity,
            )
        if method == "POST" and path[1:] == ["contention"]:
            return self.report_contention(lease, **identity)
        raise StateError(400, "invalid_worker_action")
