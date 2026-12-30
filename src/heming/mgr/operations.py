"""Coded authorization and durable, scoped task operation receipts."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from heming.host_resources import ResourceError, from_host_binding
from heming.plugins import OperationSpec, TaskRuntimeSpec
from heming.task_client import TaskClient

from .guidance import Guidance
from .state import StateError
from .storage import ManagerStore

type Row = dict[str, Any]
_KIND = "organization_operation"


def _hash(*values: object) -> str:
    try:
        raw = json.dumps(values, allow_nan=False, sort_keys=True, separators=(",", ":"))
    except (ValueError, TypeError, RecursionError):
        raise StateError(400, "invalid_request") from None
    return hashlib.sha256(raw.encode()).hexdigest()


def _public(data: Any) -> bool:
    if isinstance(data, dict):
        return all(
            not re.search(
                r"(?i)(token|password|secret|credential|authorization|api_key|private_key|admin_socket|command|destination_url|approval)",
                key,
            )
            and _public(value)
            for key, value in data.items()
        )
    if isinstance(data, list):
        return all(map(_public, data))
    return True


class Operations:
    """Enforce a verified role plan using authenticated membership and live controls."""

    def __init__(self, store: ManagerStore, guidance: Guidance, binding: Row) -> None:
        self.store = store
        self.guidance = guidance
        self.runtime = TaskRuntimeSpec.model_validate(binding.get("task_runtime", {}))
        self.operations = {op.name: op for op in self.runtime.operations}
        self.registration = binding.get("registration", "")
        self.revision = binding.get("task_revision", "")
        self.clients = {
            role: TaskClient(Path(path), self.registration, role)
            for role, path in binding.get("task_clients", {}).items()
        }
        self.external = self.runtime.external
        self.binding = binding
        if self.external and (
            not binding.get("service_client")
            or not binding.get("service_registration")
            or not binding.get("service_participation")
            or self.clients
        ):
            raise ValueError("missing enrolled client")
        self.worker: Any = None
        attachment = binding.get("resource_attachment", {})
        if placement := attachment.get("placement"):
            from heming.plugins import EP_RESOURCES, managed_registry

            kind = placement["kind"]
            backend = managed_registry(
                [
                    r
                    for r in self.runtime.extensions
                    if r.group == EP_RESOURCES and r.name == kind and not r.members
                ],
                groups=[EP_RESOURCES],
            ).get_resource_backend(kind)
            factory = getattr(backend, "worker_adapter_v1", None)
            if (
                not factory
                or placement["version"] != 1
                or attachment["role"] != "agent"
                or attachment["registration"] != self.registration
                or attachment["generation"] != binding["generation"]
            ):
                raise ValueError("invalid scoped worker provider")
            self.worker = factory(
                store,
                guidance,
                {**attachment, "supervision_file": binding["supervision_file"]},
            )
        self.host = from_host_binding(binding.get("resource_attachment", {}))
        self.lock = threading.RLock()
        if self.operations and not (self.registration and self.revision):
            raise ValueError("missing registered operation binding")

    def _key(self, member: str, key: object) -> str:
        if not isinstance(key, str) or not re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", key
        ):
            raise StateError(400, "invalid_request_key")
        return _hash(self.registration, member, key)

    def _check(
        self, op: OperationSpec | None, member: str, target: str
    ) -> OperationSpec:
        if (
            op is None
            or op.access != "mediated"
            or target not in op.targets.get(member, [])
        ):
            raise StateError(403, "operation_denied")
        return op

    def _save(self, key: str, row: Row) -> None:
        self.store.put_documents(
            {(_KIND, key): row},
            "organization.operation",
            member=row["member"],
            request_ref=key,
            operation_name=row["name"],
            target=row["target"],
            decision=row["state"],
            policy_revision=self.revision,
        )

    def _view(self, row: Row) -> Row:
        return {
            k: row[k]
            for k in ("name", "target", "state", "result", "deadline", "handle")
            if k in row
        }

    def _finish(self, key: str, row: Row, op: OperationSpec, result: Row) -> Row:
        if not _public(result) or not Draft202012Validator(op.result_schema).is_valid(
            result
        ):
            raise ConnectionError("invalid result")
        settled = {**row, "state": "settled", "result": result}
        self._save(key, settled)
        return self._view(settled)

    def _eligible(self, member: str, window: str) -> bool:
        try:
            return self.guidance.operation_window(member)[0] == window
        except StateError:
            return False

    def _dispatch(
        self,
        key: str,
        row: Row,
        op: OperationSpec,
        *,
        payload: Row | None = None,
        window: str = "",
        retry: Row | None = None,
    ) -> Row:
        member = row["member"]
        try:
            if op.service == "host":
                if not self.host:
                    raise ResourceError("unavailable")
                if payload is None:
                    result = self.host.lookup(member, key)
                    if result["state"] == "granted" and (
                        time.time() >= row["deadline"]
                        or not self._eligible(member, row["window"])
                    ):
                        result = self.host.release(member, key)
                else:
                    quantity = next(
                        r.quantity
                        for r in self.runtime.resources
                        if r.role == "agent" and r.purpose == op.action
                    )
                    result = self.host.claim(
                        op.action,
                        member,
                        key,
                        quantity,
                        row["deadline"],
                        eligible=lambda: self._eligible(member, window),
                    )
                result = {
                    k: v
                    for k, v in result.items()
                    if k in {"state", "lease_id", "deadline"}
                }
            elif self.external:
                from heming.service_protocol import call, client_file

                try:
                    cfg = client_file(Path(self.binding["service_client"]))
                    if (
                        cfg["scope"]["registration"]
                        != self.binding["service_registration"]
                        or cfg["scope"]["revision"]
                        != self.external.declaration.revision
                        or cfg["scope"]["participant"]
                        != self.binding["service_participation"]
                        or cfg["grant"]["id"] != self.binding["service_participation"]
                        or cfg["grant"]["kind"] != "organization"
                        or cfg["grant"]["subject"] != self.registration
                        or cfg["grant"]["revision"] != self.revision
                        or cfg["grant"]["generation"] != self.binding["generation"]
                    ):
                        raise PermissionError("invalid client")
                    if payload is None:
                        reply = call(cfg, "result", actor=member, key=key)
                        if (
                            reply["state"] == "unknown"
                            and retry is not None
                            and time.time() < row["deadline"]
                            and self._eligible(member, row["window"])
                        ):
                            return self._dispatch(
                                key, row, op, payload=retry, window=row["window"]
                            )
                    else:
                        reply = call(
                            cfg,
                            "request",
                            actor=member,
                            key=key,
                            operation=op.name,
                            target=row["target"],
                            input=payload,
                        )
                    if reply["state"] != "done":
                        pending = {
                            **row,
                            "state": "pending" if reply.get("handle") else "uncertain",
                        }
                        if "handle" in reply:
                            pending["handle"] = reply["handle"]
                        self._save(key, pending)
                        return self._view(pending)
                    result = reply["result"]
                except PermissionError:
                    if payload is not None:
                        self._save(key, {**row, "state": "denied"})
                    raise StateError(403, "operation_denied") from None
                except (OSError, ValueError) as exc:
                    raise ConnectionError("service unavailable") from exc
            else:
                client = self.clients[op.service]
                scope = {"member": member, "target": row["target"], "key": key}
                if payload is None:
                    result = client.call("lookup", **scope)
                    if result.get("status") == "missing":
                        if (
                            retry is not None
                            and time.time() < row["deadline"]
                            and self._eligible(member, row["window"])
                        ):
                            return self._dispatch(
                                key, row, op, payload=retry, window=row["window"]
                            )
                        return self._view(row)
                else:
                    result = client.call(
                        op.action, **scope, input=payload, deadline=row["deadline"]
                    )
            return self._finish(key, row, op, result)
        except (ConnectionError, ResourceError, KeyError, TimeoutError) as exc:
            if (
                isinstance(exc, ResourceError)
                and str(exc) in {"denied", "conflict"}
                and payload is not None
            ):
                self._save(key, {**row, "state": "denied"})
                raise StateError(403, "operation_denied") from None
            if row["state"] != "uncertain":
                row = {**row, "state": "uncertain"}
                row.pop("result", None)
                self._save(key, row)
            return self._view(row)

    def _recover(self, key: str, row: Row, retry: Row | None = None) -> Row:
        op = self._check(self.operations.get(row["name"]), row["member"], row["target"])
        if row["revision"] != self.revision or row["registration"] != self.registration:
            raise StateError(409, "stale_operation")
        if row["state"] == "returning":
            return self._release(key, row)
        if (
            (self.external and op.service != "host" and row["state"] == "settled")
            or row["state"] in ("intent", "uncertain", "pending")
            or (
                op.service == "host" and row.get("result", {}).get("state") == "granted"
            )
        ):
            return self._dispatch(key, row, op, retry=retry)
        return self._view(row)

    def _release(self, key: str, row: Row) -> Row:
        op = self._check(self.operations.get(row["name"]), row["member"], row["target"])
        if (
            op.service != "host"
            or row["registration"] != self.registration
            or row["revision"] != self.revision
            or not self.host
        ):
            raise StateError(403, "operation_denied")
        if row["state"] == "settled" and row["result"].get("state") != "granted":
            return self._view(row)
        if row["state"] != "returning":
            if row["state"] != "settled":
                raise StateError(409, "reconciliation_required")
            row = {**row, "state": "returning"}
            row.pop("result")
            self._save(key, row)
        try:
            settled = self.host.release(row["member"], key)
        except ResourceError:
            return self._view(row)
        return self._finish(
            key,
            row,
            op,
            {
                k: v
                for k, v in settled.items()
                if k in {"state", "lease_id", "deadline"}
            },
        )

    def unresolved(self) -> int:
        """Reconcile run-owned work. Independent effects settle under the service receipt."""
        with self.lock:
            pending = 0
            if self.worker:
                self.worker.reconcile_workers()
                pending = self.worker.outstanding()
            return pending + sum(
                self._recover(k, r)["state"] != "settled"
                for k, r in self.store.documents(_KIND).items()
                if not self.external or self.operations[r["name"]].service == "host"
                if r["state"] in ("intent", "uncertain", "returning")
                or (
                    r.get("result", {}).get("state") == "granted"
                    and self.operations[r["name"]].service == "host"
                )
            )

    def handle(self, member: str, action: str, body: Row) -> Row:
        """Process a member request under the service's serialized dispatch gate."""
        with self.lock:
            self.guidance.operation_member(member)
            if action == "list" and not body:
                available = {}
                for name, op in self.operations.items():
                    if op.access == "administrator":
                        continue
                    targets = op.targets.get(member, [])
                    access = op.access if targets else "unavailable"
                    if access == "mediated":
                        try:
                            self.guidance.operation_window(member)
                        except StateError:
                            access = "unavailable"
                        if (
                            self.host is None
                            if op.service == "host"
                            else not self.external and op.service not in self.clients
                        ):
                            access = "unavailable"
                    available[name] = {
                        "access": access,
                        "targets": targets if access != "unavailable" else [],
                        **(
                            {"input_schema": op.input_schema}
                            if access == "mediated"
                            else {}
                        ),
                    }
                return {"operations": available}
            key = self._key(member, body.get("request_key"))
            old = self.store.document(_KIND, key)
            if action in {"status", "release"} and set(body) == {"request_key"}:
                if not old:
                    raise StateError(404, "unknown_request")
                if action == "release":
                    return self._release(key, old)
                return self._recover(key, old)
            if (
                action != "request"
                or set(body) != {"request_key", "name", "target", "input"}
                or not all(isinstance(body[field], str) for field in ("name", "target"))
            ):
                raise StateError(400, "invalid_request")
            name, target, data = body["name"], body["target"], body["input"]
            fingerprint = _hash(name, target, data)
            if old:
                if old["fingerprint"] != fingerprint:
                    raise StateError(409, "conflicting_request")
                return self._recover(key, old, retry=data)
            if self.worker and self.worker.busy(member):
                raise StateError(409, "worker_lease_active")
            try:
                op = self._check(self.operations.get(name), member, target)
                if (
                    not isinstance(data, dict)
                    or not _public(data)
                    or not Draft202012Validator(op.input_schema).is_valid(data)
                ):
                    raise StateError(400, "invalid_operation_input")
                window, deadline = self.guidance.operation_window(member)
            except StateError:
                self.store.put_documents(
                    {},
                    "organization.denied",
                    member=member,
                    request_ref=key,
                    policy_revision=self.revision,
                    scope_hash=_hash(name, target),
                )
                raise
            if any(
                r["state"] in ("uncertain", "intent")
                and (r["name"], r["target"]) == (name, target)
                for r in self.store.documents(_KIND).values()
            ):
                raise StateError(409, "reconciliation_required")
            row = {
                "registration": self.registration,
                "member": member,
                "revision": self.revision,
                "name": name,
                "target": target,
                "state": "intent",
                "deadline": deadline,
                "window": window,
                "fingerprint": fingerprint,
            }
            self._save(key, row)
            if time.time() >= deadline or not self._eligible(member, window):
                self._save(key, {**row, "state": "denied"})
                raise StateError(409, "authoring_closed")
            return self._dispatch(key, row, op, payload=data, window=window)
