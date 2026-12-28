"""Private run service journal for operator requests and provider evidence."""

from __future__ import annotations

import hashlib
import json
import threading
from typing import Any

from heming.mgr.sockets import utc_now_iso
from heming.mgr.state import StateError
from heming.mgr.storage import ManagerStore

_OPERATOR = "admin-operator"
_ROUTE_FIELDS = {
    "worker",
    "channel",
    "namespace",
    "generation",
    "binding_id",
    "address",
    "operator",
    "operator_binding_id",
}
_CHANNELS = ("cccc", "filesystem", "stalwart")
_RECEIPTS = ("accepted", "delivered", "read", "acknowledged")
_Record = dict[str, Any]


def _validate(ok: bool, detail: str) -> None:
    if not ok:
        raise StateError(400, "invalid_notice", detail)


def _text(record: _Record, field: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise StateError(400, "invalid_notice", f"Expected nonempty {field}")
    return value


def _flag(record: _Record, field: str) -> bool:
    value = record.get(field, False)
    if type(value) is not bool:
        raise StateError(400, "invalid_notice", f"Expected boolean {field}")
    return value


def _digest(value: object) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def _operation_id(request: _Record, route: _Record) -> str:
    worker = None if route["channel"] == "cccc" else route["worker"]
    return _digest(
        [
            request["run_id"],
            request["binding_digest"],
            request["notice_id"],
            route["channel"],
            route["namespace"],
            worker,
        ]
    )


def _get_notice(state: _Record, notice_id: str) -> _Record:
    notice: _Record | None = state["notices"].get(notice_id)
    if notice is None:
        raise StateError(404, "notice_not_found")
    return notice


class NoticeJournal:
    """Hold the run's logical operator, frozen requests and delivery observations.

    Parameters
    ----------
    store
        Database owned by the single serving manager.
    workers
        Configured agent IDs, empty for tokenless local managers.
    """

    def __init__(self, store: ManagerStore, workers: frozenset[str]) -> None:
        self._store = store
        self._run_id = store.run_id
        self._workers = workers
        self._lock = threading.Lock()

    def _load(self) -> _Record:
        return {
            "run_id": self._run_id,
            "operator": _OPERATOR,
            "binding": self._store.documents("operator").get("binding"),
            "notices": self._store.documents("notice"),
        }

    def _scope(self, state: _Record, data: _Record) -> None:
        if _text(data, "run_id") != self._run_id:
            raise StateError(409, "run_mismatch")
        revision = _text(data, "revision")
        if state["binding"] and state["binding"]["revision"] != revision:
            raise StateError(409, "revision_mismatch")

    def bind(self, data: _Record) -> _Record:
        """Pin run policy and verified routes, requiring a digest on replacement."""
        with self._lock:
            state = self._load()
            self._scope(state, data)
            _validate(
                data.keys()
                <= {"run_id", "revision", "routes", "allow_replies", "previous_digest"},
                "Unexpected binding fields",
            )
            rows = data.get("routes")
            if not isinstance(rows, list):
                raise StateError(400, "invalid_notice", "Expected bound routes")
            routes: dict[tuple[str, str, str], _Record] = {}
            for row in rows:
                _validate(
                    isinstance(row, dict) and row.keys() == _ROUTE_FIELDS,
                    "Expected public route identity fields only",
                )
                route = {key: _text(row, key) for key in _ROUTE_FIELDS}
                worker, channel = route["worker"], route["channel"]
                key = (worker, channel, route["namespace"])
                _validate(
                    channel in _CHANNELS and key not in routes,
                    "Invalid or duplicate route",
                )
                _validate(
                    worker.casefold() != _OPERATOR
                    and (not self._workers or worker in self._workers),
                    "Invalid worker",
                )
                routes[key] = route
            binding: _Record = {
                "run_id": self._run_id,
                "operator": _OPERATOR,
                "revision": data["revision"],
                "allow_replies": _flag(data, "allow_replies"),
                "routes": [routes[key] for key in sorted(routes)],
            }
            binding["digest"] = _digest(binding)
            current = state["binding"]
            if current == binding:
                return binding
            if current and (
                current["allow_replies"] != binding["allow_replies"]
                or data.get("previous_digest") != current["digest"]
            ):
                raise StateError(409, "binding_conflict")
            if current and any(
                row["channel"] == "cccc"
                and row["status"] in {"sending", "unknown", "accepted"}
                for notice in state["notices"].values()
                if notice["binding_digest"] == current["digest"]
                for row in notice["routes"]
            ):
                raise StateError(409, "unresolved_chat_delivery")
            self._store.put_documents(
                {("operator", "binding"): binding},
                "operator_bound",
                binding_digest=binding["digest"],
            )
            return binding

    def accept(self, data: _Record) -> _Record:
        """Freeze the audience and persist one idempotent, authorized request."""
        with self._lock:
            state = self._load()
            self._scope(state, data)
            binding = state["binding"]
            if not binding:
                raise StateError(409, "notices_unbound")
            request = _request(data, binding)
            notice_id = request["notice_id"]
            if notice_id in state["notices"]:
                current = _get_notice(state, notice_id)
                if current["request_digest"] != _digest(request):
                    raise StateError(409, "notice_conflict")
                return current
            routes: list[_Record] = [
                {
                    **row,
                    "operation_id": _operation_id(request, row),
                    "status": "intended",
                    "message_id": None,
                    "ack_id": None,
                    "observations": [],
                }
                for row in binding["routes"]
                if request["target"] in (None, row["worker"])
                and request["channel"] in (None, row["channel"])
            ]
            _validate(bool(routes), "No matching route")
            notice: _Record = {
                **request,
                "operator": _OPERATOR,
                "accepted": True,
                "accepted_at": utc_now_iso(),
                "request_digest": _digest(request),
                "content_sha256": hashlib.sha256(request["body"].encode()).hexdigest(),
                "routes": routes,
            }
            _pending(notice)
            self._store.put_documents(
                {("notice", notice_id): notice},
                "notice_accepted",
                request_digest=notice["request_digest"],
            )
            return notice

    def inspect(self, notice_id: str | None = None) -> _Record:
        """Return a frozen notice or the full handoff record for this run."""
        with self._lock:
            state = self._load()
            if notice_id is not None:
                return _get_notice(state, notice_id)
            return {**state, "notices": list(state["notices"].values())}

    def observe(self, notice_id: str, data: _Record) -> _Record:
        """Atomically claim dispatch or retain a verified provider observation."""
        with self._lock:
            state = self._load()
            self._scope(state, data)
            notice = _get_notice(state, notice_id)
            if notice["binding_digest"] != state["binding"]["digest"]:
                raise StateError(409, "binding_conflict")
            previous = _digest(notice)
            _observe(notice, data)
            _pending(notice)
            if previous != _digest(notice):
                self._store.put_documents(
                    {("notice", notice_id): notice},
                    "notice_observed",
                    operation_id=data["operation_id"],
                    status=data["status"],
                )
            return notice


def _request(data: _Record, binding: _Record) -> _Record:
    _validate(
        data.keys()
        <= {
            "run_id",
            "revision",
            "notice_id",
            "body",
            "ack",
            "probe",
            "reply_to",
            "target",
            "channel",
            "epoch",
            "binding_digest",
            "request_id",
        },
        "Unexpected notice fields",
    )
    if data.get("binding_digest", binding["digest"]) != binding["digest"]:
        raise StateError(409, "binding_conflict")
    notice_id = _text(data, "notice_id")
    _validate(
        "/" not in notice_id and notice_id not in (".", ".."), "Invalid notice ID"
    )
    probe = _flag(data, "probe")
    epoch = data.get("epoch")
    _validate(
        epoch is None or (type(epoch) is int and epoch >= 0), "Invalid control epoch"
    )
    for field in ("request_id", "reply_to", "channel", "target"):
        if data.get(field) is not None:
            _text(data, field)
    reply_to = data.get("reply_to")
    channel, target = data.get("channel"), data.get("target")
    if reply_to:
        if not binding["allow_replies"]:
            raise StateError(403, "replies_disabled")
        _validate(
            not probe and bool(target and channel),
            "Replies require a worker and channel",
        )
    elif not probe:
        _validate(not target and not channel, "Announcements require the full audience")
    return {
        "run_id": binding["run_id"],
        "revision": binding["revision"],
        "binding_digest": binding["digest"],
        "notice_id": notice_id,
        "body": _text(data, "body"),
        "ack": _flag(data, "ack"),
        "probe": probe,
        "epoch": epoch,
        "request_id": data.get("request_id") or notice_id,
        "reply_to": reply_to,
        "target": target,
        "channel": channel,
    }


def _pending(notice: _Record) -> None:
    routes = notice["routes"]
    done = {r["worker"] for r in routes if r["ack_id"]}
    notice["pending_ack"] = sorted(
        {
            r["worker"]
            for r in routes
            if notice["ack"]
            and not r["ack_id"]
            and (notice["probe"] or r["worker"] not in done)
        }
    )


def _observe(notice: _Record, data: _Record) -> None:
    _validate(
        data.keys()
        <= {
            "run_id",
            "revision",
            "operation_id",
            "status",
            "worker",
            "message_id",
            "ack_id",
            "dispatch_id",
            "epoch",
        },
        "Unexpected observation fields",
    )
    operation = _text(data, "operation_id")
    status = _text(data, "status")
    rows = [r for r in notice["routes"] if r["operation_id"] == operation]
    _validate(bool(rows), "Unknown operation")
    worker = data.get("worker")
    if status in ("delivered", "read", "acknowledged", "retrieved", "notified"):
        if worker is not None:
            rows = [r for r in rows if r["worker"] == worker]
        _validate(len(rows) == 1, "Expected one recipient")
    else:
        _validate(
            status in ("sending", "unsent", "unknown", "accepted"), "Invalid status"
        )
        _validate(
            worker is None or (len(rows) == 1 and rows[0]["worker"] == worker),
            "Dispatch must cover the entire operation",
        )

    message_id = data.get("message_id")
    if status in {"retrieved", "notified"}:
        row = rows[0]
        _validate(
            row["channel"] == "cccc"
            and bool(message_id)
            and row["message_id"] == message_id
            and not data.get("ack_id")
            and data.get("epoch") is None
            and any(
                e["status"] == "delivered" and e["message_id"] == message_id
                for e in row["observations"]
            ),
            "Expected verified CCCC delivery",
        )
        dispatch = _text(data, "dispatch_id") if status == "notified" else None
        _validate(dispatch == data.get("dispatch_id"), "Unexpected notification")
        for observation in row["observations"]:
            if observation["status"] == status:
                if observation.get("dispatch_id") != dispatch:
                    raise StateError(409, "notification_conflict")
                return
        row["observations"].append(
            {
                "status": status,
                "ts": utc_now_iso(),
                "message_id": message_id,
                "dispatch_id": dispatch,
            }
        )
        return
    _validate(data.get("dispatch_id") is None, "Unexpected notification")
    if status == "accepted" or message_id is not None:
        _text(data, "message_id")
        _validate(status in _RECEIPTS, "Message identity requires receipt evidence")
    epoch = data.get("epoch")
    if (status == "acknowledged" or epoch is not None) and (
        (epoch is not None and type(epoch) is not int) or epoch != notice["epoch"]
    ):
        raise StateError(409, "epoch_mismatch")
    if status == "acknowledged":
        ack_id = _text(data, "ack_id")
        if not notice["ack"] or any(
            r["ack_id"]
            and r != rows[0]
            and (
                (not notice["probe"] and r["worker"] == rows[0]["worker"])
                or r["ack_id"] == ack_id
            )
            for r in notice["routes"]
        ):
            raise StateError(409, "ack_conflict")
    else:
        _validate(data.get("ack_id") is None, "Unexpected acknowledgement")
    for row in rows:
        _transition(row, status, message_id, data.get("ack_id"))


def _transition(
    row: _Record, status: str, message_id: str | None, ack_id: str | None
) -> None:
    previous = row["status"]
    if message_id and row["message_id"] not in (None, message_id):
        raise StateError(409, "message_conflict")
    if ack_id and row["ack_id"] not in (None, ack_id):
        raise StateError(409, "ack_conflict")
    if status != "sending" and previous == status:
        return
    if status in _RECEIPTS and previous in _RECEIPTS:
        if any(obs["status"] == status for obs in row["observations"]):
            return
        if _RECEIPTS.index(status) > _RECEIPTS.index(previous):
            row["status"] = status
    elif (previous in ("intended", "unsent") and status == "sending") or (
        previous in ("sending", "unknown")
        and status in ("accepted", "unknown", "unsent")
    ):
        row["status"] = status
    else:
        raise StateError(409, "delivery_conflict")
    row["message_id"] = message_id or row["message_id"]
    row["ack_id"] = ack_id or row["ack_id"]
    row["observations"].append(
        {
            "status": status,
            "ts": utc_now_iso(),
            "message_id": row["message_id"],
            "ack_id": ack_id,
        }
    )
