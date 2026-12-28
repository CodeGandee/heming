"""Reconcile operator submissions and addressed reports with a standalone client."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from hashlib import md5
from pathlib import Path

from heming.support import OPERATOR

from . import chat, chat_admin, chat_keys
from .native import identity
from .session import Blocked, Json, Session, require

_AVAILABLE = {"available_read", "available_unread"}


@dataclass(frozen=True)
class _Operator:
    directory: Path
    binding: Json
    enrollment_id: str
    service_id: str

    def call(self, *args: str, body: str | None = None) -> Json:
        return chat_keys.invoke(
            "houmao-cccc",
            "--profile",
            "operator",
            "--json",
            "chat",
            *args,
            directory=self.directory,
            body=body,
        )

    def progress(self, handle: str) -> tuple[dict[str, Json], list[Json], bool]:
        rows: dict[str, Json] = {}
        cursors: set[str] = set()
        args: list[str] = []
        count = -1
        while True:
            page = self.call("progress", handle, *args)
            data = page["progress"]
            require(
                page.get("handle") == handle
                and data.get("coverage", {}).get("vendor") == "complete"
                and type(data.get("recipient_count")) is int,
                "cccc_progress_unconfirmed",
            )
            if count < 0:
                count = data["recipient_count"]
            require(
                0 < count <= 100 and count == data["recipient_count"],
                "cccc_progress_conflict",
            )
            for item in data["recipients"]:
                actor = item["actor_id"]
                require(actor not in rows, "cccc_progress_conflict")
                rows[actor] = item
            cursor = data.get("next_cursor")
            if cursor is None:
                require(len(rows) == count, "cccc_progress_incomplete")
                return rows, page["deliveries"], page.get("has_more") is not False
            require(
                isinstance(cursor, str)
                and cursor
                and cursor not in cursors
                and 0 < len(rows) < count
                and data["recipients"],
                "cccc_progress_cursor",
            )
            cursors.add(cursor)
            args = ["--cursor", cursor]

    def message(
        self,
        preview: Json,
        audience: dict[str, str],
        recipient: str | None,
        *,
        incoming: bool = False,
    ) -> Json | None:
        handle = preview["handle"]
        require(
            isinstance(handle, str) and handle and preview.get("timestamp"),
            "cccc_message_unconfirmed",
        )
        body = self.call("get-body", handle)["body"]
        require(
            isinstance(body, str)
            and body
            and preview.get("preview") == body[:50]
            and preview.get("preview_truncated") is (len(body) > 50)
            and preview.get("body_md5")
            == md5(body.encode(), usedforsecurity=False).hexdigest(),
            "cccc_body_conflict",
        )
        rows, attempts, truncated = self.progress(handle)
        require(
            {a: r["actor_generation"] for a, r in rows.items()} == audience,
            "cccc_audience_conflict",
        )
        events = {
            item["event_id"]
            for item in attempts
            if item.get("actor_id") in rows
            and item.get("actor_generation") == audience[item["actor_id"]]
            and item.get("inbox_state") in _AVAILABLE
            and item.get("event_id")
        }
        require(len(events) == 1, "cccc_event_pending")
        event = events.pop()
        require(isinstance(event, str) and event, "cccc_event_pending")
        result: Json = {
            "id": event,
            "by": preview["sender"],
            "text": body,
            "ts": preview["timestamp"],
            "to": sorted(rows),
            "group_id": self.binding["group_id"],
            "group_generation": self.binding["group_generation"],
            "actor_generations": audience,
        }
        result.update(
            operator_enrollment_id=self.enrollment_id,
            operator_generation=self.binding["actor_generation"],
            service_id=self.service_id,
        )
        evidence: Json = {}
        for actor, row in rows.items():
            copies = [
                item
                for item in attempts
                if item.get("event_id") == event
                and item.get("actor_id") == actor
                and item.get("actor_generation") == audience[actor]
                and item.get("inbox_state") in _AVAILABLE
            ]
            if not copies or row.get("inbox_state") not in _AVAILABLE:
                continue
            receipt: Json = {
                "id": event,
                "actor_generation": audience[actor],
                "read": row["inbox_state"] == "available_read"
                and copies[0]["inbox_state"] == "available_read",
            }
            if isinstance(row.get("retrieved"), bool):
                receipt["retrieved"] = row["retrieved"]
            if not truncated:
                for copy in reversed(copies):
                    notice = copy.get("notice", {})
                    if (
                        copy.get("record_kind") != "notice"
                        or notice.get("outcome") != "accepted"
                    ):
                        continue
                    dispatch = notice.get("dispatch_id")
                    if (
                        isinstance(dispatch, str)
                        and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", dispatch)
                        and copy.get("attempt_id", dispatch) == dispatch
                    ):
                        receipt["dispatch_id"] = dispatch
                    break
            evidence[actor] = receipt
        if recipient:
            if recipient not in evidence:
                if incoming:
                    raise Blocked("cccc_report_pending")
                return None
            result.update(evidence[recipient])
        elif not incoming:
            result["copies"] = evidence
        return result

    def outgoing(
        self, recorded: Json, recipient: str | None, reply: Json | None = None
    ) -> Json | None:
        operation = recorded["operation_id"]
        require(
            recorded["binding"] == self.binding
            and recorded["operator_enrollment_id"] == self.enrollment_id
            and recorded["service_id"] == self.service_id,
            "cccc_operator_conflict",
        )
        for retry in range(2):
            if not reply:
                reply = self.call("reconcile", operation)
            require(
                reply.get("operation_id") == operation
                and reply.get("status") == "stored"
                and reply.get("handle"),
                "operator_send_unconfirmed",
            )
            try:
                metadata = self.call("preview", reply["handle"])
                require(
                    metadata.get("handle") == reply["handle"]
                    and metadata["sender"] == OPERATOR,
                    "cccc_message_unconfirmed",
                )
                message = self.message(metadata, recorded["audience"], recipient)
                if message:
                    require(message["text"] == recorded["text"], "cccc_body_conflict")
                    message["operation_id"] = operation
                    message["enrollment_ids"] = recorded["enrollment_ids"]
                return message
            except Blocked as exc:
                if retry or exc.code != "cccc_stale_handle":
                    raise
                reply = None
        raise Blocked("operator_send_unconfirmed")


def _operator(s: Session, namespace: str) -> _Operator:
    s.step = "operator/profile"
    key = "operator/grant/" + namespace
    descriptor = chat._public(s, key)
    pin = chat_admin.pin(s)
    binding = descriptor["binding"]
    group = s.lookup("group/" + namespace)
    enrollment = s.lookup(key)
    require(
        all(descriptor.get(k) == v for k, v in pin.items())
        and descriptor.get("client_type") == "standalone"
        and binding["actor_id"] == binding["agent_id"] == OPERATOR
        and group
        and group[1] == binding["group_id"]
        and enrollment
        and enrollment[1] == descriptor["enrollment_id"],
        "cccc_operator_conflict",
    )
    assert enrollment
    if s.existing:
        require(
            enrollment[2]
            == s._signature(
                binding["group_id"], json.dumps(descriptor, sort_keys=True)
            ),
            "cccc_operator_conflict",
        )
    else:
        require(
            descriptor["enrollment_id"] == identity(s, "enrollment/" + key)
            and descriptor["principal_id"] == identity(s, "principal/" + key)
            and binding["binding_id"] == identity(s, "binding/" + key),
            "cccc_operator_conflict",
        )
    profile = chat._profile_dir(s, namespace) / "operator.json"
    chat_keys.verify_profile(profile, descriptor, *chat._operator_route(s))
    return _Operator(
        profile.parent, binding, descriptor["enrollment_id"], pin["service_id"]
    )


def _worker(s: Session, actor: str, binding: Json) -> tuple[str, str]:
    descriptor = chat._public(s, "grant/" + actor)
    scope = descriptor["binding"]
    require(
        scope.get("actor_id") == scope.get("agent_id") == actor
        and descriptor["client_type"] == "managed"
        and all(scope[k] == binding[k] for k in ("group_id", "group_generation"))
        and all(descriptor[k] == v for k, v in chat_admin.pin(s).items()),
        "cccc_worker_conflict",
    )
    return str(scope["actor_generation"]), str(descriptor["enrollment_id"])


def announce(
    s: Session, namespace: str, recipients: list[str], operation_id: str, text: str
) -> str:
    """Record a send intent, submit at most once, and reconcile under its original authority.

    Parameters
    ----------
    s
        Locked delivery session.
    namespace
        Group namespace.
    recipients
        Explicit list of recipient agent IDs.
    operation_id
        Stable idempotency key for this announcement.
    text
        Rendered notice body.

    Returns
    -------
    str
        Native event identifier.
    """
    op = _operator(s, namespace)
    clients = {a: _worker(s, a, op.binding) for a in recipients}
    audience = {a: c[0] for a, c in clients.items()}
    require(
        re.fullmatch(r"[A-Za-z0-9_:.~-]{1,128}", operation_id)
        and 0 < len(audience) <= 100,
        "invalid_operator_request",
    )
    recorded = {
        "binding": op.binding,
        "audience": audience,
        "enrollment_ids": {a: c[1] for a, c in clients.items()},
        "operator_enrollment_id": op.enrollment_id,
        "service_id": op.service_id,
        "operation_id": operation_id,
        "text": text,
        "revision": s.request.revision,
    }
    s.step = "operator/send"
    row = s.db.execute(
        "SELECT namespace,request FROM chat_sends WHERE operation=?", (operation_id,)
    ).fetchone()
    reply = None
    if row:
        require(
            row[0] == namespace and json.loads(row[1]) == recorded,
            "cccc_operation_conflict",
        )
    else:
        s.db.execute(
            "INSERT INTO chat_sends VALUES(?,?,?)",
            (operation_id, namespace, json.dumps(recorded)),
        )
        s.wrote = True
        targets = [value for who in recipients for value in ("--to", who)]
        reply = op.call(
            "send",
            "--operation-id",
            operation_id,
            *targets,
            "--text-file",
            "-",
            body=text,
        )
    message = op.outgoing(recorded, None, reply)
    require(message, "operator_send_unconfirmed")
    assert message is not None
    return str(message["id"])


def history(
    s: Session,
    namespace: str,
    workers: set[str],
    recipient: str | None,
    cursor: str | None,
    operation_id: str | None = None,
) -> Json:
    """Collect addressed operator messages and matching generation-specific delivery proof.

    Parameters
    ----------
    s
        Operator session.
    namespace
        Group namespace.
    workers
        Scoped active worker roster.
    recipient
        Optional recipient ID filter.
    cursor
        Optional inbox pagination cursor.
    operation_id
        Optional run-journal send key.

    Returns
    -------
    dict of str to Any
        Messages list and ``next_cursor``.
    """
    op = _operator(s, namespace)
    messages: list[Json] = []
    if not cursor and (operation_id or recipient):
        query = "SELECT request FROM chat_sends WHERE namespace=?"
        values = [namespace]
        if operation_id:
            query += " AND operation=?"
            values.append(operation_id)
        records = s.db.execute(query, values).fetchall()
        for row in records:
            claim = json.loads(row[0])
            if recipient and recipient not in claim["audience"]:
                continue
            message = op.outgoing(claim, recipient)
            if message:
                messages.append(message)
    s.step = "operator/inbox"
    if recipient or operation_id:
        if not messages:
            op.call("members")
        return {"messages": messages, "next_cursor": None}
    args = ["--cursor", cursor] if cursor else []
    page = op.call("inbox", "--limit", "50", *args)
    for preview in page["messages"]:
        sender = preview["sender"]
        if sender not in workers:
            continue
        generation, enrollment = _worker(s, sender, op.binding)
        item = op.message(
            preview, {OPERATOR: op.binding["actor_generation"]}, OPERATOR, incoming=True
        )
        if item:
            item.update(
                sender_generation=generation, enrollment_ids={sender: enrollment}
            )
            messages.append(item)
    return {"messages": messages, "next_cursor": page.get("next_cursor")}
