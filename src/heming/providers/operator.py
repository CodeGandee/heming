"""Restricted support-side delivery, observation, and withdrawal of run operator access."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from heming.support import OPERATOR, Digest, Identifier, Resource

from . import chat, chat_delivery, mail
from .session import Blocked, Json, Missing, Session, require


class _Route(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    run_id: Identifier
    revision: Digest
    channel: Literal["cccc", "stalwart"]
    namespace: str = Field(min_length=1)


class _Send(_Route):
    recipients: list[Identifier] = Field(min_length=1)
    text: str = Field(min_length=1)
    operation_id: str = Field(min_length=1)
    notice_id: str = Field(min_length=1)
    ack: bool = False


class _Inbox(_Route):
    operation_id: str | None = Field(default=None, min_length=1)
    recipient: Identifier | None = None
    cursor: str | None = Field(default=None, min_length=1)


def dispatch(s: Session, payload: str | None) -> Json:
    """Resolve a single private, pre-enrolled binding for an authorized request.

    Parameters
    ----------
    s
        Locked support session.
    payload
        Run-service JSON request body. No credentials are accepted.

    Returns
    -------
    dict of str to Any
        Native submission identifier or a bounded page of matching observations.
    """
    require(s.command in {"send", "inbox"}, "operator_action")
    try:
        action = (_Send if s.command == "send" else _Inbox).model_validate_json(
            payload or ""
        )
    except ValidationError:
        raise Blocked("invalid_operator_request") from None
    require(
        action.run_id == s.request.run_id and action.revision == s.request.revision,
        "operator_run_identity",
    )
    namespace = action.namespace
    s.service = action.channel
    require(s.service in s.services, "operator_scope")
    workers = {
        route.agent_id
        for route in s.request.operator_routes
        if (route.channel, route.namespace) == (s.service, namespace)
    }
    require(workers, "operator_scope")
    active = workers - s.withdrawn()
    key = "operator/grant/" + namespace if s.service == "cccc" else "operator/mailbox"
    ready = s.db.execute(
        "SELECT revision,status FROM resources WHERE service=? AND key=?",
        (s.service, key),
    ).fetchone()
    require(ready == (s.request.revision, "ready"), "operator_not_ready")
    adapter = chat_delivery if s.service == "cccc" else mail
    try:
        if isinstance(action, _Send):
            require(
                action.text.strip()
                and len(set(action.recipients)) == len(action.recipients)
                and set(action.recipients) <= active,
                "operator_recipients",
            )
            page = {
                "message_id": adapter.announce(
                    s, namespace, action.recipients, action.operation_id, action.text
                )
            }
        else:
            require(
                action.recipient is None or action.recipient in active,
                "operator_recipient",
            )
            if s.service == "cccc":
                page = chat_delivery.history(
                    s,
                    namespace,
                    workers,
                    action.recipient,
                    action.cursor,
                    action.operation_id,
                )
            else:
                page = mail.history(
                    s, namespace, workers, action.recipient, action.cursor
                )
    except Missing:
        raise Blocked("operator_not_ready") from None
    return {
        "outcome": "ok",
        "run_id": action.run_id,
        "revision": action.revision,
        "channel": action.channel,
        "namespace": namespace,
        **page,
    }


def retire(s: Session) -> None:
    """Revoke journaled operator credentials independently of worker retirement.

    Parameters
    ----------
    s
        Locked closeout session. Include resources left by partial enrollment.
    """
    rows = s.db.execute(
        "SELECT service,key,native,parent FROM resources "
        "WHERE (service='cccc' AND key LIKE 'operator/grant/%') "
        "OR (service='stalwart' AND key='operator/mailbox') ORDER BY service,key"
    ).fetchall()
    if "cccc" in s.services:
        # Staging can precede the first successful doctor or enrollment intent.
        # Withdraw only this registration's unjournaled local operator copies.
        s.service = "cccc"
        recorded = {key for service, key, *_ in rows if service == "cccc"}
        for namespace in s.request.services["cccc"].groups:
            key = "operator/grant/" + namespace
            if key not in recorded:
                chat.revoke_grant(s, key, OPERATOR)
    for service, key, native, parent in rows:
        s.service = service
        require(service in s.services, "missing_operator_provider")
        if s.existing:
            if service == "cccc":
                chat.revoke_grant(s, key, OPERATOR)
            else:
                s.detach(key)
            continue
        if service == "cccc":
            chat.revoke_grant(s, key, OPERATOR)
        else:
            mail.revoke_operator(s)
        s.receipt.resources.append(
            Resource(
                service=service,
                key=key,
                native_id=native,
                parent=parent,
                owner="run",
                endpoint=s.request.services[service].endpoint,
                state="retired",
            )
        )
