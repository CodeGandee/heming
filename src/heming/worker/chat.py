"""Worker chat through the selected managed Houmao session."""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

OPERATOR = "admin-operator"
_SELF = ("houmao-mgr", "--print-json", "agents", "self")


@dataclass(frozen=True)
class ChatRoute:
    """Current manager-approved worker, gateway owner and peer audience.

    Attributes
    ----------
    agent_id
        Authenticated worker identity.
    gateway_incarnation
        Attached runtime gateway incarnation.
    instance
        Fixed managed plugin instance name.
    peers
        Explicitly verified reachable peer participants.
    """

    agent_id: str
    gateway_incarnation: str
    instance: str
    peers: tuple[str, ...] = ()


class UncertainSend(RuntimeError):
    """Keep the original operation reference on ambiguous storage outcomes."""


def _invoke(*args: str, timeout: float, send: bool = False) -> bytes:
    try:
        result = subprocess.run(
            [*_SELF, *args], check=False, capture_output=True, timeout=timeout
        )
    except subprocess.TimeoutExpired as exc:
        if send:
            raise _uncertain((exc.stdout or b"") + (exc.stderr or b"")) from None
        raise RuntimeError("Managed CCCC unavailable") from None
    except (OSError, subprocess.SubprocessError):
        if send:
            raise UncertainSend("CCCC send unconfirmed. Do not resend.") from None
        raise RuntimeError("Managed CCCC unavailable") from None
    if result.returncode:
        if send:
            raise _uncertain(result.stdout + result.stderr)
        raise RuntimeError("Managed CCCC operation unavailable")
    return result.stdout


def _uncertain(raw: bytes) -> UncertainSend:
    match = re.search(rb'"operation_id"\s*:\s*"([A-Za-z0-9_.:-]{1,128})"', raw)
    suffix = (
        f" Reconcile operation {match[1].decode()} under this identity."
        if match
        else ""
    )
    return UncertainSend("CCCC send unconfirmed. Do not resend." + suffix)


def _verify(route: ChatRoute, path: str, timeout: float) -> None:
    if (
        not os.environ.get("HOUMAO_GLOBAL_REGISTRY_DIR")
        or not route.instance
        or not route.gateway_incarnation
    ):
        raise ValueError("Missing run-scoped CCCC session")
    target = None
    continuation: list[str] = []
    for _ in range(8):
        page = json.loads(
            _invoke("capabilities", "--limit", "100", *continuation, timeout=timeout)
        )
        target = target or page["target"]
        owner = target["owner"]
        if (
            page.get("gateway_mode") != "managed"
            or target != page["target"]
            or not target.get("incarnation")
            or owner.get("agent_id") != route.agent_id
            or target.get("incarnation") != route.gateway_incarnation
        ):
            raise ValueError("Foreign or stale managed CCCC owner")
        for row in page["operations"]:
            if (
                row.get("path") == f"/v1/plugins/{route.instance}/chat/{path}"
                and row.get("instance") == route.instance
                and row.get("binding_id")
                and row.get("readiness") == "ready"
            ):
                return
        if not page.get("next_cursor"):
            break
        continuation = ["--cursor", page["next_cursor"]]
    raise ValueError("Managed CCCC instance unavailable")


def exchange(
    route: ChatRoute,
    operation: Literal["read", "send"],
    recipients: Sequence[str] = (),
    text: str = "",
    *,
    limit: int = 50,
    handle: str | None = None,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    """Read previews, retrieve a complete body or send one managed message.

    Parameters
    ----------
    route
        Current verified worker binding.
    operation
        Requested action (``"read"`` or ``"send"``).
    recipients
        Explicit peers, ``["all"]`` for peer broadcast, or ``[OPERATOR]``.
    text
        Nonempty message body when ``operation == "send"``.
    limit
        History page size when reading without ``handle``.
    handle
        Opaque message reference from this same managed instance.
    timeout_seconds
        Per-command timeout. Mutations are never replayed.

    Returns
    -------
    dict[str, Any]
        Structured JSON result from the managed Houmao chat plugin.
    """
    command = ["chat", "--instance", route.instance]
    if operation == "read":
        if handle is not None:
            if not handle.strip() or handle.startswith("-"):
                raise ValueError("Invalid CCCC handle")
            _verify(route, "messages/{handle}/body", timeout_seconds)
            body = _invoke(*command, "get-body", handle, timeout=timeout_seconds)
            data = json.loads(body)
            if (
                not isinstance(data, dict)
                or data.get("handle") != handle
                or not isinstance(data.get("body"), str)
            ):
                raise ValueError("Missing complete CCCC body")
            return data
        if not 1 <= limit <= 100:
            raise ValueError("Invalid CCCC history limit")
        _verify(route, "history", timeout_seconds)
        history = json.loads(
            _invoke(*command, "history", "--limit", str(limit), timeout=timeout_seconds)
        )
        if not isinstance(history, dict) or not isinstance(
            history.get("messages"), list
        ):
            raise ValueError("Missing CCCC history")
        return {**history, "previews": True}
    if operation != "send":
        raise ValueError("Unsupported CCCC operation")
    peers = set(route.peers)
    targets = [peer.strip() for peer in recipients]
    if targets == ["all"]:
        targets = sorted(peers)
    if (
        not text.strip()
        or not targets
        or len(targets) != len(set(targets))
        or any(
            not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", p)
            or p.casefold() in {"all", OPERATOR, route.agent_id.casefold()}
            for p in peers
        )
        or (targets != [OPERATOR] and not set(targets) <= peers)
    ):
        raise ValueError(
            "Send requires current peer IDs or all, or the authorized operator"
        )
    _verify(route, "messages", timeout_seconds)
    raw = _invoke(
        *command,
        "send",
        *(arg for peer in targets for arg in ("--to", peer)),
        "--text",
        text,
        timeout=timeout_seconds,
        send=True,
    )
    try:
        result = json.loads(raw)
    except ValueError:
        raise _uncertain(raw) from None
    if (
        not isinstance(result, dict)
        or result.get("status") != "stored"
        or not result.get("operation_id")
        or not result.get("handle")
    ):
        raise _uncertain(raw)
    return result
