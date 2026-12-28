"""Private, generation-bound input for the manager's web search service."""

from __future__ import annotations

import json
import os
import socket
from collections.abc import Iterator
from contextlib import contextmanager

from heming.mgr.config import _unique_json_mapping
from heming.mgr.web_policy import WebPolicy
from heming.mgr.web_proxy import HANDOFF_BYTES, PROXY_ENV, PROXY_VALUE_BYTES

from .control import Message, canonical, identifier, peer

FD_ENV = "HEMING_PRIVATE_WEBSEARCH_FD"
_INPUT_BYTES = 128 * 1024


def decode(raw: bytes) -> Message:
    """Decode a private packet without silently overwriting repeated fields."""
    value = json.loads(raw, object_pairs_hook=_unique_json_mapping)
    if not isinstance(value, dict):
        raise TypeError("Invalid message")
    return value


def snapshot(envelope: Message) -> dict[str, str]:
    """Validate one launcher's bounded registration, generation and environment."""
    if (
        not isinstance(envelope, dict)
        or set(envelope) != {"registration", "generation", "environment"}
        or type(envelope["generation"]) is not int
        or envelope["generation"] < 1
        or len(canonical(envelope)) > HANDOFF_BYTES
    ):
        raise ValueError("Invalid web search envelope")
    identifier(envelope["registration"])
    return _environment(envelope["environment"])


def _environment(env: object) -> dict[str, str]:
    if (
        not isinstance(env, dict)
        or not env.keys() <= PROXY_ENV
        or any(
            not isinstance(v, str) or "\0" in v or len(v.encode()) > PROXY_VALUE_BYTES
            for v in env.values()
        )
    ):
        raise ValueError("Invalid web search environment")
    return dict(env)


@contextmanager
def descriptor(environment: dict[str, str], private: Message) -> Iterator[int]:
    """Pass a read-only anonymous socket with its writer closed before spawn."""
    wire = canonical({"environment": environment, "private": private}).encode()
    if len(wire) > _INPUT_BYTES:
        raise ValueError("Private web search input too large")
    reader, writer = socket.socketpair()
    with reader:
        with writer:
            reader.shutdown(socket.SHUT_WR)
            writer.setblocking(False)
            writer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, len(wire) + 65536)
            writer.sendall(wire)
        yield reader.fileno()


def _receive(fd: int) -> Message:
    try:
        reader = socket.socket(fileno=fd)
    except OSError:
        os.close(fd)
        raise
    with reader:
        if (
            reader.family != socket.AF_UNIX
            or reader.type != socket.SOCK_STREAM
            or peer(reader) != (1, 0)
        ):
            raise PermissionError
        reader.setblocking(False)
        wire = reader.recv(_INPUT_BYTES + 1)
        if len(wire) > _INPUT_BYTES or reader.recv(1):
            raise ValueError
        return decode(wire)


def apply_inputs(policy: WebPolicy) -> None:
    """Consume the manager-only descriptor before opening any child processes."""
    try:
        number = os.environ.pop(FD_ENV, None)
        if not policy.enabled and number is None:
            policy.isolate_environment(environment={}, private={})
            return
        if number is None or not number.isdecimal() or int(number) < 3:
            raise ValueError
        data = _receive(int(number))
        if not policy.enabled or set(data) != {"environment", "private"}:
            raise ValueError
        policy.isolate_environment(
            environment=_environment(data["environment"]), private=data["private"]
        )
    except (ValueError, TypeError, KeyError, OSError, OverflowError, RecursionError):
        raise ValueError("Invalid private web search handoff") from None
