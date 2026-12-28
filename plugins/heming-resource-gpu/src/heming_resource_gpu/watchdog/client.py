"""Versioned host watchdog protocol over a local Unix stream socket."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

VERSION = 1
MAX_MESSAGE = 256 * 1024


class ClientError(RuntimeError):
    """Report an operation rejected by the host watchdog."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def request(
    socket_path: Path | str,
    operation: str,
    params: dict[str, object] | None = None,
    *,
    fds: tuple[int, ...] = (),
) -> dict[str, Any]:
    """Send a request through the local watchdog socket.

    Parameters
    ----------
    socket_path
        Local filesystem or private abstract socket address.
    operation
        Versioned protocol operation.
    params
        Operation-specific JSON object.
    fds
        Local descriptors to transfer with the request. The caller retains
        ownership of the originals.

    Returns
    -------
    dict
        The operation's JSON result.

    Raises
    ------
    ClientError
        The service rejected the operation or returned an unsupported reply.
    """
    encoded = (
        json.dumps(
            {"version": VERSION, "operation": operation, "params": params or {}},
            allow_nan=False,
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )
    if len(encoded) > MAX_MESSAGE:
        raise ClientError("invalid", "Watchdog request is too large")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(20)
        connection.connect(str(socket_path))
        sent = socket.send_fds(connection, [encoded], fds) if fds else 0
        connection.sendall(encoded[sent:])
        with connection.makefile("rb") as reader:
            reply = json.loads(reader.readline(MAX_MESSAGE + 1))
    if not isinstance(reply, dict) or reply.get("version") != VERSION:
        raise ClientError("version", "Unsupported watchdog protocol")
    if not reply.get("ok"):
        error = reply["error"]
        raise ClientError(error["code"], error["message"])
    result = reply["result"]
    if not isinstance(result, dict):
        raise ClientError("protocol", "Unexpected watchdog reply")
    return result
