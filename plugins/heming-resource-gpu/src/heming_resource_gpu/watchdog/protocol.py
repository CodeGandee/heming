"""Unix peer authentication and bounded request framing."""

from __future__ import annotations

import array
import json
import os
import socket
import socketserver
import struct
from collections.abc import Callable
from contextlib import ExitStack

from .client import MAX_MESSAGE, VERSION
from .ledger import JsonObject, WatchdogError, canonical

Dispatch = Callable[[int, str, JsonObject, tuple[int, ...]], JsonObject]
_CREDENTIALS = struct.Struct("3i")
_FD_BYTES = array.array("i").itemsize


class Server(socketserver.ThreadingUnixStreamServer):
    """Serve one versioned JSON request per authenticated local connection.

    Parameters
    ----------
    address
        Filesystem or abstract Unix address to bind.
    dispatch
        Operation implementation receiving the UID and any passed descriptors.
    """

    daemon_threads = True
    request_queue_size = 32

    def __init__(self, address: str, dispatch: Dispatch) -> None:
        self.dispatch = dispatch
        super().__init__(address, _Handler)


class _Handler(socketserver.BaseRequestHandler):
    server: Server
    request: socket.socket

    def handle(self) -> None:
        self.request.settimeout(5)
        try:
            with ExitStack() as resources:
                result = self._dispatch(resources)
            reply = {"ok": True, "result": result}
        except WatchdogError as exc:
            reply = {"ok": False, "error": {"code": exc.code, "message": str(exc)}}
        except (OSError, KeyError, TypeError, ValueError):
            reply = {
                "ok": False,
                "error": {
                    "code": "invalid",
                    "message": "Invalid or incomplete request",
                },
            }
        try:
            self.request.sendall(
                canonical({"version": VERSION, **reply}).encode() + b"\n"
            )
        except OSError:
            pass

    def _dispatch(self, resources: ExitStack) -> JsonObject:
        _, uid, _ = _CREDENTIALS.unpack(
            self.request.getsockopt(
                socket.SOL_SOCKET,
                socket.SO_PEERCRED,
                _CREDENTIALS.size,
            )
        )
        data, messages, flags, _ = self.request.recvmsg(
            MAX_MESSAGE + 1, socket.CMSG_SPACE(3 * _FD_BYTES), socket.MSG_CMSG_CLOEXEC
        )
        descriptors = array.array("i")
        for level, kind, payload in messages:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                descriptors.frombytes(
                    payload[: len(payload) - len(payload) % _FD_BYTES]
                )
        for fd in descriptors:
            resources.callback(os.close, fd)
        if flags & socket.MSG_CTRUNC:
            raise WatchdogError("invalid", "Too many descriptors")
        while not data.endswith(b"\n") and len(data) <= MAX_MESSAGE:
            more = self.request.recv(min(8192, MAX_MESSAGE + 1 - len(data)))
            if not more:
                break
            data += more
        if len(data) > MAX_MESSAGE or not data.endswith(b"\n"):
            raise WatchdogError("invalid", "Malformed request frame")
        message = json.loads(data)
        if (
            not isinstance(message, dict)
            or type(message.get("version")) is not int
            or message["version"] != VERSION
        ):
            raise WatchdogError("version", "Unsupported watchdog protocol")
        if not isinstance(message.get("operation"), str) or not isinstance(
            message.get("params"), dict
        ):
            raise WatchdogError("invalid", "Malformed request")
        return self.server.dispatch(
            uid, message["operation"], message["params"], tuple(descriptors)
        )
