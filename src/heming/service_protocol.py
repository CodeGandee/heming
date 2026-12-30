"""Scoped local transport for independent task services."""

from __future__ import annotations

import json
import os
import socket
import socketserver
import ssl
import stat
import struct
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import Field, model_validator

from .plugins.tasks import Name, _Contract

type Row = dict[str, Any]


class ServicePolicy(_Contract):
    """Operator limits applied independently from an organization's run policy."""

    window_seconds: int = Field(gt=0, le=31536000)
    execution_seconds: int = Field(gt=0, le=604800)
    freshness_seconds: int = Field(default=30, gt=0, le=300)
    drain_seconds: int = Field(default=600, gt=0, le=604800)
    retain_seconds: int = Field(default=86400, gt=0, le=315360000)
    multiple_organizations: bool = False


class Enrollment(_Contract):
    """Operator-issued authority for one participant and its permitted actions."""

    id: Name
    kind: Literal["human", "organization"]
    subject: Name
    uid: int = Field(gt=0)
    expires: float = Field(gt=0, allow_inf_nan=False)
    grants: dict[Name, dict[Name, list[Name]]]
    allowance: int | None = Field(default=None, gt=0)
    revision: Name | None = None
    roster: Name | None = None
    generation: int = Field(default=1, gt=0)

    @model_validator(mode="after")
    def check(self) -> Self:
        if self.kind == "human":
            if (
                self.revision
                or self.roster
                or any(set(x) != {self.subject} for x in self.grants.values())
            ):
                raise ValueError("invalid human identity")
        elif not self.revision or not self.roster:
            raise ValueError("missing roster")
        if not self.grants or any(
            not m
            or any(
                not targets or len(set(targets)) != len(targets)
                for targets in m.values()
            )
            for m in self.grants.values()
        ):
            raise ValueError("empty or duplicate target")
        return self


MAX_MESSAGE = 131072


def _packet(data: Row) -> bytes:
    body = json.dumps(data, allow_nan=False, separators=(",", ":")).encode()
    if not 0 < len(body) <= MAX_MESSAGE:
        raise ValueError("invalid packet size")
    return struct.pack("!I", len(body)) + body


def _receive(conn: socket.socket) -> Row:
    with conn.makefile("rb") as stream:
        (size,) = struct.unpack("!I", stream.read(4))
        if not 0 < size <= MAX_MESSAGE:
            raise ValueError("invalid packet size")
        raw = stream.read(size)
        if len(raw) != size:
            raise ValueError("incomplete packet")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise TypeError("missing response")
        return data


def call(client: Row, action: str, **payload: Any) -> Row:
    """Connect to the pinned service before sending a scoped request."""
    path = Path(client["socket"])
    if not path.is_absolute() or path.resolve() != path or not path.is_socket():
        raise ConnectionError("unavailable service")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.load_verify_locations(cadata=client["ca"])
    request = {
        "version": 1,
        "scope": client["scope"],
        "token": client["token"],
        "action": action,
        "payload": payload,
    }
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(str(path))
        with tls.wrap_socket(sock, server_hostname="heming-service") as conn:
            conn.sendall(_packet(request))
            reply = _receive(conn)
    if reply.get("error") == "unavailable":
        raise ConnectionError("uncertain service response")
    if reply.get("scope") != client["scope"] or "result" not in reply:
        raise PermissionError("service denied request")
    return dict(reply["result"])


def client_file(path: Path, *, reader: int | None = None) -> Row:
    """Load a protected operator-issued client file without path substitution."""
    info = path.stat()
    if (
        path.resolve() != path
        or info.st_nlink != 1
        or not stat.S_ISREG(info.st_mode)
        or info.st_mode & 0o007
        or (info.st_mode & 0o070 and not _scoped_acl(path, reader))
    ):
        raise PermissionError("unsafe participant credential")
    return dict(json.loads(path.read_bytes()))


def _scoped_acl(path: Path, reader: int | None) -> bool:
    from .mgr.sockets import operator_acl

    return os.getxattr(path, "system.posix_acl_access") == operator_acl(
        6, {reader if reader is not None else os.geteuid(): 4}
    )


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 32


@contextmanager
def listen(
    config: Path, control: Path, entry: Path, dispatch: Callable[[bool, int, Row], Row]
) -> Iterator[None]:
    """Serve bounded control and participant requests over separate local sockets."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(config / "server.crt", config / "server.key")
    servers: list[_Server] = []
    limit = threading.BoundedSemaphore(32)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            if not limit.acquire(blocking=False):
                return
            try:
                self.request.settimeout(5)
                _, uid, _ = struct.unpack(
                    "3i",
                    self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
                )
                with tls.wrap_socket(self.request, server_side=True) as conn:
                    try:
                        req = _receive(conn)
                        result = dispatch(self.server is servers[0], uid, req)
                        body = _packet({"scope": req["scope"], "result": result})
                    except (PermissionError, ValueError, KeyError, TypeError):
                        body = _packet({"denied": True})
                    except Exception:  # noqa: BLE001 - never return private task diagnostics
                        body = _packet({"error": "unavailable"})
                    conn.sendall(body)
            except OSError:
                pass
            finally:
                limit.release()

    try:
        for path in (control, entry):
            if path.is_socket() and not path.is_symlink():
                path.unlink()
            server = _Server(str(path), Handler)
            servers.append(server)
            os.chmod(path, 0o666)
            threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
            ).start()
        yield
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


def _probe() -> None:
    """Ask the selected domain plugin to validate its actual provider routes."""
    from .plugins import ServiceDeclaration, managed_registry

    root = Path("/etc/heming/tasks")
    cfg = json.loads((root / "deployment.json").read_bytes())
    decl = ServiceDeclaration.model_validate(cfg["declaration"])
    registry = managed_registry(decl.contract.extensions)
    hook = getattr(registry.require_task(decl.definition.kind), "probe_providers", None)
    if hook is None or hook(cfg["scope"]["role"], root) is not True:
        raise PermissionError("provider unavailable")
    print(json.dumps({"authorized": True}))


if __name__ == "__main__":
    _probe()
