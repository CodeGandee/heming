"""Endpoint-bound HTTP over Unix domain sockets for physical resource requests."""

from __future__ import annotations

import json
import logging
import os
import signal
import socket
import socketserver
import struct
import subprocess
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

from heming.mgr.state import StateError

from ..models import HostGpuOverride
from .authority import Authority
from .contracts import (
    PoolReceipt,
    PoolRequest,
    Receipt,
    Request,
    fingerprint,
    parse_contract,
    read_object,
)


class _Endpoint(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    authority: Authority
    registration: str | None


class _Handler(BaseHTTPRequestHandler):
    server: _Endpoint
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        """Bound incomplete request reads, including during service shutdown."""
        self.request.settimeout(5)
        super().setup()

    def log_message(self, format: str, *args: object) -> None:
        """Avoid logging client-controlled fields."""

    def do_POST(self) -> None:
        """Authenticate every request and close after one reply."""
        self.close_connection = True
        status = 200
        try:
            if self.path not in {"/v1/request", "/v1/pool"} or self.headers.get(
                "Transfer-Encoding"
            ):
                raise PermissionError
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 4 * 1024**2:
                raise ValueError
            pid, uid, _ = struct.unpack(
                "3i",
                self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
            )
            payload = self.rfile.read(size)
            reply: dict[str, Any]
            if self.path == "/v1/pool":
                if self.server.registration is not None or uid != os.geteuid():
                    raise PermissionError
                pool = parse_contract(PoolRequest, read_object(payload))
                digest = fingerprint(pool.model_dump())
                reply = PoolReceipt(
                    version="v1",
                    request_id=pool.request_id,
                    request_digest=digest,
                    result=self.server.authority.pool_admin(pool),
                ).model_dump()
            else:
                req = parse_contract(Request, read_object(payload))
                data = self.server.authority.handle(
                    req, self.server.registration, pid, uid
                )
                reply = Receipt(
                    version="v1",
                    registration=req.registration,
                    generation=req.generation,
                    request_id=req.request_id,
                    result=data,
                ).model_dump()
        except PermissionError:
            status, reply = 403, {"error": "access_denied"}
        except StateError as exc:
            status, reply = exc.status_code, {"error": exc.error_code}
        except HostGpuOverride as exc:
            # Contains only a policy key from a fixed allowlist and static guidance.
            status, reply = 409, {"error": str(exc)}
        except (KeyError, ValueError, TypeError):
            status, reply = 409, {"error": "invalid_or_conflicting_request"}
        except Exception:  # noqa: BLE001 - never expose provider or storage diagnostics
            status, reply = 503, {"error": "host_unavailable"}
        body = json.dumps(reply, allow_nan=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class HostServer:
    """Serve one private administrative endpoint and one socket per registration."""

    def __init__(self, authority: Authority) -> None:
        self.authority = authority
        self.endpoints: dict[Path, _Endpoint] = {}
        self.admin = authority.sockets / "admin.sock"
        self.stop = threading.Event()

    def _bind(self, path: Path, name: str | None, uid: int) -> None:
        if path in self.endpoints:
            return
        path.parent.mkdir(mode=0o711, exist_ok=True)
        if (
            path.parent.is_symlink()
            or path.parent.stat().st_uid != os.getuid()
            or path.parent.stat().st_mode & 0o022
        ):
            raise PermissionError
        if name and uid != os.geteuid():
            # A restrictive service umask must not remove traversal for the
            # trusted service account. The parent is mounted read-only.
            if os.geteuid() == 0:
                path.parent.chmod(0o711)
            else:
                subprocess.run(
                    ["setfacl", "-m", f"u:{uid}:--x", str(path.parent)],
                    check=True,
                    timeout=5,
                )
        if path.is_socket():
            path.unlink()
        server = _Endpoint(str(path), _Handler)
        server.authority = self.authority
        server.registration = name
        path.chmod(0o600)
        if os.getuid() == 0 or uid == os.getuid():
            os.chown(path, uid, -1)
        else:
            subprocess.run(
                ["setfacl", "-m", f"u:{uid}:rw", str(path)], check=True, timeout=5
            )
        self.endpoints[path] = server
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()

    def _register(self, name: str, uid: int) -> None:
        if name.startswith("probe-"):
            # The only peer is the local operator on the administrative
            # socket. No container or service endpoint exists for this scope.
            return
        self._bind(self.authority.socket_dir(name) / "host.sock", name, uid)

    def start(self) -> None:
        """Recreate sockets in durable host-owned directory bindings."""
        self.authority.on_register = self._register
        for name, r in self.authority.records().items():
            self._register(name, r["registration"]["service_uid"])
        self._bind(self.admin, None, os.geteuid())
        self.authority.workarounds.start()

    def close(self) -> None:
        """Drain request handlers and close the exclusive host ledger."""
        self.stop.set()
        with self.authority.lock:
            self.authority.draining = True
            for pool in self.authority.pools.values():
                pool.interrupt()
        for path, server in list(self.endpoints.items()):
            server.shutdown()
            server.server_close()
            path.unlink(missing_ok=True)
        self.authority.close()

    def serve(self) -> None:
        """Run until operator shutdown while each pool monitors its own jobs."""
        logging.basicConfig()
        logging.getLogger("heming_resource_gpu.host.authority").setLevel(logging.INFO)
        logging.getLogger("heming_resource_gpu.host.scheduler").setLevel(logging.INFO)
        signal.signal(signal.SIGTERM, lambda *_: self.stop.set())
        try:
            self.start()
            self.stop.wait()
        finally:
            self.close()
