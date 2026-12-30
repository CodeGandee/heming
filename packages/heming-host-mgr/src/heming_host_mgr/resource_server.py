"""Private, role-scoped Unix endpoints for managed host resources."""

from __future__ import annotations

import json
import os
import re
import signal
import socket
import socketserver
import struct
import subprocess
import threading
from contextlib import ExitStack
from pathlib import Path
from typing import Protocol

from heming.host_resources import Document, HostProvider, fingerprint
from heming.mgr.proc import LinuxProcReader
from heming.mgr.sockets import operator_acl

from .resource_ledger import ResourceLedger
from .resource_plans import socket_dir


class Runtime(Protocol):
    """Obtain a runtime identity and check Linux peer membership."""

    def observe(self, container_id: str) -> Document:
        """Verify the current container and return stable evidence."""
        ...

    def member(self, identity: Document, pid: int, uid: int) -> bool:
        """Check the kernel peer against the original container instance."""
        ...


class DockerRuntime:
    """Pin the Docker container ID, init process and kernel cgroup."""

    def __init__(self) -> None:
        self.proc = LinuxProcReader()

    def observe(self, container_id: str) -> Document:
        """Check full identity and private PID membership on attachment."""
        data = json.loads(
            subprocess.run(
                ["docker", "inspect", "--type", "container", container_id],
                timeout=5,
                check=True,
                capture_output=True,
            ).stdout
        )[0]
        pid = data["State"]["Pid"]
        init = self.proc.read_process(pid)
        group = Path(f"/proc/{pid}/cgroup").read_text().strip()
        if (
            data["Id"] != container_id
            or not data["State"]["Running"]
            or data["HostConfig"]["PidMode"]
            or not init
            or init.nspids != (pid, 1)
            or not re.search(
                r"/(?:docker-)?" + container_id + r"(?:\.scope)?(?:/|$)", group
            )
            or init.uid is None
            or self.proc.read_process(pid) != init
            or self.proc.boot_id() == "unknown-boot"
        ):
            raise PermissionError
        return {
            "init": pid,
            "devices": data["HostConfig"].get("DeviceRequests") or [],
            "init_uid": init.uid,
            "start": init.start_ticks,
            "group": group.strip(),
            "labels": [
                data["Config"]["Labels"]["heming." + key]
                for key in ("registration", "role", "generation")
            ],
            "started_at": data["State"]["StartedAt"],
            "boot": self.proc.boot_id(),
        }

    def member(self, identity: Document, pid: int, uid: int) -> bool:
        """Reject changed boot, init identity, PID namespace depth, cgroup or UID."""
        try:
            init = self.proc.read_process(identity["init"])
            peer = self.proc.read_process(pid)
            return bool(
                init
                and peer
                and self.proc.boot_id() == identity["boot"]
                and init.start_ticks == identity["start"]
                and peer.uid == uid
                and len(peer.nspids) == 2
                and peer.nspids[0] == pid
                and (
                    not init.pid_namespace
                    or not peer.pid_namespace
                    or init.pid_namespace == peer.pid_namespace
                )
                and Path(f"/proc/{pid}/cgroup").read_text().strip()
                == identity["group"]
                == Path(f"/proc/{init.pid}/cgroup").read_text().strip()
                and self.proc.read_process(pid) == peer
                and self.proc.read_process(init.pid) == init
            )
        except OSError:
            return False


class _Endpoint(socketserver.ThreadingUnixStreamServer):
    service: ResourceServer
    scope: str | None


class _Request(socketserver.StreamRequestHandler):
    server: _Endpoint
    timeout = 5.0

    def handle(self) -> None:
        """Read exactly one bounded request on an authenticated connection."""
        try:
            pid, uid, _ = struct.unpack(
                "3i",
                self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
            )
            wire = self.rfile.readline(64 * 1024)
            data = json.loads(wire)
            if (
                not wire.endswith(b"\n")
                or set(data) != {"version", "operation", "params"}
                or data["version"] != 1
                or not isinstance(data["params"], dict)
                or not isinstance(data["operation"], str)
            ):
                raise ValueError
            digest = fingerprint(data)
            result = self.server.service.dispatch(
                self.server.scope, pid, uid, data["operation"], data["params"]
            )
            response: Document = {"fingerprint": digest, "result": result}
        except PermissionError:
            response = {"error": "denied"}
        except KeyError:
            response = {"error": "not_found"}
        except (TypeError, ValueError):
            response = {"error": "conflict"}
        except Exception:  # noqa: BLE001 - bound errors at untrusted socket
            response = {"error": "unavailable"}
        try:
            self.wfile.write(json.dumps(response, allow_nan=False).encode() + b"\n")
        except OSError:
            # The ledger has already committed. A retry uses the same request ID.
            pass


class ResourceServer:
    """Serve one host ledger with a separate socket directory per role.

    Parameters
    ----------
    root
        Persistent operator-only directory containing the SQL ledger.
    runtime
        Optional platform adapter used to validate container membership.
    """

    def __init__(
        self,
        root: Path,
        *,
        runtime: Runtime | None = None,
        provider: HostProvider | None = None,
    ) -> None:
        self.runtime = runtime or DockerRuntime()
        self.admin = root / "admin.sock"
        self.provider = provider
        self.ledger = ResourceLedger(root, self.runtime.observe, provider)
        self.lock = threading.RLock()
        self.endpoints: dict[Path, _Endpoint] = {}
        self.stop = threading.Event()

    def _bind(self, path: Path, scope: str | None, uid: int) -> None:
        if path not in self.endpoints:
            if path.is_socket():
                path.unlink()
            endpoint = _Endpoint(str(path), _Request)
            endpoint.scope = scope
            endpoint.service = self
            self.endpoints[path] = endpoint
            threading.Thread(
                target=endpoint.serve_forever, args=(0.05,), daemon=True
            ).start()
        if scope and uid != os.geteuid():
            os.setxattr(
                path.parent, "system.posix_acl_access", operator_acl(7, {uid: 1})
            )
            os.setxattr(path, "system.posix_acl_access", operator_acl(6, {uid: 6}))
        else:
            path.chmod(0o600)

    def _publish(self, row: Document) -> None:
        folder = socket_dir(self.admin, row["registration"], row["role"])
        folder.mkdir(mode=0o700, exist_ok=True)
        if folder.resolve() != folder or folder.stat().st_uid != os.geteuid():
            raise PermissionError
        if row["active"]:
            self._bind(
                folder / "host.sock",
                fingerprint([row["registration"], row["role"]]),
                row["service_uid"],
            )
        elif folder / "host.sock" in self.endpoints:
            (folder / "host.sock").chmod(0o600)

    def dispatch(
        self, scope: str | None, pid: int, uid: int, operation: str, params: Document
    ) -> Document:
        """Serialize authorization, mutation and confirmation with generation changes."""
        with ExitStack() as deferred, self.lock:
            if self.stop.is_set():
                raise PermissionError
            self.ledger.sweep(set())
            if scope is None:
                if uid != os.geteuid():
                    raise PermissionError
                result = self.ledger.admin(operation, params)
                if operation == "retire" and result["retired"]:
                    path = (
                        socket_dir(self.admin, result["registration"], result["role"])
                        / "host.sock"
                    )
                    endpoint = self.endpoints.pop(path, None)
                    if endpoint:
                        endpoint.shutdown()
                        # A connected consumer can still be awaiting the dispatch
                        # lock. Join its handler only after leaving the lock.
                        deferred.callback(endpoint.server_close)
                    if path.is_socket():
                        path.unlink()
                elif operation in ("register", "attach", "revoke"):
                    self._publish(result)
                return result

            def authenticate(binding: Document) -> None:
                if uid != binding["service_uid"] or not self.runtime.member(
                    binding["identity"], pid, uid
                ):
                    raise PermissionError

            return self.ledger.consumer(scope, operation, params, authenticate)

    def _monitor(self) -> None:
        while not self.stop.wait(0.5):
            with self.lock:
                if self.stop.is_set():
                    return
                try:
                    lost = {
                        key
                        for key, row in self.ledger.store.documents("bindings").items()
                        if row["active"]
                        and not self.runtime.member(
                            row["identity"],
                            row["identity"]["init"],
                            row["identity"]["init_uid"],
                        )
                    }
                    self.ledger.sweep(lost)
                except Exception:  # noqa: BLE001 - stop on any uncertain ledger state
                    self.stop.set()

    def start(self) -> None:
        """Restore active role listeners before opening administration."""
        if self.provider:
            self.provider.start()
        with self.lock:
            for row in self.ledger.store.documents("bindings").values():
                if not row["retired"]:
                    self._publish(row)
            self._bind(self.admin, None, os.geteuid())
            threading.Thread(target=self._monitor, daemon=True).start()

    def close(self) -> None:
        """Drain RPCs and close the ledger independently of registered consumers."""
        self.stop.set()
        with self.lock:
            endpoints = list(self.endpoints.items())
        for path, endpoint in endpoints:
            endpoint.shutdown()
            endpoint.server_close()
            path.unlink(missing_ok=True)
        self.ledger.close()
        if self.provider:
            self.provider.close()

    def serve(self) -> None:
        """Run until an operator stops the process."""
        signal.signal(signal.SIGTERM, lambda *_: self.stop.set())
        try:
            self.start()
            self.stop.wait()
        finally:
            self.close()
