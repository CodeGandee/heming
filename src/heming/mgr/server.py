"""Dual-socket HTTP/1.1-over-Unix-domain-socket daemon for ``heming-run-mgr``."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import http.server
import json
import math
import os
import pwd
import re
import signal
import socket
import socketserver
import struct
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, unquote, urlsplit

from heming.mgr import __version__
from heming.mgr.admin_auth import authenticates, provision_admin, verifier
from heming.mgr.config import ServeConfig
from heming.mgr.guidance import Guidance
from heming.mgr.models import LifecycleState
from heming.mgr.notices import NoticeJournal
from heming.mgr.operations import Operations
from heming.mgr.sockets import (
    RunSocketLayout,
    SocketBinding,
    SocketScope,
    operator_acl,
    prepare_operator_sockets,
    prepare_socket_directories,
    resolve_run_socket_layout,
    utc_now_iso,
    write_run_manifest,
)
from heming.mgr.state import ClaimRequest, RunState, StateError
from heming.mgr.storage import ManagerStore, StorageError
from heming.mgr.web_policy import WebError
from heming.mgr.websearch import WebSearch
from heming.plugins import (
    MgrRoute,
    PluginRegistry,
    ResourceBackendPlugin,
    RouteContext,
    RoutePermissionError,
    dispatch_route,
    get_registry,
    match_route,
)
from heming.plugins.selection import RUN_GROUPS, selected

_MAX_BODY_BYTES = 1024 * 1024
_PEERCRED_STRUCT = struct.Struct("3i")
_UNPRIVILEGED_ROLES = frozenset({"agent", "worker"})


def _claim_key(caller: str, value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{32}", value):
        raise StateError(400, "invalid_claim_id")
    return "lease-" + hashlib.sha256(f"{caller}:{value}".encode()).hexdigest()


def _read_peercred(conn: socket.socket) -> tuple[int | None, int | None, int | None]:
    """Read Linux ``SO_PEERCRED`` ``(pid, uid, gid)`` from an ``AF_UNIX`` socket."""
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None:
        return None, None, None
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, so_peercred, _PEERCRED_STRUCT.size)
        pid, uid, gid = _PEERCRED_STRUCT.unpack(raw)
        return (pid if pid > 0 else None), uid, gid
    except OSError:
        return None, None, None


def _uid_to_username(uid: int | None) -> str:
    if uid is None:
        return "local"
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"uid:{uid}"


def _prepare_socket_file_for_bind(path: Path) -> None:
    """Safely remove a stale Unix socket file while refusing to clobber a live listener."""
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink():
        raise OSError(errno.EINVAL, f"Refusing to bind over symlink: {path}")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.5)
        probe.connect(str(path))
    except OSError as exc:
        if exc.errno in (errno.ECONNREFUSED, errno.ENOENT):
            with contextlib.suppress(FileNotFoundError):
                path.unlink()
            return
        raise
    else:
        raise OSError(
            errno.EADDRINUSE, f"Socket {path} is already served by a live process"
        )
    finally:
        probe.close()


class _UnixHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Threaded HTTP/1.1 server bound to a single ``AF_UNIX`` socket."""

    address_family = socket.AF_UNIX
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 64

    def __init__(
        self,
        binding: SocketBinding,
        service: HemingMgrService,
        *,
        connection_timeout_s: float = 30.0,
    ) -> None:
        self.binding = binding
        self.scope: SocketScope = binding.scope
        self.service = service
        self.connection_timeout_s = connection_timeout_s
        super().__init__(cast(Any, str(binding.host_path)), _HemingMgrRequestHandler)

    def service_actions(self) -> None:
        """Release expired websearch pages even when callers are idle."""
        if self.scope == "agent":
            self.service.websearch.results.expire()

    def server_bind(self) -> None:
        """Bind the ``AF_UNIX`` socket and immediately enforce its octal file mode."""
        _prepare_socket_file_for_bind(self.binding.host_path)
        self.socket.bind(self.server_address)
        settings = self.service.config.host_binding or {}
        if "operator_uid" in settings:
            grants = {settings["operator_uid"]: 6}
            if self.scope == "agent":
                from heming.accounts import worker_uids

                grants.update(dict.fromkeys(worker_uids(settings), 6))
            os.setxattr(
                self.binding.host_path,
                "system.posix_acl_access",
                operator_acl(6, grants),
                follow_symlinks=False,
            )
            return
        if self.scope == "agent" and self.service.config.host_binding:
            gid = self.service.config.host_binding["worker_gid"]
            os.chown(self.binding.host_path.parent, -1, gid)
            os.chown(self.binding.host_path, -1, gid)
        os.chmod(self.binding.host_path, self.binding.mode_int)

    def server_activate(self) -> None:
        """Start listening on the bound Unix socket."""
        self.socket.listen(self.request_queue_size)

    def get_request(self) -> tuple[socket.socket, Any]:
        """Accept a connection and attach an explicit per-connection socket timeout."""
        conn, client_addr = self.socket.accept()
        conn.settimeout(self.connection_timeout_s)
        return conn, client_addr


class _HemingMgrRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP/1.1 JSON request handler enforcing dual-socket auth and plugin route scopes."""

    protocol_version = "HTTP/1.1"
    server: _UnixHTTPServer

    def address_string(self) -> str:
        """Avoid ``IndexError`` from stdlib ``address_string()`` on ``AF_UNIX``."""
        return "unix"

    def parse_request(self) -> bool:
        """Authenticate the private admin socket before dispatch."""
        if not super().parse_request():
            return False
        if self.server.scope == "admin":
            headers = self.headers.get_all("Authorization", [])
            if len(headers) != 1 or not authenticates(
                headers[0], self.server.service.admin_verifier
            ):
                self._send_json(
                    401,
                    {
                        "error": "unauthorized",
                        "detail": "Administrator credential required",
                    },
                )
                return False
        return True

    def log_message(self, format: str, *args: object) -> None:
        """Suppress default stderr HTTP access logs."""
        del format, args

    def _send_json(
        self, status_code: int, payload: dict[str, Any], retry_after: int | None = None
    ) -> None:
        body = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        self.send_response(status_code)
        if retry_after is not None:
            self.send_header("Retry-After", str(retry_after))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def _read_json_body(self, *, strict: bool = False) -> dict[str, Any]:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return {}
        try:
            length = int(length_header)
        except ValueError as exc:
            raise StateError(
                400, "invalid_request", "Invalid Content-Length header"
            ) from exc
        if length < 0 or length > _MAX_BODY_BYTES:
            raise StateError(400, "invalid_request", "Request body exceeds size limit")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            if strict:
                from .config import _unique_json_mapping

                parsed = json.loads(
                    raw.decode("utf-8"), object_pairs_hook=_unique_json_mapping
                )
            else:
                parsed = json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            raise StateError(400, "invalid_request", "Invalid JSON body") from exc
        if not isinstance(parsed, dict):
            raise StateError(
                400, "invalid_request", "JSON request body must be an object"
            )
        return parsed

    def _authenticate(self, path: str, peer_uid: int | None) -> tuple[str, bool]:
        """Authenticate caller and return ``(caller_id, from_admin)``."""
        if self.server.scope == "admin":
            return _uid_to_username(peer_uid), True

        if path == "/v1/health":
            return "anonymous", False

        tokens = self.server.service.config.agent_tokens
        managed = self.server.service.config.host_binding
        if managed is not None and (
            not tokens
            or any(
                len(self.headers.get_all(key, [])) > 1
                for key in (
                    "Authorization",
                    "X-Heming-Run",
                    "X-Heming-Agent",
                    "X-Heming-Registration",
                    "X-Heming-Generation",
                    "X-Heming-Team",
                )
            )
        ):
            raise StateError(401, "unauthorized")
        if not tokens:
            return _uid_to_username(peer_uid), False

        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise StateError(401, "unauthorized", "Missing Authorization: Bearer token")
        provided = auth_header[7:].strip()
        if not provided:
            raise StateError(401, "unauthorized", "Empty bearer token")

        matched_agent: str | None = None
        for agent_id, expected in tokens.items():
            if hmac.compare_digest(provided, expected):
                matched_agent = agent_id
        if matched_agent is None:
            raise StateError(401, "unauthorized", "Invalid bearer token")
        if self.headers.get(
            "X-Heming-Run", self.server.service.state.run_id
        ) != self.server.service.state.run_id or (
            self.headers.get("X-Heming-Agent", matched_agent) != matched_agent
        ):
            raise StateError(
                403,
                "inactive_binding",
                "The worker configuration does not match the authenticated run and member",
            )
        if managed is not None:
            accounts = managed.get("worker_accounts", {})
            if (
                (
                    accounts.get("mode") == "per-agent"
                    and (
                        peer_uid is None
                        or accounts.get("members", {}).get(matched_agent, {}).get("uid")
                        != peer_uid
                    )
                )
                or "X-Heming-Team" in self.headers
                or self.headers.get(
                    "X-Heming-Registration", managed.get("registration")
                )
                != managed.get("registration")
            ):
                raise StateError(403, "inactive_binding")
            active = self.server.service.store.document("guidance", "active")
            if active is not None:
                if active.get("phase") == "retired" or matched_agent not in active.get(
                    "members", {}
                ):
                    raise StateError(403, "inactive_binding")
                if "X-Heming-Generation" in self.headers and self.headers[
                    "X-Heming-Generation"
                ] != str(active["members"][matched_agent].get("generation")):
                    raise StateError(403, "inactive_binding")
        return matched_agent, False

    def _dispatch(self, method: str) -> None:
        service = self.server.service
        try:
            url = urlsplit(self.path)
        except ValueError:
            self._send_json(400, {"error": "invalid_request", "detail": "Invalid URL"})
            return
        segments = [unquote(seg) for seg in url.path.split("/") if seg]
        web = segments[:2] == ["v1", "websearch"]
        acquired = (
            service.web_slots.acquire(blocking=False)
            if web
            else service.acquire_worker_slot()
        )
        if not acquired:
            with contextlib.suppress(OSError):
                self._send_json(
                    503,
                    {"error": "overloaded", "detail": "Too many concurrent requests"},
                )
            return

        is_stop_request = False
        service.enter_handler()
        try:
            path = url.path.rstrip("/") or "/"
            peer_pid, peer_uid, _ = _read_peercred(self.connection)

            if service.is_stopping and path != "/v1/health":
                self._send_json(
                    503, {"error": "service_stopping", "detail": "Service is stopping"}
                )
                return

            caller_id, from_admin = self._authenticate(path, peer_uid)
            if segments[:2] == ["v1", "operations"]:
                if from_admin or not service.config.agent_tokens or url.query:
                    raise StateError(403, "forbidden")
                action = {
                    ("GET", "list"): "list",
                    ("POST", "request"): "request",
                    ("POST", "status"): "status",
                    ("POST", "release"): "release",
                }.get((method, segments[-1]))
                if not action or len(segments) != 3:
                    raise StateError(404, "not_found")
                reply = service.operations.handle(
                    caller_id, action, self._read_json_body(strict=True)
                )
                self._send_json(200, reply)
                return
            if web:
                if not from_admin and not service.config.agent_tokens:
                    raise StateError(403, "forbidden")
                payload = service.websearch.handle(
                    method,
                    segments[2:],
                    url.query,
                    self._read_json_body(strict=True),
                    caller_id,
                    from_admin,
                )
                self._send_json(200, payload)
                return

            # Check plugin-registered MgrRoutePlugin endpoints after core auth.
            routes = service.plugin_routes
            if service.config.host_binding is not None and not from_admin:
                routes = service._registry.for_member(caller_id).mgr_routes()
            matched_plugin = match_route(routes, method, path)
            if matched_plugin is not None:
                route, params = matched_plugin
                route_body = self._read_json_body(strict=route.strict_json)
                managed = service.config.host_binding is not None
                if managed and not from_admin:
                    if method != "GET":
                        raise StateError(403, "operation_required")
                    service.guidance.operation_window(caller_id)
                header_map = {} if managed else {k: v for k, v in self.headers.items()}
                context = RouteContext(
                    method=method,
                    path=path,
                    query=parse_qs(url.query, keep_blank_values=True),
                    params=params,
                    scope=self.server.scope,
                    caller=caller_id,
                    headers=header_map,
                    body=route_body,
                    service=None if managed else service,
                )
                try:
                    response = dispatch_route(route, context)
                except RoutePermissionError as exc:
                    raise StateError(403, "forbidden", str(exc)) from None
                self._send_json(
                    response.status_code,
                    response.payload,
                    retry_after=response.retry_after,
                )
                return

            if method == "PATCH" and (
                not from_admin or segments[:3] != ["v1", "guidance", "members"]
            ):
                raise StateError(403, "forbidden")

            status_code, payload, granted_lease_id, trigger_stop = self._route(
                method,
                path,
                caller_id=caller_id,
                from_admin=from_admin,
                peer_pid=peer_pid,
            )
            is_stop_request = trigger_stop

            try:
                self._send_json(status_code, payload)
            except (BrokenPipeError, ConnectionResetError, OSError):
                if trigger_stop:
                    service.trigger_async_stop()
                if granted_lease_id is not None:
                    service.state.abort_unacknowledged_grant(granted_lease_id)
                return

            if granted_lease_id is not None:
                with contextlib.suppress(StorageError):
                    service.state.confirm_claim(payload["lease_id"])
            if trigger_stop:
                service.trigger_async_stop()
        except WebError as exc:
            with contextlib.suppress(OSError):
                self._send_json(exc.status, exc.payload, exc.retry_after)
        except StorageError:
            with contextlib.suppress(OSError):
                self._send_json(
                    503,
                    {
                        "error": "storage_unavailable",
                        "detail": "Manager storage requires recovery",
                    },
                )
        except StateError as exc:
            with contextlib.suppress(OSError):
                self._send_json(
                    exc.status_code, {"error": exc.error_code, "detail": exc.detail}
                )
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except Exception:  # noqa: BLE001
            with contextlib.suppress(OSError):
                self._send_json(
                    500, {"error": "internal_error", "detail": "Manager request failed"}
                )
        finally:
            service.leave_handler(was_stop=is_stop_request)
            if web:
                service.web_slots.release()
            else:
                service.release_worker_slot()

    def _route(
        self,
        method: str,
        path: str,
        *,
        caller_id: str,
        from_admin: bool,
        peer_pid: int | None,
    ) -> tuple[int, dict[str, Any], str | None, bool]:
        """Route one authenticated HTTP request to ``RunState`` or sibling subsystems."""
        state = self.server.service.state
        segments = [unquote(seg) for seg in path.strip("/").split("/") if seg]
        if not segments or segments[0] != "v1":
            raise StateError(404, "not_found", f"Unknown path: {path}")

        rest = segments[1:]
        if not rest:
            raise StateError(404, "not_found", f"Unknown path: {path}")

        resource = rest[0]
        operations = self.server.service.operations
        remote = operations.worker if not from_admin else None

        if (
            resource in ("resources", "lifecycle", "audit", "notices", "readiness")
            and not from_admin
        ):
            raise StateError(
                403,
                "forbidden",
                f"Endpoint /{segments[0]}/{resource} requires admin socket",
            )
        if (
            resource == "slots"
            and method in ("POST", "PUT", "DELETE")
            and not from_admin
        ):
            raise StateError(
                403, "forbidden", "Slot administration requires admin socket"
            )

        self.server.service.store.check()

        if rest in (["deadline"], ["lifecycle", "deadline"]):
            if urlsplit(self.path).query:
                raise StateError(400, "invalid_scope")
            deadlines = self.server.service.guidance.deadlines
            if not from_admin and not self.server.service.config.agent_tokens:
                raise StateError(403, "forbidden")
            if method == "GET":
                return (
                    200,
                    deadlines.view(
                        admin=from_admin, worker=None if from_admin else caller_id
                    ),
                    None,
                    False,
                )
            if from_admin and method == "PUT" and rest[0] == "lifecycle":
                return (
                    200,
                    deadlines.amend(self._read_json_body(strict=True), caller_id),
                    None,
                    False,
                )
            raise StateError(403, "forbidden")

        if resource == "health" and len(rest) == 1 and method == "GET":
            return 200, state.get_health(version=__version__), None, False

        if resource == "status" and len(rest) == 1 and method == "GET":
            status = state.get_status()
            if remote:
                status.update(remote.view(caller_id, "status"))
            if from_admin:
                status["unresolved_operations"] = (
                    self.server.service.operations.unresolved()
                )
                status["state_store"] = self.server.service.store.status()
            return 200, status, None, False

        if resource == "queue" and len(rest) == 1 and method == "GET":
            return (
                200,
                remote.view(caller_id, "queue") if remote else state.get_queue(),
                None,
                False,
            )

        if resource == "audit" and len(rest) == 1 and method == "GET":
            return 200, state.get_audit(), None, False

        if resource == "agents":
            service = self.server.service
            if from_admin or not service.config.agent_tokens:
                raise StateError(403, "forbidden")
            if urlsplit(self.path).query:
                raise StateError(400, "invalid_scope")
            listing = rest[2:] == ["python-env", "available"]
            if not (
                (listing and method == "GET")
                or (rest[2:] == ["python-env"] and method in ("GET", "PUT", "DELETE"))
            ):
                raise StateError(404, "not_found")
            result = service.guidance.python_env(
                caller_id,
                rest[1],
                method,
                self._read_json_body(strict=True),
                listing=listing,
            )
            return 200, result, None, False

        if resource == "readiness":
            if (
                len(rest) != 1
                or method not in ("GET", "PUT")
                or urlsplit(self.path).query
            ):
                raise StateError(400, "invalid_scope")
            ready_body = self._read_json_body(strict=True) if method == "PUT" else None
            result = self.server.service.guidance.readiness(ready_body)
            return 200, result, None, False

        if resource == "guidance":
            service = self.server.service
            if urlsplit(self.path).query or any(
                len(self.headers.get_all("X-Heming-" + key, [])) > 1
                for key in ("Run", "Agent", "Registration", "Generation")
            ):
                raise StateError(400, "invalid_scope")
            if from_admin and len(rest) == 1:
                if method == "PUT":
                    published = service.guidance.publish(
                        self._read_json_body(strict=True), actor=caller_id
                    )
                    return 200, published, None, False
                if method == "GET":
                    return 200, service.guidance.inspect(), None, False
            if rest[1:2] == ["members"]:
                if not from_admin:
                    raise StateError(403, "forbidden")
                history = rest[3:] == ["history"]
                if not (
                    (method == "GET" and (len(rest) in (2, 3) or history))
                    or (method == "PATCH" and len(rest) == 3)
                ):
                    raise StateError(404, "not_found")
                body = self._read_json_body(strict=True)
                if method == "GET" and body:
                    raise StateError(400, "invalid_scope")
                result = service.guidance.members.admin(
                    rest[2] if len(rest) >= 3 else None,
                    caller_id,
                    history=history,
                    update=body if method == "PATCH" else None,
                    run_id=self.headers.get("X-Heming-Run"),
                    registration=self.headers.get("X-Heming-Registration"),
                )
                return 200, result, None, False
            if (
                from_admin
                or not service.config.agent_tokens
                or method not in ("GET", "POST")
            ):
                raise StateError(403, "forbidden")
            views = ("task", "topics", "reminders")
            if method == "GET" and len(rest) == 2 and rest[1] in views:
                topic = rest[1]
            elif (
                method == "POST"
                and len(rest) == 3
                and rest[1] == "topics"
                and rest[2] not in views
            ):
                topic = rest[2]
            else:
                raise StateError(403, "forbidden")
            result = service.guidance.query(
                caller_id,
                topic,
                self._read_json_body(strict=True),
                generation=self.headers.get("X-Heming-Generation"),
            )
            return 200, result, None, False

        if resource == "notices":
            notices = self.server.service.notices
            if method == "GET" and len(rest) == 1:
                handoff = notices.inspect()
                handoff["lifecycle"] = state.journal.lifecycle(
                    self.server.service.config.run_id
                )
                return 200, handoff, None, False
            if method == "GET" and len(rest) == 2:
                return 200, notices.inspect(rest[1]), None, False
            if method == "POST" and rest == ["notices", "bind"]:
                return 200, notices.bind(self._read_json_body()), None, False
            if method == "POST" and len(rest) == 1:
                return 200, notices.accept(self._read_json_body()), None, False
            if method == "POST" and len(rest) == 3 and rest[2] == "observe":
                return (
                    200,
                    notices.observe(rest[1], self._read_json_body()),
                    None,
                    False,
                )

        if resource == "slots":
            if len(rest) == 1 and method == "GET":
                return 200, state.get_slots(), None, False
            if len(rest) == 2:
                slot_name = rest[1]
                if method == "GET":
                    return 200, state.get_slot(slot_name), None, False
                if method in ("POST", "PUT"):
                    body = self._read_json_body()
                    if "capacity" not in body or not isinstance(body["capacity"], int):
                        raise StateError(
                            400, "invalid_request", "Missing integer 'capacity'"
                        )
                    return (
                        200,
                        state.set_slot(slot_name, body["capacity"]),
                        None,
                        False,
                    )
                if method == "DELETE":
                    return 200, state.delete_slot(slot_name), None, False

        if resource == "claims" and len(rest) == 2 and method == "DELETE":
            key = _claim_key(caller_id, rest[1])
            if remote and remote.has_claim(key):
                return 200, remote.cancel_claim(key, caller_id), None, False
            return (
                200,
                state.cancel_lease(
                    key,
                    caller_id=caller_id,
                    from_admin=from_admin,
                    remember_missing=True,
                ),
                None,
                False,
            )

        if resource == "leases":
            if len(rest) == 1 and method == "POST":
                body = self._read_json_body(strict=True)
                req = self._parse_claim_request(
                    body,
                    caller_id=caller_id,
                    from_admin=from_admin,
                    peer_pid=peer_pid,
                )
                if remote and (req.resources or req.resource_ids):
                    if set(body).difference(
                        {
                            "role",
                            "resources",
                            "resource_ids",
                            "eligible_resource_ids",
                            "exclude_resource_ids",
                            "strict",
                            "idle_profile",
                            "slots",
                            "wait_s",
                            "queue_timeout_s",
                            "nonblock",
                            "ttl_s",
                            "note",
                            "pid",
                            "start_ticks",
                            "boot_id",
                            "metadata",
                            "claim_id",
                            "retry_of",
                        }
                    ):
                        raise StateError(400, "invalid_request")
                    with operations.lock:
                        code, resp = remote.acquire(req, body.get("retry_of"))
                    return code, resp, None, False
                worker_window = None
                if (
                    not from_admin
                    and self.server.service.config.host_binding is not None
                ):
                    worker_window, cutoff = (
                        self.server.service.guidance.operation_window(caller_id)
                    )
                    if (
                        req.resources
                        or req.resource_ids
                        or any(name.startswith("host.") for name in (req.slots or {}))
                    ):
                        raise StateError(403, "operation_required")
                    req = replace(
                        req,
                        ttl_s=min(
                            req.ttl_s or cutoff - time.time(), cutoff - time.time()
                        ),
                        nonblock=True,
                    )
                retry_of = body.get("retry_of")
                if retry_of is not None and not isinstance(retry_of, str):
                    raise StateError(400, "invalid_retry")
                if req.stable_id:
                    digest = hashlib.sha256(
                        json.dumps([asdict(req), retry_of], sort_keys=True).encode()
                    ).hexdigest()
                    req = replace(req, intent_digest=digest)
                deadline = None
                if retry_of:
                    previous = state.get_lease(
                        retry_of, caller_id=caller_id, from_admin=from_admin
                    )
                    if previous["status"] != "released":
                        raise StateError(409, "invalid_retry")
                    deadline = previous["queue_expires_at"]
                if req.stable_id and not req.nonblock and req.queue_timeout_s is None:
                    req = replace(req, queue_timeout_s=240.0)
                code, resp = state.claim_lease(req, queue_deadline=deadline)
                if worker_window is not None:
                    try:
                        if (
                            worker_window
                            != self.server.service.guidance.operation_window(caller_id)[
                                0
                            ]
                        ):
                            raise StateError(409, "authoring_closed")
                    except (StateError, StorageError):
                        state.cancel_lease(
                            resp["lease_id"], caller_id=caller_id, from_admin=False
                        )
                        raise
                granted_id = resp["lease_id"] if req.track_delivery else None
                return code, resp, granted_id, False

            if len(rest) >= 2 and remote and remote.owns(rest[1]):
                body = self._read_json_body(strict=True) if method == "POST" else {}
                return (
                    200,
                    remote.follow(caller_id, method, rest[1:], body),
                    None,
                    False,
                )
            if len(rest) == 2:
                lease_id = rest[1]
                if method == "GET":
                    return (
                        200,
                        state.get_lease(
                            lease_id, caller_id=caller_id, from_admin=from_admin
                        ),
                        None,
                        False,
                    )
                if method == "DELETE":
                    return (
                        200,
                        state.cancel_lease(
                            lease_id, caller_id=caller_id, from_admin=from_admin
                        ),
                        None,
                        False,
                    )

            if len(rest) == 3 and method == "POST":
                lease_id, action = rest[1], rest[2]
                body = self._read_json_body()
                if action == "heartbeat":
                    raw_known = body.get("known_pids")
                    known_pids: list[int] | None = None
                    if raw_known is not None:
                        if not isinstance(raw_known, list):
                            raise StateError(
                                400, "invalid_request", "known_pids must be a list"
                            )
                        known_pids = [int(p) for p in raw_known]
                    resp = state.heartbeat_lease(
                        lease_id,
                        caller_id=caller_id,
                        from_admin=from_admin,
                        check_contention=bool(body.get("check_contention", False)),
                        known_pids=known_pids,
                        pid=int(body["pid"]) if body.get("pid") is not None else None,
                        start_ticks=(
                            int(body["start_ticks"])
                            if body.get("start_ticks") is not None
                            else None
                        ),
                        boot_id=str(body["boot_id"])
                        if body.get("boot_id") is not None
                        else None,
                        peer_host_pid=peer_pid,
                    )
                    return 200, resp, None, False

                if action == "contention":
                    raw_rids = body.get("resource_ids")
                    resource_ids: list[str] | None = None
                    if raw_rids is not None:
                        if not isinstance(raw_rids, list):
                            raise StateError(
                                400, "invalid_request", "resource_ids must be a list"
                            )
                        resource_ids = [str(r) for r in raw_rids]
                    cooldown_raw = body.get("cooldown_s")
                    cooldown_s = (
                        float(cooldown_raw) if cooldown_raw is not None else None
                    )
                    resp = state.report_contention(
                        lease_id,
                        caller_id=caller_id,
                        from_admin=from_admin,
                        resource_ids=resource_ids,
                        reason=str(body.get("reason") or "external_contention"),
                        cooldown_s=cooldown_s,
                    )
                    return 200, resp, None, False

                if action == "release":
                    quality_raw = str(body.get("quality") or "good")
                    if quality_raw not in ("good", "degraded"):
                        raise StateError(
                            400, "invalid_request", f"Invalid quality: {quality_raw!r}"
                        )
                    resp = state.release_lease(
                        lease_id,
                        caller_id=caller_id,
                        from_admin=from_admin,
                        quality=cast(Any, quality_raw),
                        cleanup_uncertain=bool(body.get("cleanup_uncertain", False)),
                        reason=str(body["reason"])
                        if body.get("reason") is not None
                        else None,
                    )
                    return 200, resp, None, False

        if resource == "resources" and len(rest) == 4 and rest[2] == "fences":
            resource_id = rest[1]
            owner = rest[3]
            if method == "POST":
                body = self._read_json_body()
                reason = str(body.get("reason") or "")
                return (
                    200,
                    state.fence_resource(resource_id, owner, reason=reason),
                    None,
                    False,
                )
            if method == "DELETE":
                return 200, state.unfence_resource(resource_id, owner), None, False

        if resource == "lifecycle" and len(rest) == 2 and method == "POST":
            action = rest[1]
            resp = state.set_lifecycle(action)
            return 200, resp, None, (action == "stop")

        raise StateError(404, "not_found", f"No route for {method} {path}")

    def _parse_claim_request(
        self,
        body: dict[str, Any],
        *,
        caller_id: str,
        from_admin: bool,
        peer_pid: int | None,
    ) -> ClaimRequest:
        role_raw = str(body.get("role") or "agent")
        role_table = self.server.service.state.role_priorities
        if role_raw not in role_table:
            raise StateError(400, "invalid_request", f"Invalid role: {role_raw!r}")
        if not from_admin and role_raw not in _UNPRIVILEGED_ROLES:
            raise StateError(
                403, "forbidden", f"role={role_raw!r} requires admin socket"
            )

        holder = caller_id
        if from_admin and body.get("holder"):
            holder = str(body["holder"])

        raw_rids = body.get("resource_ids")
        resource_ids: list[str] | None = None
        if raw_rids is not None:
            if not isinstance(raw_rids, list):
                raise StateError(
                    400, "invalid_request", "'resource_ids' must be a list"
                )
            resource_ids = [str(item) for item in raw_rids]

        raw_slots = body.get("slots")
        slots: dict[str, int] | None = None
        if raw_slots is not None:
            if not isinstance(raw_slots, dict):
                raise StateError(400, "invalid_request", "'slots' must be an object")
            slots = {}
            for k, v in raw_slots.items():
                if isinstance(v, bool) or not isinstance(v, int):
                    raise StateError(
                        400, "invalid_request", f"Slot count for {k!r} must be int"
                    )
                slots[str(k)] = v

        res_raw = body.get("resources")
        if res_raw is None:
            res_raw = len(resource_ids) if resource_ids is not None else 0
        if isinstance(res_raw, bool) or not isinstance(res_raw, int):
            raise StateError(400, "invalid_request", "'resources' must be an integer")

        raw_eligible = body.get("eligible_resource_ids")
        eligible_ids: list[str] | None = None
        if raw_eligible is not None:
            if not isinstance(raw_eligible, list):
                raise StateError(
                    400, "invalid_request", "'eligible_resource_ids' must be a list"
                )
            eligible_ids = [str(item) for item in raw_eligible]

        raw_exclude = body.get("exclude_resource_ids")
        exclude_ids: list[str] | None = None
        if raw_exclude is not None:
            if not isinstance(raw_exclude, list):
                raise StateError(
                    400, "invalid_request", "'exclude_resource_ids' must be a list"
                )
            exclude_ids = [str(item) for item in raw_exclude]

        idle_profile_raw = str(body.get("idle_profile") or "normal")
        if idle_profile_raw not in ("normal", "strict"):
            raise StateError(
                400, "invalid_request", f"Invalid idle_profile: {idle_profile_raw!r}"
            )

        wait_raw = body.get("wait_s")
        wait_s = float(wait_raw) if wait_raw is not None else None
        ttl_raw = body.get("ttl_s")
        ttl_s = float(ttl_raw) if ttl_raw is not None else None
        strict = body.get("strict", False)
        if not isinstance(strict, bool):
            raise StateError(400, "invalid_request", "'strict' must be a boolean")

        stable_id = (
            _claim_key(caller_id, body["claim_id"]) if "claim_id" in body else None
        )
        budget = body.get("queue_timeout_s")
        if budget is not None and (
            type(budget) not in (int, float) or not math.isfinite(budget) or budget <= 0
        ):
            raise StateError(400, "invalid_wait")
        raw_meta = body.get("metadata")
        metadata: dict[str, Any] = {}
        if raw_meta is not None:
            if not isinstance(raw_meta, dict):
                raise StateError(400, "invalid_request", "'metadata' must be an object")
            metadata = dict(raw_meta)

        return ClaimRequest(
            holder=holder,
            stable_id=stable_id,
            role=role_raw,
            resources=res_raw,
            resource_ids=resource_ids,
            eligible_resource_ids=eligible_ids,
            exclude_resource_ids=exclude_ids,
            strict=strict,
            idle_profile="strict" if strict else cast(Any, idle_profile_raw),
            slots=slots,
            wait_s=wait_s,
            track_delivery=not stable_id,
            queue_timeout_s=float(budget) if budget is not None else None,
            nonblock=bool(body.get("nonblock", False)),
            ttl_s=ttl_s,
            note=str(body["note"]) if body.get("note") is not None else None,
            pid=int(body["pid"]) if body.get("pid") is not None else None,
            start_ticks=int(body["start_ticks"])
            if body.get("start_ticks") is not None
            else None,
            boot_id=str(body["boot_id"]) if body.get("boot_id") is not None else None,
            peer_host_pid=peer_pid,
            from_admin_socket=from_admin,
            metadata=metadata,
        )

    def do_GET(self) -> None:
        """Handle HTTP GET requests."""
        self._dispatch("GET")

    def do_POST(self) -> None:
        """Handle HTTP POST requests."""
        self._dispatch("POST")

    def do_PUT(self) -> None:
        """Handle HTTP PUT requests."""
        self._dispatch("PUT")

    def do_PATCH(self) -> None:
        """Handle HTTP PATCH requests."""
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:
        """Handle HTTP DELETE requests."""
        self._dispatch("DELETE")


class HemingMgrService:
    """Lifecycle-managed dual-socket ``heming-run-mgr`` HTTP/UDS daemon.

    Binds both ``agent.sock`` and ``admin.sock``, writes ``<run-dir>/run-manifest.json``,
    dispatches ``MgrRoutePlugin`` routes with scope enforcement, delegates
    optional exclusive resources to ``ResourceBackendPlugin``, and cleanly drains
    handlers on shutdown.
    """

    def __init__(
        self,
        run_dir: Path,
        config: ServeConfig,
        *,
        resource_backend: ResourceBackendPlugin | None = None,
        registry: PluginRegistry | None = None,
        extra_routes: Sequence[MgrRoute] = (),
        max_concurrent_requests: int = 64,
        connection_timeout_s: float = 30.0,
        start_background_monitor: bool = True,
    ) -> None:
        self._run_dir = run_dir.resolve()
        self._registry = (
            selected(config.host_binding.get("task_runtime", {}), RUN_GROUPS)
            if config.host_binding is not None
            else registry or get_registry()
        )
        self._connection_timeout_s = connection_timeout_s
        self._start_background_monitor = start_background_monitor
        self._started_at = utc_now_iso()

        self._layout: RunSocketLayout = resolve_run_socket_layout(
            config.run_id,
            socks_root=Path(config.socks_dir) if config.socks_dir else None,
            agent_socket_override=Path(config.agent_socket_path)
            if config.agent_socket_path
            else None,
            admin_socket_override=Path(config.admin_socket_path)
            if config.admin_socket_path
            else None,
            agent_container_path=config.agent_container_socket_path,
        )

        if config.host_binding is not None and len(
            set(config.agent_tokens.values())
        ) != len(config.agent_tokens):
            raise ValueError("Registered workers require unique bearer credentials")
        if config.admin_token_sha256 is None:
            config = replace(
                config,
                admin_token_sha256=provision_admin(
                    run_dir, workers=config.agent_tokens.values()
                ),
            )
        assert config.admin_token_sha256 is not None
        self._config = config
        self.admin_verifier = config.admin_token_sha256
        if not re.fullmatch("[a-f0-9]{64}", self.admin_verifier) or any(
            hmac.compare_digest(self.admin_verifier, verifier(token))
            for token in config.agent_tokens.values()
        ):
            raise ValueError("Invalid or conflicting manager administrator credential")

        self.plugin_routes: tuple[MgrRoute, ...] = (
            *self._registry.mgr_routes(),
            *extra_routes,
        )

        self.store = ManagerStore(run_dir, config)
        try:
            self._state = RunState(
                config,
                store=self.store,
                resource_backend=resource_backend,
                registry=self._registry,
                events_log_path=self._run_dir / "resource-events.jsonl",
                on_lifecycle_change=self._on_lifecycle_change,
            )
            if self._state.lifecycle == "stopped":
                self._record_terminal()
                raise StorageError("Cannot reopen a terminal manager run")
            self.guidance = Guidance(
                self.store,
                self._state,
                self._run_dir,
                registry=self._registry,
            )
            self.operations = Operations(
                self.store, self.guidance, config.host_binding or {}
            )
            self.websearch = WebSearch(
                config, self._run_dir, self.store, self.guidance.authorize_web
            )
            self.guidance.search_status = self.websearch.keys.status
            self.guidance.search_available = self.websearch.available
            self.web_slots = threading.BoundedSemaphore(
                config.websearch.max_concurrent_requests + 4
            )
            self.notices = NoticeJournal(self.store, frozenset(config.agent_tokens))
        except BaseException:
            self.store.close()
            raise

        self._worker_sem = threading.BoundedSemaphore(max_concurrent_requests)
        self._handler_cond = threading.Condition()
        self._active_handlers = 0
        self._stopping = False
        self._stopped_event = threading.Event()
        self._shutdown_lock = threading.Lock()
        self._shutdown_started = False

        self._agent_server: _UnixHTTPServer | None = None
        self._admin_server: _UnixHTTPServer | None = None
        self._threads: list[threading.Thread] = []

    @property
    def config(self) -> ServeConfig:
        """Return service configuration."""
        return self._config

    @property
    def layout(self) -> RunSocketLayout:
        """Return resolved agent/admin Unix socket layout."""
        return self._layout

    @property
    def state(self) -> RunState:
        """Return underlying ``RunState`` state machine."""
        return self._state

    @property
    def run_dir(self) -> Path:
        """Return resolved run directory."""
        return self._run_dir

    @property
    def is_stopping(self) -> bool:
        """Return whether graceful shutdown has started."""
        return self._stopping

    def acquire_worker_slot(self) -> bool:
        """Acquire a bounded concurrency slot for an incoming HTTP request."""
        return self._worker_sem.acquire(blocking=True, timeout=0.5)

    def release_worker_slot(self) -> None:
        """Release a bounded concurrency slot."""
        self._worker_sem.release()

    def enter_handler(self) -> None:
        """Increment the active HTTP handler counter."""
        with self._handler_cond:
            self._active_handlers += 1

    def leave_handler(self, *, was_stop: bool = False) -> None:
        """Decrement the active HTTP handler counter and notify drain waiters."""
        del was_stop
        with self._handler_cond:
            self._active_handlers = max(0, self._active_handlers - 1)
            self._handler_cond.notify_all()

    def _record_terminal(self) -> None:
        binding = self.config.host_binding
        if binding:
            proof = {
                "schema_version": 1,
                "run_id": self.config.run_id,
                "state": "stopped",
                "registration_id": binding["registration"],
                "generation": binding["generation"],
            }
            route = (
                self._layout.admin.host_path.parent
                if "operator_uid" in binding
                else self._run_dir
            )
            path = route / "manager-stop.json"
            if path.exists():
                return
            staged = path.with_suffix(".tmp")
            with staged.open("w") as stream:
                os.fchmod(stream.fileno(), 0o600)
                if "operator_uid" in binding:
                    os.setxattr(
                        stream.fileno(),
                        "system.posix_acl_access",
                        operator_acl(6, {binding["operator_uid"]: 4}),
                    )
                json.dump(proof, stream)
                stream.flush()
                os.fsync(stream.fileno())
            staged.replace(path)

    def _on_lifecycle_change(self, new_state: LifecycleState) -> None:
        if new_state == "stopped":
            self._stopping = True
            self._record_terminal()
        with contextlib.suppress(OSError):
            write_run_manifest(
                self._run_dir,
                self._layout,
                lifecycle_state=new_state,
                pid=None if new_state == "stopped" else os.getpid(),
                started_at=self._started_at,
                events_log=self._state.journal.path,
            )

    def start(self) -> None:
        """Bind both Unix sockets, write ``run-manifest.json``, and start serving threads."""
        try:
            self.store.check()
            self._start()
        except BaseException:
            for srv in (self._agent_server, self._admin_server):
                if srv is not None:
                    srv.server_close()
                    srv.binding.host_path.unlink(missing_ok=True)
            self.store.close()
            raise

    def _start(self) -> None:
        settings = self.config.host_binding or {}
        if "operator_uid" in settings:
            from heming.accounts import worker_uids

            prepare_operator_sockets(
                self._layout, settings["operator_uid"], worker_uids(settings)
            )
        else:
            prepare_socket_directories(self._layout)
        self._agent_server = _UnixHTTPServer(
            self._layout.agent,
            self,
            connection_timeout_s=self._connection_timeout_s,
        )
        try:
            self._admin_server = _UnixHTTPServer(
                self._layout.admin,
                self,
                connection_timeout_s=self._connection_timeout_s,
            )
        except Exception:
            self._agent_server.server_close()
            with contextlib.suppress(FileNotFoundError):
                self._layout.agent.host_path.unlink()
            self._agent_server = None
            raise

        write_run_manifest(
            self._run_dir,
            self._layout,
            lifecycle_state=self._state.lifecycle,
            pid=os.getpid(),
            started_at=self._started_at,
            events_log=self._state.journal.path,
        )

        if self._start_background_monitor:
            self._state.start_background()

        for name, srv in (("agent", self._agent_server), ("admin", self._admin_server)):
            thread = threading.Thread(
                target=srv.serve_forever,
                kwargs={"poll_interval": 0.1},
                name=f"heming-mgr-{name}-{self._config.run_id[:10]}",
                daemon=True,
            )
            thread.start()
            self._threads.append(thread)

    def trigger_async_stop(self) -> None:
        """Trigger graceful stop from an HTTP handler thread without deadlocking."""
        threading.Thread(
            target=self.stop,
            name=f"heming-mgr-stop-{self._config.run_id[:10]}",
            daemon=True,
        ).start()

    def stop(self) -> None:
        """Drain active HTTP handlers, release resources, unlink sockets, and mark stopped."""
        with self._shutdown_lock:
            if self._shutdown_started:
                return
            self._shutdown_started = True
            self._stopping = True

        deadline = time.monotonic() + max(0.1, self._config.shutdown_drain_s)
        with self._handler_cond:
            while self._active_handlers > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._handler_cond.wait(timeout=remaining)

        self._state.stop_background()

        for srv in (self._agent_server, self._admin_server):
            if srv is not None:
                with contextlib.suppress(Exception):
                    srv.shutdown()
                with contextlib.suppress(Exception):
                    srv.server_close()

        for thread in self._threads:
            if thread.is_alive() and thread is not threading.current_thread():
                thread.join(timeout=2.0)
        self._threads.clear()
        self._agent_server = None
        self._admin_server = None

        with contextlib.suppress(StorageError):
            self._state.shutdown_release_resources()

        for sock_path in (self._layout.agent.host_path, self._layout.admin.host_path):
            with contextlib.suppress(FileNotFoundError, OSError):
                sock_path.unlink()

        with contextlib.suppress(OSError):
            write_run_manifest(
                self._run_dir,
                self._layout,
                lifecycle_state="stopped",
                pid=None,
                started_at=self._started_at,
                events_log=self._state.journal.path,
            )

        try:
            self.store.flush_export()
        except (StorageError, OSError):
            import sys

            print(
                "Manager export incomplete. Reconcile the original run before reuse.",
                file=sys.stderr,
            )
        finally:
            self.store.close()
            self._stopped_event.set()

    def wait_until_stopped(self, timeout: float | None = None) -> bool:
        """Block until the service finishes shutting down."""
        return self._stopped_event.wait(timeout=timeout)

    def serve_forever_with_signals(self) -> None:
        """Start serving and block until ``POST /v1/lifecycle/stop``, ``SIGTERM``, or ``SIGINT``."""
        self.start()
        prev_handlers: dict[signal.Signals, Any] = {}

        def _handle_signal(signum: int, frame: object) -> None:
            del signum, frame
            self.trigger_async_stop()

        installed = threading.current_thread() is threading.main_thread()
        if installed:
            for sig in (signal.SIGTERM, signal.SIGINT):
                prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, cast(Callable[[int, Any], Any], _handle_signal))
        try:
            while not self._stopped_event.wait(timeout=0.5):
                pass
        finally:
            self.stop()
            if installed:
                for sig, prev in prev_handlers.items():
                    signal.signal(sig, prev)
