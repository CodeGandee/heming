"""Per-run HTTP/1.1-over-UDS service lifecycle supervisor for coordinated Heming runs."""

from __future__ import annotations

import http.client
import json
import os
import signal
import socket
import struct
import subprocess
import time
from collections.abc import Collection, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Self

from heming.campaign.manifest import (
    SECRET_FILE_MODE,
    RunManifest,
    ServiceProcessSpec,
    _atomic_write_text,
    load_run_manifest,
    prepare_manifest_socket_dirs,
)
from heming.mgr.admin_auth import admin_token

_MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class SupervisorError(RuntimeError):
    """Raised when a supervised per-run service fails to start, respond, or stop."""


class UdsClientError(SupervisorError):
    """Raised when an HTTP/1.1-over-UDS call fails or returns an unexpected status."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        body: Any = None,
        refusal: tuple[str, str] | None = None,
        refusal_fields: str = "",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body
        self.refusal = refusal
        self.refusal_fields = refusal_fields


@dataclass(frozen=True)
class UdsResponse:
    """Parsed HTTP/1.1-over-UDS JSON response.

    Attributes
    ----------
    status : int
        HTTP status code returned by the service.
    body : dict[str, Any]
        Decoded JSON response object (empty dict when response body is empty).
    """

    status: int
    body: dict[str, Any]


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Pure-stdlib HTTP/1.1 connection over a local ``AF_UNIX`` stream socket."""

    def __init__(self, socket_path: Path, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def uds_request(
    socket_path: Path,
    method: str,
    path: str,
    payload: Mapping[str, Any] | None = None,
    *,
    token: str | None = None,
    timeout_s: float = 10.0,
    expected_statuses: Collection[int] = (200,),
    expected_pid: int | None = None,
) -> UdsResponse:
    """Issue a JSON HTTP/1.1 request over a Unix domain socket.

    Parameters
    ----------
    socket_path : Path
        Host path to the target Unix domain socket.
    method : str
        HTTP method (for example ``"GET"``, ``"POST"``, or ``"DELETE"``).
    path : str
        Request target path beginning with ``"/"``.
    payload : Mapping[str, Any] or None, optional
        Optional JSON request body.
    token : str or None, optional
        Optional bearer token for ``Authorization: Bearer <token>``.
    timeout_s : float, optional
        Socket connect and read timeout in seconds.
    expected_statuses : Collection[int], optional
        Allowed HTTP status codes; other status codes raise :class:`UdsClientError`.
    expected_pid : int or None, optional
        Require this host-side server PID before sending any data.

    Returns
    -------
    UdsResponse
        Parsed HTTP status code and JSON body.
    """
    headers: dict[str, str] = {"Accept": "application/json"}
    body_bytes: bytes | None = None
    if payload is not None:
        body_bytes = json.dumps(dict(payload)).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(body_bytes))
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"

    conn = _UnixHTTPConnection(socket_path, timeout=timeout_s)
    try:
        if expected_pid is not None:
            conn.connect()
            assert conn.sock is not None
            credentials = conn.sock.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, 12
            )
            if struct.unpack("3i", credentials)[0] != expected_pid:
                raise UdsClientError("Manager socket belongs to a different process")
        conn.request(method, path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(_MAX_RESPONSE_BYTES + 1)
        if len(raw) > _MAX_RESPONSE_BYTES:
            raise UdsClientError(
                f"Response from {socket_path} {method} {path} exceeded {_MAX_RESPONSE_BYTES} bytes",
                status_code=resp.status,
            )
        parsed: dict[str, Any] = {}
        if raw.strip():
            decoded = json.loads(raw.decode("utf-8"))
            parsed = decoded if isinstance(decoded, dict) else {"value": decoded}
        if expected_statuses and resp.status not in expected_statuses:
            detail = (
                parsed.get("detail")
                or parsed.get("error")
                or parsed.get("message")
                or raw.decode("utf-8", errors="replace").strip()
            )
            raise UdsClientError(
                f"HTTP {resp.status} from {socket_path} {method} {path}: {detail}",
                status_code=resp.status,
                body=parsed,
                refusal=(
                    resp.getheader("X-Heming-PreAdmission-Reason", ""),
                    resp.getheader("X-Heming-PreAdmission-Refusal", ""),
                ),
                refusal_fields=resp.getheader("X-Heming-PreAdmission-Fields", ""),
            )
        return UdsResponse(status=resp.status, body=parsed)
    except UdsClientError:
        raise
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise UdsClientError(
            f"UDS request failed ({socket_path} {method} {path}): {exc}"
        ) from exc
    finally:
        with suppress(OSError):
            conn.close()


def verify_manager_status(status: Mapping[str, Any], run_id: str, backend: str) -> None:
    """Reject unverified or mismatched storage on the administrative route."""
    binding = status.get("state_store")
    if (
        status.get("run_id") != run_id
        or status.get("state") not in ("active", "paused", "draining")
        or not isinstance(binding, Mapping)
        or binding.get("ready") is not True
        or binding.get("backend") != backend
        or type(binding.get("generation")) is not int
        or binding["generation"] < 1
        or type(binding.get("revision")) is not int
        or binding["revision"] < 0
    ):
        raise SupervisorError("Unverified manager storage binding or wrong run")


def _pid_alive(pid: int) -> bool:
    """Return ``True`` if ``pid`` is currently running (not exited or zombie)."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    status_path = Path(f"/proc/{pid}/status")
    try:
        for line in status_path.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            if line.startswith("State:"):
                state_code = line.split(":", 1)[1].strip()[:1]
                if state_code in {"Z", "X"}:
                    return False
                break
    except OSError:
        return False
    return True


def _tail_log(path: Path, max_lines: int = 30) -> str:
    """Return the last ``max_lines`` of a service log file if readable."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(lines[-max_lines:])


class CampaignSupervisor:
    """Supervise per-run HTTP-over-UDS services defined in ``run-manifest.json``.

    Parameters
    ----------
    manifest : RunManifest or Path
        Loaded :class:`RunManifest`, ``run-manifest.json`` file path, or run directory.
    startup_timeout_s : float, optional
        Default per-service health-check wait timeout in seconds.
    health_poll_interval_s : float, optional
        Interval in seconds between ``GET /v1/health`` polls during startup.
    """

    def __init__(
        self,
        manifest: RunManifest | Path,
        *,
        startup_timeout_s: float = 20.0,
        health_poll_interval_s: float = 0.05,
    ) -> None:
        self.manifest: RunManifest = (
            manifest
            if isinstance(manifest, RunManifest)
            else load_run_manifest(manifest)
        )
        if (
            self.manifest.support
            or (self.manifest.run_dir / "support/deployment.json").is_file()
        ):
            raise SupervisorError(
                "A registered deployment must use its private run controller"
            )
        self.startup_timeout_s = startup_timeout_s
        self.health_poll_interval_s = health_poll_interval_s
        self._procs: dict[str, subprocess.Popen[bytes]] = {}
        self._log_handles: dict[str, IO[bytes]] = {}

    @property
    def pids_path(self) -> Path:
        """Return the host-only supervisor PID state path inside ``run_dir``."""
        return self.manifest.run_dir / "supervisor-pids.json"

    def _save_pids(self) -> None:
        payload: dict[str, dict[str, Any]] = {}
        for spec in self.manifest.services:
            proc = self._procs.get(spec.name)
            if proc is None:
                continue
            payload[spec.name] = {
                "pid": proc.pid,
                "socket_key": spec.socket_key,
                "socket_path": str(self.manifest.socket_path(spec.socket_key)),
                "health_path": spec.health_path,
                "log_path": spec.log_path,
            }
        _atomic_write_text(
            self.pids_path,
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            mode=SECRET_FILE_MODE,
        )

    def _load_persisted_pids(self) -> dict[str, int]:
        if not self.pids_path.is_file():
            return {}
        try:
            raw = json.loads(self.pids_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(raw, Mapping):
            return {}
        out: dict[str, int] = {}
        for name, entry in raw.items():
            if isinstance(entry, Mapping) and isinstance(entry.get("pid"), int):
                out[str(name)] = int(entry["pid"])
        return out

    def _wait_for_health(
        self,
        spec: ServiceProcessSpec,
        proc: subprocess.Popen[bytes],
        *,
        timeout_s: float,
    ) -> dict[str, Any]:
        sock_path = self.manifest.socket_path(spec.socket_key)
        deadline = time.monotonic() + timeout_s
        last_error = "socket not ready"
        while time.monotonic() < deadline:
            exit_code = proc.poll()
            if exit_code is not None:
                tail = _tail_log(Path(spec.log_path)) if spec.log_path else ""
                raise SupervisorError(
                    f"Service {spec.name!r} exited early with code {exit_code} "
                    f"before becoming healthy on {sock_path}.\n{tail}"
                )
            if sock_path.exists():
                try:
                    resp = uds_request(
                        sock_path,
                        "GET",
                        spec.health_path,
                        token=admin_token(self.manifest.run_dir)
                        if spec.socket_key == "resource_admin"
                        else None,
                        timeout_s=min(2.0, max(0.2, deadline - time.monotonic())),
                        expected_pid=proc.pid if spec.name == "manager" else None,
                    )
                    return resp.body
                except UdsClientError as exc:
                    last_error = str(exc)
            time.sleep(self.health_poll_interval_s)
        tail = _tail_log(Path(spec.log_path)) if spec.log_path else ""
        raise SupervisorError(
            f"Service {spec.name!r} did not pass {spec.health_path} on {sock_path} "
            f"within {timeout_s:.1f}s (last error: {last_error}).\n{tail}"
        )

    def start(self, *, timeout_s: float | None = None) -> dict[str, dict[str, Any]]:
        """Launch all manifest services in dependency order and verify ``GET /v1/health``."""
        per_service_timeout = self.startup_timeout_s if timeout_s is None else timeout_s
        if self._procs or any(
            _pid_alive(pid) for pid in self._load_persisted_pids().values()
        ):
            raise SupervisorError("This campaign already has a live supervisor child")
        prepare_manifest_socket_dirs(self.manifest)
        (self.manifest.run_dir / "logs").mkdir(parents=True, exist_ok=True)

        health_results: dict[str, dict[str, Any]] = {}
        try:
            for spec in self.manifest.services:
                log_path = (
                    Path(spec.log_path)
                    if spec.log_path
                    else self.manifest.run_dir / "logs" / f"{spec.name}.log"
                )
                log_path.parent.mkdir(parents=True, exist_ok=True)
                handle = log_path.open("ab")
                self._log_handles[spec.name] = handle
                env = os.environ.copy()
                env.update(spec.env)
                if spec.name != "manager":
                    env.setdefault(
                        "HEMING_MGR_ADMIN_RUN_DIR", str(self.manifest.run_dir)
                    )
                proc = subprocess.Popen(
                    list(spec.argv),
                    stdin=subprocess.DEVNULL,
                    stdout=handle,
                    stderr=subprocess.STDOUT,
                    cwd=spec.cwd,
                    env=env,
                    start_new_session=True,
                )
                self._procs[spec.name] = proc
                health_results[spec.name] = self._wait_for_health(
                    spec, proc, timeout_s=per_service_timeout
                )
                if spec.name == "manager":
                    agent_sock = self.manifest.socket_path("resource_agent")
                    uds_request(
                        agent_sock,
                        "GET",
                        "/v1/health",
                        timeout_s=5.0,
                        expected_pid=proc.pid,
                    )
                    self._manager_status(timeout_s=5.0, expected_pid=proc.pid)
                self._save_pids()
        except BaseException:
            self._stop_children(grace_s=5.0)
            raise
        return health_results

    def _manager_status(
        self, timeout_s: float, expected_pid: int | None = None
    ) -> dict[str, Any]:
        status = uds_request(
            self.manifest.socket_path("resource_admin"),
            "GET",
            "/v1/status",
            token=admin_token(self.manifest.run_dir),
            timeout_s=timeout_s,
            expected_pid=expected_pid,
        ).body
        config = self.manifest.manager_config()
        verify_manager_status(status, config.run_id, config.state_store.backend)
        return status

    def health(self, *, timeout_s: float = 5.0) -> dict[str, dict[str, Any]]:
        """Poll ``GET /v1/health`` across every service listed in the manifest."""
        results: dict[str, dict[str, Any]] = {}
        for spec in self.manifest.services:
            sock_path = self.manifest.socket_path(spec.socket_key)
            resp = uds_request(
                sock_path,
                "GET",
                spec.health_path,
                token=admin_token(self.manifest.run_dir)
                if spec.socket_key == "resource_admin"
                else None,
                timeout_s=timeout_s,
            )
            if spec.name == "manager":
                self._manager_status(timeout_s)
            results[spec.name] = resp.body
        return results

    def status(self, *, timeout_s: float = 5.0) -> dict[str, Any]:
        """Return combined ``heming-run-mgr`` status and per-service health snapshots."""
        mgr_status = self._manager_status(timeout_s)
        return {
            "run_id": self.manifest.run_id,
            "heming_mgr": mgr_status,
            "health": self.health(timeout_s=timeout_s),
        }

    def pause(self, *, timeout_s: float = 10.0) -> dict[str, Any]:
        """Pause new lease admission via ``POST /v1/lifecycle/pause``."""
        admin_sock = self.manifest.socket_path("resource_admin")
        return uds_request(
            admin_sock,
            "POST",
            "/v1/lifecycle/pause",
            {},
            token=admin_token(self.manifest.run_dir),
            timeout_s=timeout_s,
        ).body

    def resume(self, *, timeout_s: float = 10.0) -> dict[str, Any]:
        """Resume active lease admission via ``POST /v1/lifecycle/resume``."""
        admin_sock = self.manifest.socket_path("resource_admin")
        return uds_request(
            admin_sock,
            "POST",
            "/v1/lifecycle/resume",
            {},
            token=admin_token(self.manifest.run_dir),
            timeout_s=timeout_s,
        ).body

    def drain(
        self,
        *,
        timeout_s: float = 60.0,
        poll_interval_s: float = 0.1,
        wait_for_idle: bool = True,
    ) -> dict[str, Any]:
        """Enter draining state and optionally wait for active leases and slots to clear."""
        admin_sock = self.manifest.socket_path("resource_admin")
        drain_resp = uds_request(
            admin_sock,
            "POST",
            "/v1/lifecycle/drain",
            {},
            token=admin_token(self.manifest.run_dir),
            timeout_s=min(10.0, max(1.0, timeout_s)),
        ).body
        if not wait_for_idle:
            return {"lifecycle": drain_resp, "drained": False, "final_status": None}

        deadline = time.monotonic() + timeout_s
        while True:
            status_body = uds_request(
                admin_sock,
                "GET",
                "/v1/status",
                token=admin_token(self.manifest.run_dir),
                timeout_s=5.0,
            ).body
            active_leases = status_body.get("leases", [])
            slots_map = status_body.get("slots", {})
            active_slots = sum(
                int(slot.get("in_use", 0))
                for slot in (
                    slots_map.values() if isinstance(slots_map, Mapping) else ()
                )
                if isinstance(slot, Mapping)
            )
            if not active_leases and active_slots == 0:
                return {
                    "lifecycle": drain_resp,
                    "drained": True,
                    "final_status": status_body,
                }
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"Run {self.manifest.run_id!r} did not drain within {timeout_s:.1f}s "
                    f"(active_leases={len(active_leases)}, active_slots={active_slots})"
                )
            time.sleep(poll_interval_s)

    def audit(self, *, timeout_s: float = 10.0) -> dict[str, Any]:
        """Collect resource-manager audit report over the admin UDS socket."""
        admin_sock = self.manifest.socket_path("resource_admin")
        mgr_audit = uds_request(
            admin_sock,
            "GET",
            "/v1/audit",
            token=admin_token(self.manifest.run_dir),
            timeout_s=timeout_s,
        ).body
        resources = mgr_audit.get("resources", [])
        fenced_resources = [
            str(dev["resource_id"])
            for dev in resources
            if isinstance(dev, Mapping)
            and isinstance(dev.get("fences"), Mapping)
            and bool(dev["fences"])
        ]
        active_leases = int(mgr_audit.get("active_leases", 0))
        return {
            "run_id": self.manifest.run_id,
            "heming_mgr": mgr_audit,
            "health": self.health(timeout_s=timeout_s),
            "fenced_resources": fenced_resources,
            "active_leases": active_leases,
        }

    def _stop_managed_process(
        self,
        name: str,
        proc: subprocess.Popen[bytes] | None,
        external_pid: int | None,
        *,
        grace_s: float,
    ) -> dict[str, Any]:
        if name == "manager" and (proc is not None or external_pid is not None):
            admin_sock = self.manifest.socket_path("resource_admin")
            if admin_sock.exists():
                with suppress(UdsClientError):
                    uds_request(
                        admin_sock,
                        "POST",
                        "/v1/lifecycle/stop",
                        {},
                        token=admin_token(self.manifest.run_dir),
                        timeout_s=min(5.0, grace_s),
                        expected_pid=proc.pid if proc is not None else external_pid,
                    )

        if proc is not None:
            pid = proc.pid
            if proc.poll() is None:
                if name != "manager":
                    with suppress(ProcessLookupError):
                        proc.terminate()
                try:
                    proc.wait(timeout=grace_s)
                except subprocess.TimeoutExpired:
                    with suppress(ProcessLookupError):
                        proc.terminate()
                    try:
                        proc.wait(timeout=min(2.0, grace_s))
                    except subprocess.TimeoutExpired:
                        with suppress(ProcessLookupError):
                            proc.kill()
                        proc.wait(timeout=5.0)
            return {
                "pid": pid,
                "exited": proc.poll() is not None,
                "returncode": proc.returncode,
            }

        if external_pid is not None:
            if _pid_alive(external_pid):
                if name != "manager":
                    with suppress(ProcessLookupError, PermissionError):
                        os.kill(external_pid, signal.SIGTERM)
                deadline = time.monotonic() + grace_s
                while time.monotonic() < deadline and _pid_alive(external_pid):
                    time.sleep(0.05)
                if _pid_alive(external_pid):
                    with suppress(ProcessLookupError, PermissionError):
                        os.kill(external_pid, signal.SIGTERM)
                    sigterm_deadline = time.monotonic() + min(2.0, grace_s)
                    while time.monotonic() < sigterm_deadline and _pid_alive(
                        external_pid
                    ):
                        time.sleep(0.05)
                if _pid_alive(external_pid):
                    with suppress(ProcessLookupError, PermissionError):
                        os.kill(external_pid, signal.SIGKILL)
                    kill_deadline = time.monotonic() + 2.0
                    while time.monotonic() < kill_deadline and _pid_alive(external_pid):
                        time.sleep(0.05)
            return {
                "pid": external_pid,
                "exited": not _pid_alive(external_pid),
                "returncode": None,
            }

        return {"pid": None, "exited": True, "returncode": None}

    def _stop_children(self, *, grace_s: float) -> None:
        persisted = self._load_persisted_pids()
        owned = {name: proc.pid for name, proc in self._procs.items()}
        try:
            for name in reversed(owned):
                self._stop_managed_process(
                    name, self._procs.pop(name), None, grace_s=grace_s
                )
        finally:
            for handle in self._log_handles.values():
                handle.close()
            self._log_handles.clear()
            if persisted and persisted.items() <= owned.items():
                self.pids_path.unlink(missing_ok=True)

    def stop(
        self,
        *,
        grace_s: float = 10.0,
        unlink_sockets: bool = True,
    ) -> dict[str, Any]:
        """Stop all supervised per-run services cleanly in reverse dependency order."""
        persisted = self._load_persisted_pids()
        service_results: dict[str, dict[str, Any]] = {}
        try:
            for spec in reversed(self.manifest.services):
                proc = self._procs.pop(spec.name, None)
                ext_pid = persisted.get(spec.name) if proc is None else None
                service_results[spec.name] = self._stop_managed_process(
                    spec.name, proc, ext_pid, grace_s=grace_s
                )
        finally:
            for handle in list(self._log_handles.values()):
                with suppress(OSError):
                    handle.close()
            self._log_handles.clear()
            with suppress(OSError):
                self.pids_path.unlink(missing_ok=True)

        remaining_sockets: list[str] = []
        for binding in self.manifest.sockets.values():
            if binding.host_path.exists() or binding.host_path.is_symlink():
                if unlink_sockets:
                    with suppress(OSError):
                        binding.host_path.unlink(missing_ok=True)
                if binding.host_path.exists() or binding.host_path.is_symlink():
                    remaining_sockets.append(str(binding.host_path))

        return {
            "run_id": self.manifest.run_id,
            "services": service_results,
            "remaining_sockets": remaining_sockets,
        }

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        del exc_type, exc, tb
        self.stop()
