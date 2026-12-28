"""Stdlib HTTP/1.1-over-Unix-domain-socket client for ``heming-run-mgr``."""

from __future__ import annotations

import http.client
import json
import math
import signal
import socket
import threading
import time
from collections.abc import Mapping, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any
from urllib.parse import quote
from uuid import uuid4

from heming.mgr.config import IdleProfile
from heming.mgr.models import Quality


class HemingMgrError(RuntimeError):
    """Base error raised by ``HemingMgrClient`` when a request fails.

    Attributes
    ----------
    status_code
        HTTP status code returned by the daemon, or ``None`` for transport errors.
    error_code
        Machine-readable ``error`` string from the JSON response, if present.
    detail
        Human-readable error description.
    retry_after_seconds
        Service-suggested wait, when present. Never schedules a retry.
    provider
        Provider identity for a failed external request, when supplied.
    """

    def __init__(
        self,
        detail: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
        retry_after_seconds: int | None = None,
        provider: str | None = None,
    ) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.error_code = error_code
        self.detail = detail
        self.retry_after_seconds = retry_after_seconds
        self.provider = provider


class AuthError(HemingMgrError):
    """Raised on HTTP 401/403 authentication or privilege-boundary failures."""


class ConflictError(HemingMgrError):
    """Raised on HTTP 409 conflict states (``busy``, ``unsatisfiable``, ``run_paused``, ``run_draining``)."""


class NotFoundError(HemingMgrError):
    """Raised on HTTP 404 unknown resource responses."""


class UnavailableError(HemingMgrError):
    """Raised on transient HTTP 503 or Unix-socket transport errors."""


def _check_recovery_hold(lease: Mapping[str, Any]) -> None:
    if lease.get("recovery_hold"):
        raise ConflictError(
            f"Lease {lease['lease_id']} is on recovery hold",
            status_code=409,
            error_code="recovery_hold",
        )


class UnixHTTPConnection(http.client.HTTPConnection):
    """``http.client.HTTPConnection`` subclass speaking HTTP/1.1 over ``AF_UNIX``."""

    def __init__(self, socket_path: str, timeout: float = 15.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        """Connect an ``AF_UNIX`` stream socket with the configured timeout."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except Exception:
            sock.close()
            raise
        self.sock = sock


class HemingMgrClient:
    """Strongly typed stdlib HTTP/1.1-over-UDS client for ``heming-run-mgr``."""

    def __init__(
        self,
        socket_path: str | Path,
        *,
        token: str | None = None,
        timeout_s: float = 15.0,
        max_retries: int = 2,
        retry_backoff_s: float = 0.15,
        expected_worker: tuple[str, str] | None = None,
        expected_generation: str | None = None,
        expected_registration: tuple[str, str] | None = None,
    ) -> None:
        if expected_registration is not None and (
            expected_worker is not None or expected_generation is not None
        ):
            raise ValueError("Select a private or a worker binding")
        self._socket_path = str(socket_path)
        self._token = token
        self._timeout_s = timeout_s
        self._max_retries = max(0, max_retries)
        self._retry_backoff_s = retry_backoff_s
        self._expected_worker = expected_worker
        self._expected_generation = expected_generation
        self._expected_registration = expected_registration

    @property
    def socket_path(self) -> str:
        """Return the target Unix socket path."""
        return self._socket_path

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        timeout_s: float | None = None,
        retry_transient: bool = True,
        require_object: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        """Perform one JSON HTTP/1.1 request over ``AF_UNIX`` with optional transient retries.

        Parameters
        ----------
        method
            HTTP method (``GET``, ``POST``, ``PUT``, ``PATCH``, ``DELETE``).
        path
            Request path beginning with ``/v1/...``.
        body
            Optional JSON-serializable request payload.
        timeout_s
            Optional per-request timeout override.
        retry_transient
            Whether to retry transient ``OSError`` / HTTP ``503`` responses.
            Web search requests always have a single attempt.
        require_object
            Reject an empty, malformed or non-object success reply.

        Returns
        -------
        tuple[int, dict[str, Any]]
            ``(status_code, parsed_json_object)``.
        """
        eff_timeout = self._timeout_s if timeout_s is None else timeout_s
        encoded = json.dumps(body).encode("utf-8") if body is not None else b""
        headers: dict[str, str] = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(encoded))
        if self._expected_worker:
            headers["X-Heming-Run"], headers["X-Heming-Agent"] = self._expected_worker
        if self._expected_generation is not None:
            headers["X-Heming-Generation"] = self._expected_generation
        if self._expected_registration is not None:
            headers["X-Heming-Run"], headers["X-Heming-Registration"] = (
                self._expected_registration
            )
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"

        may_retry = retry_transient and not path.startswith("/v1/websearch/")
        attempts = (1 + self._max_retries) if may_retry else 1
        last_exc: Exception | None = None

        for attempt in range(attempts):
            conn = UnixHTTPConnection(self._socket_path, timeout=eff_timeout)
            try:
                with suppress(BrokenPipeError):
                    conn.request(
                        method,
                        path,
                        body=encoded if body is not None else None,
                        headers=headers,
                    )
                resp = conn.getresponse()
                raw = resp.read()
                status = resp.status
            except (OSError, http.client.HTTPException) as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    time.sleep(self._retry_backoff_s * (2**attempt))
                    continue
                raise UnavailableError(
                    f"Transport error talking to {self._socket_path}: {exc}",
                    error_code="transport_error",
                ) from exc
            finally:
                conn.close()

            parsed: dict[str, Any]
            loaded: Any = None
            if raw:
                try:
                    loaded = json.loads(raw.decode("utf-8"))
                    parsed = loaded if isinstance(loaded, dict) else {"data": loaded}
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed = {"detail": raw.decode("utf-8", errors="replace")}
            else:
                parsed = {}

            if status == 503 and attempt + 1 < attempts:
                time.sleep(self._retry_backoff_s * (2**attempt))
                continue

            if status >= 400:
                error_code = str(parsed.get("error") or f"http_{status}")
                detail = str(parsed.get("detail") or error_code)
                error_class = {
                    401: AuthError,
                    403: AuthError,
                    404: NotFoundError,
                    409: ConflictError,
                    503: UnavailableError,
                }.get(status, HemingMgrError)
                retry = parsed.get("retry_after_seconds")
                provider = parsed.get("provider")
                raise error_class(
                    detail,
                    status_code=status,
                    error_code=error_code,
                    retry_after_seconds=retry
                    if type(retry) is int and retry >= 0
                    else None,
                    provider=provider if isinstance(provider, str) else None,
                )

            if require_object and (
                not 200 <= status < 300 or not isinstance(loaded, dict)
            ):
                raise HemingMgrError(
                    "Invalid JSON response", error_code="invalid_response"
                )

            return status, parsed

        raise UnavailableError(f"Request failed after retries: {last_exc}")

    # ------------------------------------------------------------------
    # Typed Endpoint Methods
    # ------------------------------------------------------------------

    def python_env(self, houmao_id: str) -> dict[str, Any]:
        """Read the caller's effective Python selection and invocation vectors."""
        return self.request(
            "GET",
            f"/v1/agents/{quote(houmao_id, safe='')}/python-env",
            require_object=True,
        )[1]

    def available_python_envs(self, houmao_id: str) -> dict[str, Any]:
        """List the environments of this run's bound projects."""
        return self.request(
            "GET",
            f"/v1/agents/{quote(houmao_id, safe='')}/python-env/available",
            require_object=True,
        )[1]

    def set_python_env(
        self, houmao_id: str, project: str, environment: str
    ) -> dict[str, Any]:
        """Persist the caller's choice without replaying an uncertain request."""
        return self.request(
            "PUT",
            f"/v1/agents/{quote(houmao_id, safe='')}/python-env",
            body={"project": project, "environment": environment},
            retry_transient=False,
            require_object=True,
        )[1]

    def reset_python_env(self, houmao_id: str) -> dict[str, Any]:
        """Clear the caller's preference and return the inherited selection."""
        return self.request(
            "DELETE",
            f"/v1/agents/{quote(houmao_id, safe='')}/python-env",
            retry_transient=False,
            require_object=True,
        )[1]

    def health(self) -> dict[str, Any]:
        """Call ``GET /v1/health``."""
        _, data = self.request("GET", "/v1/health")
        return data

    def status(self) -> dict[str, Any]:
        """Call ``GET /v1/status``."""
        _, data = self.request("GET", "/v1/status")
        return data

    def queue(self) -> dict[str, Any]:
        """Call ``GET /v1/queue``."""
        _, data = self.request("GET", "/v1/queue")
        return data

    def audit(self) -> dict[str, Any]:
        """Call ``GET /v1/audit`` (admin socket only)."""
        _, data = self.request("GET", "/v1/audit")
        return data

    def slots(self) -> dict[str, Any]:
        """Call ``GET /v1/slots``."""
        _, data = self.request("GET", "/v1/slots")
        return data

    def set_slot(self, name: str, capacity: int) -> dict[str, Any]:
        """Call ``PUT /v1/slots/{name}`` (admin socket only)."""
        _, data = self.request(
            "PUT", f"/v1/slots/{quote(name, safe='')}", body={"capacity": capacity}
        )
        return data

    def create_lease(
        self,
        *,
        role: str = "agent",
        resources: int = 0,
        resource_ids: Sequence[str] | None = None,
        eligible_resource_ids: Sequence[str] | None = None,
        exclude_resource_ids: Sequence[str] | None = None,
        strict: bool = False,
        idle_profile: IdleProfile = "normal",
        slots: Mapping[str, int] | None = None,
        wait_s: float | None = None,
        queue_timeout_s: float | None = None,
        claim_id: str | None = None,
        retry_of: str | None = None,
        nonblock: bool = False,
        ttl_s: float | None = None,
        note: str | None = None,
        pid: int | None = None,
        start_ticks: int | None = None,
        boot_id: str | None = None,
        holder: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Call ``POST /v1/leases`` and return ``(http_status, payload)``."""
        payload: dict[str, Any] = {
            "role": role,
            "resources": resources,
            "resource_ids": list(resource_ids) if resource_ids is not None else None,
            "eligible_resource_ids": (
                list(eligible_resource_ids)
                if eligible_resource_ids is not None
                else None
            ),
            "exclude_resource_ids": (
                list(exclude_resource_ids) if exclude_resource_ids is not None else None
            ),
            "strict": strict,
            "idle_profile": idle_profile,
            "slots": dict(slots) if slots is not None else None,
            "wait_s": wait_s,
            "nonblock": nonblock,
            "ttl_s": ttl_s,
            "note": note,
            "pid": pid,
            "start_ticks": start_ticks,
            "boot_id": boot_id,
        }
        if queue_timeout_s is not None:
            payload["queue_timeout_s"] = queue_timeout_s
        if claim_id is not None:
            payload["claim_id"] = claim_id
        if retry_of is not None:
            payload["retry_of"] = retry_of
        if holder is not None:
            payload["holder"] = holder
        if metadata is not None:
            payload["metadata"] = dict(metadata)
        return self.request("POST", "/v1/leases", body=payload, retry_transient=False)

    def acquire_lease(
        self,
        *,
        role: str = "agent",
        resources: int = 0,
        resource_ids: Sequence[str] | None = None,
        eligible_resource_ids: Sequence[str] | None = None,
        exclude_resource_ids: Sequence[str] | None = None,
        strict: bool = False,
        idle_profile: IdleProfile = "normal",
        slots: Mapping[str, int] | None = None,
        wait_s: float | None = None,
        retry_of: str | None = None,
        nonblock: bool = False,
        ttl_s: float | None = None,
        note: str | None = None,
        pid: int | None = None,
        start_ticks: int | None = None,
        boot_id: str | None = None,
        holder: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        poll_interval_s: float = 0.2,
    ) -> dict[str, Any]:
        """Wait on one authenticated claim until the authority decides its outcome."""
        if wait_s is not None and (not math.isfinite(wait_s) or wait_s < 0):
            raise ValueError("Wait must be finite and non-negative")
        immediate = nonblock or wait_s == 0
        key = uuid4().hex
        lease_id: str | None = None
        reconnect_until: float | None = None
        install = threading.current_thread() is threading.main_thread()

        def interrupt(signum: int, frame: object) -> None:
            del frame
            raise SystemExit(128 + signum)

        if install:
            previous = signal.signal(signal.SIGTERM, interrupt)
        try:
            while True:
                try:
                    if lease_id is None:
                        _, data = self.create_lease(
                            role=role,
                            resources=resources,
                            resource_ids=resource_ids,
                            eligible_resource_ids=eligible_resource_ids,
                            exclude_resource_ids=exclude_resource_ids,
                            strict=strict,
                            idle_profile=idle_profile,
                            slots=slots,
                            claim_id=key,
                            retry_of=retry_of,
                            wait_s=0,
                            queue_timeout_s=None if immediate else wait_s,
                            nonblock=immediate,
                            ttl_s=ttl_s,
                            note=note,
                            pid=pid,
                            start_ticks=start_ticks,
                            boot_id=boot_id,
                            holder=holder,
                            metadata=metadata,
                        )
                        lease_id = str(data["lease_id"])
                        if (
                            data.get("queue_expires_at") is not None
                            and data.get("enqueued_at") is not None
                        ):
                            reconnect_until = time.monotonic() + max(
                                0, data["queue_expires_at"] - data["enqueued_at"]
                            )
                    else:
                        data = self.get_lease(lease_id)
                except UnavailableError as exc:
                    now = time.monotonic()
                    if reconnect_until is None:
                        if isinstance(
                            exc.__cause__, (FileNotFoundError, ConnectionRefusedError)
                        ):
                            raise
                        reconnect_until = now + max(
                            self._timeout_s * (self._max_retries + 1), wait_s or 0
                        )
                    elif now >= reconnect_until:
                        raise UnavailableError(
                            f"Cannot verify claim {key} (lease {lease_id or 'pending'}). "
                            "Reconcile the original claim before requesting another.",
                            error_code="claim_uncertain",
                        ) from exc
                    time.sleep(poll_interval_s)
                    continue
                _check_recovery_hold(data)
                status = data.get("status")
                if status == "granted":
                    return data
                if status != "queued":
                    code = data.get("end_reason") or "cancelled"
                    if (
                        status == "expired"
                        and ttl_s is not None
                        and code != "authorization_lost"
                    ):
                        code = "reservation_expired"
                    raise ConflictError(
                        f"Lease {lease_id} ended with status={status}",
                        status_code=409,
                        error_code=code,
                    )
                time.sleep(poll_interval_s)
        except (KeyboardInterrupt, SystemExit) as exc:
            try:
                if lease_id:
                    self.cancel_lease(lease_id)
                else:
                    self.request("DELETE", f"/v1/claims/{key}")
            except HemingMgrError:
                raise UnavailableError(
                    f"Cancellation uncertain for claim {key} (lease {lease_id or 'pending'}). "
                    "Reconcile the original claim before requesting another.",
                    error_code="cancellation_uncertain",
                ) from exc
            raise
        finally:
            if install:
                signal.signal(signal.SIGTERM, previous)

    def get_lease(self, lease_id: str) -> dict[str, Any]:
        """Call ``GET /v1/leases/{lease_id}``."""
        _, data = self.request("GET", f"/v1/leases/{quote(lease_id, safe='')}")
        return data

    def heartbeat(
        self,
        lease_id: str,
        *,
        check_contention: bool = False,
        known_pids: Sequence[int] | None = None,
        pid: int | None = None,
        start_ticks: int | None = None,
        boot_id: str | None = None,
    ) -> dict[str, Any]:
        """Call ``POST /v1/leases/{lease_id}/heartbeat``."""
        payload: dict[str, Any] = {
            "check_contention": check_contention,
            "known_pids": list(known_pids) if known_pids is not None else None,
        }
        if pid is not None:
            payload["pid"] = pid
        if start_ticks is not None:
            payload["start_ticks"] = start_ticks
        if boot_id is not None:
            payload["boot_id"] = boot_id
        _, data = self.request(
            "POST",
            f"/v1/leases/{quote(lease_id, safe='')}/heartbeat",
            body=payload,
        )
        return data

    def report_contention(
        self,
        lease_id: str,
        *,
        resource_ids: Sequence[str] | None = None,
        reason: str = "external_contention",
        cooldown_s: float | None = None,
    ) -> dict[str, Any]:
        """Call ``POST /v1/leases/{lease_id}/contention``."""
        payload: dict[str, Any] = {
            "resource_ids": list(resource_ids) if resource_ids is not None else None,
            "reason": reason,
            "cooldown_s": cooldown_s,
        }
        _, data = self.request(
            "POST",
            f"/v1/leases/{quote(lease_id, safe='')}/contention",
            body=payload,
        )
        return data

    def release_lease(
        self,
        lease_id: str,
        *,
        quality: Quality = "good",
        cleanup_uncertain: bool = False,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Call ``POST /v1/leases/{lease_id}/release``."""
        payload: dict[str, Any] = {
            "quality": quality,
            "cleanup_uncertain": cleanup_uncertain,
            "reason": reason,
        }
        _, data = self.request(
            "POST",
            f"/v1/leases/{quote(lease_id, safe='')}/release",
            body=payload,
        )
        return data

    def cancel_lease(self, lease_id: str) -> dict[str, Any]:
        """Call ``DELETE /v1/leases/{lease_id}``."""
        _, data = self.request("DELETE", f"/v1/leases/{quote(lease_id, safe='')}")
        return data

    def fence(
        self, resource_id: str, owner: str, *, reason: str = ""
    ) -> dict[str, Any]:
        """Call ``POST /v1/resources/{resource_id}/fences/{owner}`` (admin socket only)."""
        _, data = self.request(
            "POST",
            f"/v1/resources/{quote(resource_id, safe='')}/fences/{quote(owner, safe='')}",
            body={"reason": reason},
        )
        return data

    def unfence(self, resource_id: str, owner: str) -> dict[str, Any]:
        """Call ``DELETE /v1/resources/{resource_id}/fences/{owner}`` (admin socket only)."""
        _, data = self.request(
            "DELETE",
            f"/v1/resources/{quote(resource_id, safe='')}/fences/{quote(owner, safe='')}",
        )
        return data

    def lifecycle(self, action: str) -> dict[str, Any]:
        """Call ``POST /v1/lifecycle/{pause|resume|drain|stop}`` (admin socket only)."""
        _, data = self.request(
            "POST",
            f"/v1/lifecycle/{quote(action, safe='')}",
            body={},
            retry_transient=(action != "stop"),
        )
        return data
