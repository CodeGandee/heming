"""HTTP/1.1-over-Unix-domain-socket client for the Heming manager admin service."""

from __future__ import annotations

import http.client
import json
import os
import socket
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from heming._run_credentials import bound_admin_token

DEFAULT_TIMEOUT_S = 10.0
DEFAULT_RETRY_BUDGET_S = 18.0
DEFAULT_BACKOFF_S: tuple[float, ...] = (0.25, 0.5)
MAX_RESPONSE_BYTES = 1024 * 1024
FENCE_OWNER = "watchdog"


class HemingMgrAdminError(RuntimeError):
    """Report a failed or rejected request to the Heming manager admin socket.

    Attributes
    ----------
    status_code : int or None
        HTTP status code returned by the manager, or ``None`` for transport and
        decode failures.
    error_code : str or None
        Structured error code parsed from the response body, if present.
    """

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code

    @property
    def is_permanent(self) -> bool:
        """Return whether the failure is a non-retryable client rejection.

        Returns
        -------
        bool
            ``True`` for HTTP 4xx errors (which indicate invalid device UUIDs,
            missing resources, conflicts, or authorization errors), ``False``
            for transport errors and 5xx/503 transient failures.
        """
        return self.status_code is not None and 400 <= self.status_code < 500


@dataclass(frozen=True)
class FenceResult:
    """Confirmed response from fencing a physical GPU under owner ``watchdog``.

    Attributes
    ----------
    gpu_uuid : str
        Physical GPU UUID confirmed by the manager.
    owner : str
        Fence owner recorded by the manager (always ``"watchdog"``).
    fenced : bool
        Whether the GPU is currently fenced.
    lease_active : bool
        Whether an active lease still holds the GPU and must drain before repair.
    fences : dict[str, str]
        All active fence owners and their reasons on this GPU.
    signal_error : str or None
        Optional non-fatal VRAM signal teardown error reported by the manager.
    """

    gpu_uuid: str
    owner: str
    fenced: bool
    lease_active: bool
    fences: dict[str, str]
    signal_error: str | None


@dataclass(frozen=True)
class UnfenceResult:
    """Confirmed response from deleting Watchdog's fence on a physical GPU.

    Attributes
    ----------
    gpu_uuid : str
        Physical GPU UUID confirmed by the manager.
    owner : str
        Fence owner removed (always ``"watchdog"``).
    fenced : bool
        Whether any independent fence owners still hold the GPU fenced.
    remaining_owners : tuple[str, ...]
        Independent fence owners still active on this GPU (must exclude
        ``"watchdog"``).
    """

    gpu_uuid: str
    owner: str
    fenced: bool
    remaining_owners: tuple[str, ...]


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Stdlib ``http.client.HTTPConnection`` speaking over an ``AF_UNIX`` socket."""

    def __init__(self, socket_path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        """Open and connect the underlying Unix domain stream socket."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def _exchange(
    socket_path: str,
    method: str,
    path: str,
    payload: bytes | None,
    timeout_s: float,
) -> tuple[int, bytes]:
    """Perform a single HTTP/1.1 request/response exchange over ``AF_UNIX``."""
    headers: dict[str, str] = {
        "Host": "localhost",
        "Accept": "application/json",
        "Connection": "close",
    }
    # Only the trusted standalone campaign supervisor provides this selector.
    if run := os.environ.get("HEMING_MGR_ADMIN_RUN_DIR"):
        credential = bound_admin_token(Path(run), Path(socket_path))
        headers["Authorization"] = f"Bearer {credential}"
    if payload is not None:
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(payload))
    connection = _UnixHTTPConnection(socket_path, timeout=timeout_s)
    try:
        connection.request(method, path, body=payload, headers=headers)
        response = connection.getresponse()
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError("Oversized response from heming-run-mgr")
        return response.status, raw
    finally:
        connection.close()


def _parse_json_object(raw: bytes) -> dict[str, Any]:
    if not raw:
        raise ValueError("Empty response from heming-run-mgr")
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise TypeError("Expected JSON object from heming-run-mgr")
    return parsed


def _extract_error(raw: bytes) -> tuple[str | None, str | None]:
    try:
        body = _parse_json_object(raw)
    except (TypeError, ValueError, UnicodeDecodeError):
        return None, None
    error_code = body.get("error")
    message = (
        body.get("detail")
        if isinstance(body.get("detail"), str)
        else body.get("message")
    )
    return (
        error_code if isinstance(error_code, str) else None,
        message if isinstance(message, str) else None,
    )


class HemingMgrAdminClient:
    """Bounded HTTP/1.1-over-UDS client for ``heming-run-mgr`` admin operations.

    Parameters
    ----------
    socket_path : str or Path
        Filesystem path to ``heming-run-mgr``'s ``admin.sock``.
    timeout_s : float, optional
        Per-request socket timeout in seconds (default ``10.0``).
    backoff_s : Sequence[float], optional
        Retry sleep intervals in seconds for transient ``OSError`` / ``503``
        failures.
    retry_budget_s : float, optional
        Maximum cumulative time budget in seconds across all retry attempts.
    """

    def __init__(
        self,
        socket_path: str | Path,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        backoff_s: Sequence[float] = DEFAULT_BACKOFF_S,
        retry_budget_s: float = DEFAULT_RETRY_BUDGET_S,
    ) -> None:
        if timeout_s <= 0:
            raise ValueError("timeout_s must be positive")
        if retry_budget_s <= 0:
            raise ValueError("retry_budget_s must be positive")
        self.socket_path = str(socket_path)
        self.timeout_s = float(timeout_s)
        self.backoff_s = tuple(float(delay) for delay in backoff_s)
        self.retry_budget_s = float(retry_budget_s)

    def request(
        self,
        method: str,
        path: str,
        body: Mapping[str, object] | None = None,
        *,
        retryable: bool = True,
    ) -> dict[str, Any]:
        """Send one bounded JSON HTTP/1.1 request to ``heming-run-mgr`` over ``AF_UNIX``.

        Parameters
        ----------
        method : str
            HTTP method (``"GET"``, ``"POST"``, or ``"DELETE"``).
        path : str
            Absolute URL path starting with ``/v1/``.
        body : Mapping[str, object] or None, optional
            Optional JSON object request payload.
        retryable : bool, optional
            Whether transient transport failures and HTTP 503 responses are
            retried within the configured retry budget.

        Returns
        -------
        dict[str, Any]
            Decoded JSON response object.

        Raises
        ------
        HemingMgrAdminError
            If the request fails, times out, returns a non-2xx status, or
            yields an invalid JSON payload.
        """
        payload: bytes | None = None
        if body is not None:
            try:
                payload = json.dumps(
                    dict(body), allow_nan=False, separators=(",", ":")
                ).encode("utf-8")
            except (TypeError, ValueError):
                raise HemingMgrAdminError(
                    "Cannot encode heming-run-mgr request body"
                ) from None

        delays = self.backoff_s if retryable else ()
        deadline = time.monotonic() + self.retry_budget_s
        last_error: HemingMgrAdminError | None = None

        for attempt in range(len(delays) + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                status, raw = _exchange(
                    self.socket_path,
                    method,
                    path,
                    payload,
                    min(self.timeout_s, remaining),
                )
            except (OSError, http.client.HTTPException) as exc:
                last_error = HemingMgrAdminError(
                    f"heming-run-mgr transport error: {exc}"
                )
            except ValueError as exc:
                raise HemingMgrAdminError(
                    f"Invalid heming-run-mgr response: {exc}"
                ) from None
            else:
                if status == 503:
                    error_code, message = _extract_error(raw)
                    last_error = HemingMgrAdminError(
                        message or "heming-run-mgr temporarily unavailable",
                        status_code=503,
                        error_code=error_code or "unavailable",
                    )
                elif not 200 <= status < 300:
                    error_code, message = _extract_error(raw)
                    detail = message or error_code or f"HTTP {status}"
                    raise HemingMgrAdminError(
                        f"heming-run-mgr rejected {method} {path}: {detail}",
                        status_code=status,
                        error_code=error_code,
                    )
                else:
                    try:
                        return _parse_json_object(raw)
                    except (TypeError, ValueError, UnicodeDecodeError) as exc:
                        raise HemingMgrAdminError(
                            f"Malformed JSON from heming-run-mgr: {exc}"
                        ) from None

            if attempt == len(delays) or time.monotonic() + delays[attempt] >= deadline:
                break
            time.sleep(delays[attempt])

        raise last_error or HemingMgrAdminError(
            f"Cannot complete heming-run-mgr {method} {path}"
        )

    def health(self) -> dict[str, Any]:
        """Query ``GET /v1/health`` on ``heming-run-mgr``'s admin socket.

        Returns
        -------
        dict[str, Any]
            Health metadata containing ``service``, ``version``, ``run_id``,
            ``state``, and ``pid``.
        """
        reply = self.request("GET", "/v1/health")
        if (
            not isinstance(reply.get("service"), str)
            or not isinstance(reply.get("version"), str)
            or not isinstance(reply.get("run_id"), str)
            or not isinstance(reply.get("state"), str)
            or type(reply.get("pid")) is not int
        ):
            raise HemingMgrAdminError(
                "Malformed /v1/health response from heming-run-mgr"
            )
        return reply

    def status(self) -> dict[str, Any]:
        """Query ``GET /v1/status`` on ``heming-run-mgr``'s admin socket.

        Returns
        -------
        dict[str, Any]
            Current run state including per-GPU statuses, slots, and leases.
        """
        reply = self.request("GET", "/v1/status")
        if not isinstance(reply.get("gpus"), list) and not isinstance(
            reply.get("resources"), list
        ):
            raise HemingMgrAdminError(
                "Malformed /v1/status response from heming-run-mgr"
            )
        return reply

    def audit(self) -> dict[str, Any]:
        """Query ``GET /v1/audit`` on ``heming-run-mgr``'s admin socket.

        Returns
        -------
        dict[str, Any]
            Audit report containing ``run_id``, ``state``, and ``devices``.
        """
        reply = self.request("GET", "/v1/audit")
        devices = reply.get("devices")
        if (
            not isinstance(reply.get("run_id"), str)
            or not isinstance(reply.get("state"), str)
            or not isinstance(devices, list)
            or any(not isinstance(item, dict) for item in devices)
        ):
            raise HemingMgrAdminError(
                "Malformed /v1/audit response from heming-run-mgr"
            )
        return reply

    def fence_watchdog(self, gpu_uuid: str, reason: str) -> FenceResult:
        """Fence a physical GPU via ``POST /v1/gpus/{uuid}/fences/watchdog``.

        Parameters
        ----------
        gpu_uuid : str
            Full physical GPU UUID to fence.
        reason : str
            Human-readable Watchdog reason recorded on the fence.

        Returns
        -------
        FenceResult
            Confirmed fence state including whether an active lease must drain.
        """
        encoded_uuid = quote(gpu_uuid, safe="")
        reply = self.request(
            "POST",
            f"/v1/gpus/{encoded_uuid}/fences/{FENCE_OWNER}",
            {"reason": reason},
        )
        returned_uuid = reply.get("gpu_uuid")
        owner = reply.get("owner")
        fenced = reply.get("fenced")
        lease_active = reply.get("lease_active")
        fences = reply.get("fences")
        signal_error = reply.get("signal_error")
        if (
            not isinstance(returned_uuid, str)
            or returned_uuid.lower() != gpu_uuid.lower()
            or owner != FENCE_OWNER
            or fenced is not True
            or type(lease_active) is not bool
            or not isinstance(fences, dict)
            or FENCE_OWNER not in fences
            or any(
                not isinstance(k, str) or not isinstance(v, str)
                for k, v in fences.items()
            )
            or (signal_error is not None and not isinstance(signal_error, str))
        ):
            raise HemingMgrAdminError(
                "heming-run-mgr did not confirm watchdog fence and lease state"
            )
        return FenceResult(
            gpu_uuid=returned_uuid,
            owner=owner,
            fenced=True,
            lease_active=lease_active,
            fences=dict(fences),
            signal_error=signal_error,
        )

    def unfence_watchdog(self, gpu_uuid: str) -> UnfenceResult:
        """Clear Watchdog's fence via ``DELETE /v1/gpus/{uuid}/fences/watchdog``.

        Parameters
        ----------
        gpu_uuid : str
            Full physical GPU UUID whose ``watchdog`` fence should be removed.

        Returns
        -------
        UnfenceResult
            Confirmed unfence response including any remaining independent
            fence owners.
        """
        encoded_uuid = quote(gpu_uuid, safe="")
        reply = self.request(
            "DELETE",
            f"/v1/gpus/{encoded_uuid}/fences/{FENCE_OWNER}",
        )
        returned_uuid = reply.get("gpu_uuid")
        owner = reply.get("owner")
        fenced = reply.get("fenced")
        remaining = reply.get("remaining_owners")
        if (
            not isinstance(returned_uuid, str)
            or returned_uuid.lower() != gpu_uuid.lower()
            or owner != FENCE_OWNER
            or type(fenced) is not bool
            or not isinstance(remaining, list)
            or any(not isinstance(item, str) for item in remaining)
            or FENCE_OWNER in remaining
        ):
            raise HemingMgrAdminError(
                "heming-run-mgr did not confirm removal of the watchdog fence"
            )
        return UnfenceResult(
            gpu_uuid=returned_uuid,
            owner=owner,
            fenced=fenced,
            remaining_owners=tuple(remaining),
        )


def fence_gpu(
    socket_path: str | Path,
    gpu_uuid: str,
    reason: str,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> bool:
    """Fence a physical GPU under ``owner="watchdog"`` and report active leases.

    Parameters
    ----------
    socket_path : str or Path
        Filesystem path to ``heming-run-mgr``'s ``admin.sock``.
    gpu_uuid : str
        Full physical GPU UUID to fence.
    reason : str
        Watchdog's reason for withholding the GPU.
    timeout_s : float, optional
        Per-request socket timeout in seconds.

    Returns
    -------
    bool
        ``True`` if an active lease is still draining on the GPU.
    """
    return (
        HemingMgrAdminClient(socket_path, timeout_s=timeout_s)
        .fence_watchdog(gpu_uuid, reason)
        .lease_active
    )


def fence_gpu_detail(
    socket_path: str | Path,
    gpu_uuid: str,
    reason: str,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> FenceResult:
    """Fence a physical GPU under ``owner="watchdog"`` and return full details.

    Parameters
    ----------
    socket_path : str or Path
        Filesystem path to ``heming-run-mgr``'s ``admin.sock``.
    gpu_uuid : str
        Full physical GPU UUID to fence.
    reason : str
        Watchdog's reason for withholding the GPU.
    timeout_s : float, optional
        Per-request socket timeout in seconds.

    Returns
    -------
    FenceResult
        Full structured fence response from ``heming-run-mgr``.
    """
    return HemingMgrAdminClient(socket_path, timeout_s=timeout_s).fence_watchdog(
        gpu_uuid, reason
    )


def unfence_gpu(
    socket_path: str | Path,
    gpu_uuid: str,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> UnfenceResult:
    """Remove only Watchdog's fence from a verified physical GPU.

    Parameters
    ----------
    socket_path : str or Path
        Filesystem path to ``heming-run-mgr``'s ``admin.sock``.
    gpu_uuid : str
        Full physical GPU UUID with verified recovery.
    timeout_s : float, optional
        Per-request socket timeout in seconds.

    Returns
    -------
    UnfenceResult
        Confirmed unfence response including remaining independent owners.
    """
    return HemingMgrAdminClient(socket_path, timeout_s=timeout_s).unfence_watchdog(
        gpu_uuid
    )


def audit(
    socket_path: str | Path,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    """Read ``GET /v1/audit`` from ``heming-run-mgr``'s admin socket.

    Parameters
    ----------
    socket_path : str or Path
        Filesystem path to ``heming-run-mgr``'s ``admin.sock``.
    timeout_s : float, optional
        Per-request socket timeout in seconds.

    Returns
    -------
    dict[str, Any]
        Per-run device audit snapshot from ``heming-run-mgr``.
    """
    return HemingMgrAdminClient(socket_path, timeout_s=timeout_s).audit()


def health(
    socket_path: str | Path,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    """Read ``GET /v1/health`` from ``heming-run-mgr``'s admin socket.

    Parameters
    ----------
    socket_path : str or Path
        Filesystem path to ``heming-run-mgr``'s ``admin.sock``.
    timeout_s : float, optional
        Per-request socket timeout in seconds.

    Returns
    -------
    dict[str, Any]
        Service health status from ``heming-run-mgr``.
    """
    return HemingMgrAdminClient(socket_path, timeout_s=timeout_s).health()


def status(
    socket_path: str | Path,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    """Read ``GET /v1/status`` from ``heming-run-mgr``'s admin socket.

    Parameters
    ----------
    socket_path : str or Path
        Filesystem path to ``heming-run-mgr``'s ``admin.sock``.
    timeout_s : float, optional
        Per-request socket timeout in seconds.

    Returns
    -------
    dict[str, Any]
        Current run status snapshot from ``heming-run-mgr``.
    """
    return HemingMgrAdminClient(socket_path, timeout_s=timeout_s).status()
