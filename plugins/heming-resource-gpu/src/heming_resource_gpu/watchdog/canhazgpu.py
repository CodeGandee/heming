"""Talk to the configured host allocator over its operator socket."""

from __future__ import annotations

import json
import socket
import time
from collections.abc import Mapping

_VERSION = 1
_FRAME_LIMIT = 64 * 1024
_TIMEOUT_S = 10.0
_RETRY_BUDGET_S = 18.0
_BACKOFF_S = (0.25, 0.5)
_RETRYABLE = frozenset({"verify_grant", "fence", "unfence", "pool_status"})
_FENCE_OWNER = "watchdog"


class CanhazgpuError(RuntimeError):
    """The host allocator is unavailable or rejects the request."""


def _exchange(socket_path: str, message: bytes, timeout_s: float) -> object:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout_s)
        connection.connect(socket_path)
        connection.sendall(message)
        with connection.makefile("rb") as reader:
            line = reader.readline(_FRAME_LIMIT + 1)
    if not line:
        raise ConnectionError("Allocator closed without replying")
    if not line.endswith(b"\n") or len(line) > _FRAME_LIMIT:
        raise ValueError("Unterminated or oversized allocator response")
    return json.loads(line)


def call(
    socket_path: str, operation: str, params: Mapping[str, object]
) -> dict[str, object]:
    """Send one bounded request over the allocator's local JSON protocol.

    Parameters
    ----------
    socket_path
        Operator-configured host endpoint.
    operation
        Allocator operation name.
    params
        Operation-specific JSON fields.

    Returns
    -------
    dict[str, object]
        The allocator's result object.

    Raises
    ------
    CanhazgpuError
        The request failed or the allocator gave an invalid reply.
    """
    try:
        message = (
            json.dumps(
                {"version": _VERSION, "operation": operation, "params": dict(params)},
                allow_nan=False,
            ).encode()
            + b"\n"
        )
    except (TypeError, ValueError):
        raise CanhazgpuError("Cannot encode allocator request") from None

    delays = _BACKOFF_S if operation in _RETRYABLE else ()
    deadline = time.monotonic() + _RETRY_BUDGET_S
    for attempt in range(len(delays) + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            reply = _exchange(socket_path, message, min(_TIMEOUT_S, remaining))
        except OSError:
            pass
        except ValueError:
            break
        else:
            if (
                not isinstance(reply, dict)
                or type(reply.get("version")) is not int
                or reply["version"] != _VERSION
            ):
                break
            if reply.get("ok") is True and isinstance(reply.get("result"), dict):
                return reply["result"]
            if (
                reply.get("ok") is not False
                or reply.get("error") != "Service is stopping"
            ):
                break
        if attempt == len(delays) or time.monotonic() + delays[attempt] >= deadline:
            break
        time.sleep(delays[attempt])
    # A remote error could echo a private grant, so keep it out of receipts.
    raise CanhazgpuError("Cannot complete allocator request")


def fence_gpu(socket_path: str, gpu_uuid: str, reason: str) -> bool:
    """Fence a physical GPU without revoking its current grant.

    Parameters
    ----------
    socket_path
        Trusted operator endpoint for the host allocator.
    gpu_uuid
        Full physical GPU UUID to fence.
    reason
        Watchdog's reason for withholding the GPU.

    Returns
    -------
    bool
        Whether an unsettled lease prevents physical maintenance.
    """
    reply = call(
        socket_path,
        "fence",
        {"gpu_uuid": gpu_uuid, "reason": reason, "owner": _FENCE_OWNER},
    )
    active = reply.get("lease_active")
    owners = reply.get("fence_owners")
    if (
        reply.get("gpu_uuid") != gpu_uuid
        or reply.get("status") != "FENCED"
        or not isinstance(owners, list)
        or _FENCE_OWNER not in owners
        or type(active) is not bool
    ):
        raise CanhazgpuError("The allocator did not confirm fencing and lease state")
    return active


def unfence_gpu(socket_path: str, gpu_uuid: str) -> None:
    """Remove only Watchdog's fence from a verified physical GPU.

    Parameters
    ----------
    socket_path
        Trusted operator endpoint for the host allocator.
    gpu_uuid
        Full physical GPU UUID with verified recovery.
    """
    reply = call(socket_path, "unfence", {"gpu_uuid": gpu_uuid, "owner": _FENCE_OWNER})
    owners = reply.get("fence_owners")
    if (
        reply.get("gpu_uuid") != gpu_uuid
        or not isinstance(owners, list)
        or _FENCE_OWNER in owners
    ):
        raise CanhazgpuError(
            "The allocator did not confirm removal of the Watchdog fence"
        )
