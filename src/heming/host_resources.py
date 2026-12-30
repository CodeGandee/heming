"""Scoped client for the host's persistent resource service.

The facade and task services use a single, read-only socket directory. Only
the deployment operator receives the administrative endpoint.
"""

from __future__ import annotations

import hashlib
import json
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

type Document = dict[str, Any]
type Name = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.:@-]{0,191}$")]
type Count = Annotated[int, Field(gt=0, le=1_000_000)]
SOCKET = Path("/run/heming/resources/host.sock")


class ResourceError(RuntimeError):
    """Report an unavailable provider, rejected attachment or invalid claim."""


class Delegation(BaseModel):
    """Operator-approved consumer scope for a separately owned allocation."""

    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, allow_inf_nan=False
    )
    owner: Name
    allocation_generation: Count
    participation: Name
    units: list[Name] = Field(min_length=1)
    expires: float = Field(gt=0)
    worker_uids: dict[Name, Count] = Field(min_length=1)


class ResourceLimit(BaseModel):
    """Protected per-role upper bound for one logical purpose."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    role: Name
    kind: Name
    purpose: Name
    pool: Name
    quantity: Count
    max_seconds: int = Field(default=3600, gt=0, le=31536000)
    delegation: Delegation | None = Field(
        default=None, exclude_if=lambda value: value is None
    )


class HostProvider(Protocol):
    """Optional service adapter owned by a hardware plugin.

    A provider issues its own durable leases. The generic ledger never
    allocates units for it.
    """

    kind: str

    def start(self) -> None:
        """Reopen the authoritative provider ledger and supervision."""
        ...

    def close(self) -> None:
        """Stop supervision without dropping unresolved work."""
        ...

    def available(self, registration: str, limit: ResourceLimit) -> int:
        """Validate the pinned pool and return the currently eligible count."""
        ...

    def released(self, registration: str, limit: ResourceLimit) -> bool:
        """Verify that the operator has released the original allocation."""
        ...

    def request(
        self, binding: Document, limit: ResourceLimit, request: Document
    ) -> Document:
        """Dispatch an authenticated, role-scoped provider operation."""
        ...


@runtime_checkable
class HostProviderFactory(Protocol):
    """Optional extension of a selected resource backend entry point."""

    def host_provider(self, root: Path, settings: Document) -> HostProvider:
        """Open one hardware authority on its existing private state root."""
        ...


def fingerprint(value: object) -> str:
    """Compute a stable non-authorizing request fingerprint."""
    return hashlib.sha256(
        json.dumps(value, allow_nan=False, sort_keys=True).encode()
    ).hexdigest()


def resource_call(path: Path, operation: str, **params: Any) -> Document:
    """Submit one bounded message and verify its response fingerprint.

    Raises
    ------
    ResourceError
        On a definitive refusal or uncertain transport. Mutations must be
        reconciled using the original key.
    """
    request = {"version": 1, "operation": operation, "params": params}
    try:
        wire = json.dumps(request, allow_nan=False).encode() + b"\n"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(10)
            conn.connect(str(path))
            conn.sendall(wire)
            with conn.makefile("rb") as reader:
                response = json.loads(reader.readline(8 * 1024 * 1024))
        if not isinstance(response, dict):
            raise TypeError
        if response.get("error") in ("denied", "conflict", "unavailable", "not_found"):
            raise ResourceError(response["error"])
        if response.get("fingerprint") != fingerprint(request) or not isinstance(
            response.get("result"), dict
        ):
            raise ValueError
        return response["result"]
    except (OSError, ValueError, TypeError, RecursionError):
        raise ResourceError("unavailable") from None


@dataclass(frozen=True)
class ResourceClient:
    """Access one role's scoped host endpoint using its current generation.

    Parameters
    ----------
    path
        Unix socket in the role's protected read-only mount.
    registration, role, generation
        Expected deployment scope. The host derives actual scope independently.
    """

    path: Path
    registration: str
    role: str
    generation: int

    def _call(self, operation: str, **params: Any) -> Document:
        return resource_call(
            self.path,
            operation,
            registration=self.registration,
            role=self.role,
            generation=self.generation,
            **params,
        )

    def provider(self, purpose: str, request: Document) -> Document:
        """Forward a provider-specific operation under one approved purpose."""
        return self._call("provider", purpose=purpose, request=request)

    def status(self) -> Document:
        """Check scoped access and contention without acquiring capacity."""
        return self._call("status")

    def lookup(self, owner: str, request_id: str) -> Document:
        """Reconcile the authoritative result for a stable member or job key."""
        return self._call("lookup", owner=owner, request_id=request_id)

    def release(self, owner: str, request_id: str) -> Document:
        """Return a logical slot after the trusted consumer has confirmed quiescence."""
        return self._call("release", owner=owner, request_id=request_id)

    def claim(
        self,
        purpose: str,
        owner: str,
        request_id: str,
        quantity: int,
        deadline: float,
        *,
        eligible: Callable[[], bool],
    ) -> Document:
        """Claim capacity under the original Unix deadline, rechecking delivery.

        Parameters
        ----------
        purpose, owner, request_id
            Bound purpose, authenticated member or job, and stable request key.
        quantity, deadline
            Atomic unit count and absolute expiry in seconds.
        eligible
            Live authorization and run-window check, repeated before delivery.
        """
        if not eligible() or time.time() >= deadline:
            raise ResourceError("denied")
        try:
            reply = self._call(
                "claim",
                owner=owner,
                request_id=request_id,
                purpose=purpose,
                quantity=quantity,
                deadline=deadline,
            )
        except ResourceError as exc:
            if str(exc) != "unavailable":
                raise
            reply = self.lookup(owner, request_id)
            if (reply["purpose"], reply["quantity"], reply["deadline"]) != (
                purpose,
                quantity,
                deadline,
            ):
                raise ResourceError("conflict") from None
        if reply["state"] == "granted":
            deliver = False
            try:
                deliver = eligible() and time.time() < reply["deadline"]
            finally:
                if not deliver:
                    self.release(owner, request_id)
            if not deliver:
                raise ResourceError("denied")
        return reply


def from_host_binding(host_binding: Document) -> ResourceClient | None:
    """Build a scoped client from protected role configuration, if requested."""
    if not host_binding:
        return None
    return ResourceClient(
        Path(host_binding.get("socket", SOCKET)),
        host_binding["registration"],
        host_binding["role"],
        host_binding["generation"],
    )


def _probe() -> None:
    """Check this role from the consumer's own mount and process namespace."""
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("registration")
    parser.add_argument("role")
    parser.add_argument("generation", type=int)
    args = parser.parse_args()
    try:
        result = ResourceClient(
            SOCKET, args.registration, args.role, args.generation
        ).status()
    except ResourceError:
        raise SystemExit("Host resource attachment unavailable") from None
    print(json.dumps({k: result[k] for k in ("authorized", "busy", "generation")}))


if __name__ == "__main__":
    _probe()
