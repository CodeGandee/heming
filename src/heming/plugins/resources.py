"""Resource backend plugin SPI (``heming.resources``) and role priority defaults."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

DEFAULT_ROLE_PRIORITIES: Mapping[str, int] = MappingProxyType(
    {
        "admin": 100,
        "service": 80,
        "worker": 50,
        "agent": 50,
    }
)


class ResourceBusyError(RuntimeError):
    """Indicate temporary lack of capacity with no units held by the claim."""


@dataclass(frozen=True)
class ResourceUnit:
    """Snapshot of one managed physical or logical resource unit.

    Attributes
    ----------
    unit_id
        Canonical identifier for this resource unit.
    kind
        Backend resource kind (for example ``"accelerator"`` or ``"node"``).
    index
        Optional integer device index.
    status
        Current availability state (for example ``"IDLE"``, ``"LEASED"``,
        ``"FENCED"``).
    lease_id
        Active lease identifier when leased.
    holder
        Authenticated lease holder identity when leased.
    role
        Lease priority role when leased.
    fences
        Per-owner fence map ``{owner: reason}``.
    metadata
        Non-secret backend-specific telemetry or attributes.
    """

    unit_id: str
    kind: str
    index: int | None = None
    status: str = "IDLE"
    lease_id: str | None = None
    holder: str | None = None
    role: str | None = None
    fences: Mapping[str, str] = field(default_factory=dict)
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ResourceClaimSpec:
    """Parameters describing a resource backend claim request.

    Attributes
    ----------
    lease_id
        Unique identifier of the owning lease.
    holder
        Authenticated caller identity.
    role
        Requested lease priority role.
    count
        Exact number of distinct resource units to allocate.
    requested_ids
        Ordered candidate identifiers. When supplied, select only from this
        list, which may contain more entries than ``count``.
    eligible_ids
        Optional allow-list of eligible unit identifiers.
    exclude_ids
        Normalized unit identifiers excluded from consideration.
    options
        Backend-specific claim parameters (for example isolation or health options).
    """

    lease_id: str
    holder: str
    role: str
    count: int = 0
    requested_ids: tuple[str, ...] = ()
    eligible_ids: tuple[str, ...] | None = None
    exclude_ids: frozenset[str] = field(default_factory=frozenset)
    options: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ResourceAllocation:
    """Allocated resource units and environment bindings returned by a backend.

    Attributes
    ----------
    kind
        Resource backend kind that issued this allocation.
    unit_ids
        Ordered tuple of granted unit identifiers.
    env_vars
        Environment variables injected into supervised child workloads.
    metadata
        Non-secret allocation proof or health classification metadata.
    """

    kind: str
    unit_ids: tuple[str, ...]
    env_vars: Mapping[str, str] = field(default_factory=dict)
    metadata: Mapping[str, Any] = field(default_factory=dict)


@runtime_checkable
class ResourceBackendPlugin(Protocol):
    """SPI for pluggable hardware or exclusive resource lease backends."""

    @property
    def kind(self) -> str:
        """Return the unique resource kind handled by this backend."""
        ...

    def role_priorities(self) -> Mapping[str, int]:
        """Return optional extra lease role priorities contributed by this backend."""
        ...

    def discover(self) -> Sequence[ResourceUnit]:
        """Enumerate currently visible resource units managed by this backend."""
        ...

    def claim(self, request: ResourceClaimSpec) -> ResourceAllocation:
        """Allocate the requested count atomically, holding no units on failure.

        Raises
        ------
        ResourceBusyError
            Too few eligible units are currently available. A waiting claim
            may retry. Other exceptions terminate the claim.
        """
        ...

    def release(
        self,
        lease_id: str,
        allocation: ResourceAllocation,
        *,
        reason: str = "released",
    ) -> dict[str, Any]:
        """Clean up and return previously allocated resource units."""
        ...

    def fence(self, unit_id: str, owner: str, reason: str) -> None:
        """Apply an owner-scoped fence preventing new claims on ``unit_id``."""
        ...

    def unfence(self, unit_id: str, owner: str) -> None:
        """Remove an owner-scoped fence on ``unit_id``."""
        ...

    def status(self) -> dict[str, Any]:
        """Return a non-secret status summary for ``GET /v1/status``."""
        ...

    def on_deadline(
        self,
        lease_id: str,
        allocation: ResourceAllocation,
    ) -> dict[str, Any]:
        """Run backend-specific settlement when a lease or window deadline expires."""
        ...

    def close(self) -> None:
        """Release any background handles held by this backend."""
        ...


class BaseResourceBackendPlugin:
    """Convenience base class implementing optional ``ResourceBackendPlugin`` hooks.

    Parameters
    ----------
    kind
        Unique resource kind identifier.
    """

    def __init__(self, kind: str) -> None:
        self._kind = kind

    @property
    def kind(self) -> str:
        """Return the unique resource kind handled by this backend."""
        return self._kind

    def role_priorities(self) -> Mapping[str, int]:
        """Return no additional lease roles by default."""
        return {}

    def on_deadline(
        self,
        lease_id: str,
        allocation: ResourceAllocation,
    ) -> dict[str, Any]:
        """Return empty settlement metadata by default."""
        del lease_id, allocation
        return {}

    def close(self) -> None:
        """Perform no-op shutdown by default."""
