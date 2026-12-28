"""Resolve operator GPU selectors once, before generating any runtime material."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from .models import RESERVED_ROLE, PinSpec
from .scheduling import GpuOrder, placement
from .telemetry import GPUProvider, NvidiaSmiProvider, TelemetryError

type Selector = int | str


class GpuSelectionError(ValueError):
    """Raised when operator GPU selection or pin resolution fails."""


class WorkerPreference(BaseModel):
    """An explicit ordinary booking preference for one logical worker."""

    model_config = ConfigDict(strict=True, extra="forbid")
    allow_yellow: bool


class ActorPools(BaseModel):
    """Operator GPU selectors in first-to-last rank order for each pool.

    Attributes
    ----------
    workers
        GPU indices or canonical UUIDs visible to ordinary workers.
    reserved
        GPU indices or canonical UUIDs eligible for the high-priority reserved role.
    reserved_exclusive
        Subset of ``reserved`` GPUs kept outside ordinary worker visibility.
    worker_overrides
        Optional per-worker yellow-admission booking overrides.
    """

    model_config = ConfigDict(strict=True, extra="forbid")
    workers: list[Selector]
    reserved: list[Selector] = Field(default_factory=list)
    reserved_exclusive: list[Selector] = Field(default_factory=list)
    worker_overrides: dict[str, WorkerPreference] = Field(default_factory=dict)


@dataclass(frozen=True)
class Selection:
    """Resolved physical GPU union, pins, orders, and descriptive index snapshot."""

    devices: tuple[str, ...]
    exclusions: tuple[str, ...]
    pins: dict[str, PinSpec]
    order: GpuOrder | None
    indices: dict[str, int]


def resolve_gpus(
    selectors: Sequence[Selector] | ActorPools,
    exclusions: Sequence[Selector],
    pins: Mapping[Selector, PinSpec],
    *,
    sealed_indices: Mapping[str, int] | None = None,
    provider: GPUProvider | None = None,
    reserved_role: str = RESERVED_ROLE,
) -> Selection:
    """Resolve GPU aliases consistently across pools, pins, and reservations.

    Parameters
    ----------
    selectors
        Operator selection list or structured ``ActorPools``.
    exclusions
        Independent GPU exclusions (indices or canonical UUIDs).
    pins
        Role or owner restrictions keyed by GPU selector.
    sealed_indices
        Original UUID-to-index mapping to use when replaying an existing plan.
    provider
        Optional ``GPUProvider`` override for index discovery (defaults to
        ``NvidiaSmiProvider``).
    reserved_role
        High-priority reserved role identifier (defaults to ``"reserved"``).

    Returns
    -------
    Selection
        Resolved physical GPU UUIDs, pins, order, and index snapshot.
    """
    inventory: dict[int, str] | None = None

    def resolve(selector: Selector) -> str:
        nonlocal inventory
        value = str(selector)
        if not (value.isascii() and value.isdecimal()):
            return value
        if inventory is None:
            if sealed_indices is None:
                active_provider = provider or NvidiaSmiProvider()
                try:
                    entries = active_provider.discover_gpus()
                except (OSError, TelemetryError) as exc:
                    raise GpuSelectionError(
                        "Cannot resolve GPU indices on this host"
                    ) from exc
            else:
                entries = [(index, uuid) for uuid, index in sealed_indices.items()]
            inventory = dict(entries)
            if len(inventory) != len(entries) or len(set(inventory.values())) != len(
                entries
            ):
                raise GpuSelectionError("Ambiguous GPU inventory on this host")
        if int(value) not in inventory:
            raise GpuSelectionError(f"Unknown GPU index {value}")
        return inventory[int(value)]

    excluded = tuple(map(resolve, exclusions))
    restrictions = {resolve(key): pin for key, pin in pins.items()}
    if len(restrictions) != len(pins):
        raise GpuSelectionError("Duplicate GPU pin")
    order = None
    if isinstance(selectors, ActorPools):
        workers = list(map(resolve, selectors.workers))
        reserved = list(map(resolve, selectors.reserved))
        order = GpuOrder(
            workers=workers,
            reserved=reserved,
            reserved_exclusive=sorted(map(resolve, selectors.reserved_exclusive)),
        )
        devices = tuple(dict.fromkeys([*workers, *reserved]))
        if set(devices).intersection(excluded):
            raise GpuSelectionError("Explicit GPU list conflicts with exclusions")
        for uuid in devices:
            if uuid not in restrictions:
                if uuid not in reserved:
                    restrictions[uuid] = PinSpec(role="agent")
                elif uuid not in workers:
                    restrictions[uuid] = PinSpec(role=reserved_role)
    else:
        devices = tuple(map(resolve, selectors))
    try:
        placement(
            devices, excluded, restrictions, order=order, reserved_role=reserved_role
        )
    except ValueError as exc:
        raise GpuSelectionError(f"Invalid GPU selection: {exc}") from exc
    indices: dict[str, int] = {}
    if inventory is not None:
        wanted = set(devices).union(excluded)
        indices = {u: i for i, u in inventory.items() if u in wanted}
        if indices.keys() != wanted:
            raise GpuSelectionError("Missing GPU UUID in target inventory")
    return Selection(devices, excluded, restrictions, order, indices)
