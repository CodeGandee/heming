"""Operator-only role plans for host-managed capacity."""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

from heming.host_resources import Document, ResourceError, fingerprint, resource_call
from heming.plugins.tasks import ResourceNeed

from .host_target import HostTarget
from .support_inputs import checked_path, require


def socket_dir(admin: Path, registration: str, role: str) -> Path:
    """Derive a stable private mount source without interpolating identifiers."""
    return admin.parent / fingerprint([registration, role])[:24]


def bind_resources(
    target: HostTarget, registration: str, needs: Iterable[ResourceNeed]
) -> dict[str, Document]:
    """Resolve portable needs offline against explicit operator ceilings."""
    bindings: dict[str, Document] = {}
    limits = {(limit.role, limit.purpose): limit for limit in target.host_resources}
    require(len(limits) == len(target.host_resources), "duplicate host resource policy")
    used: set[tuple[str, str]] = set()
    placed: set[str] = set()
    for need in needs:
        key = need.role, need.purpose
        limit = limits.get(key)
        projection = target.resource_placements.get(need.role)
        quantity = need.quantity
        if need.sizing != "fixed":
            if not projection and need.sizing == "optional-placement" and not limit:
                continue
            if (
                not projection
                or projection.kind != need.kind
                or projection.quantity < need.quantity
            ):
                raise ResourceError("missing or incompatible resource placement")
            quantity = projection.quantity
            placed.add(need.role)
            ids = projection.device_ids
            if ids and (
                need.role != "agent"
                or len(set(ids)) != len(ids)
                or len(ids) != quantity
            ):
                raise ResourceError("invalid worker device projection")
        if (
            not limit
            or key in used
            or limit.kind != need.kind
            or not 0 < quantity <= limit.quantity
        ):
            raise ResourceError("host resource policy mismatch")
        if grant := limit.delegation:
            require(
                need.role == "agent"
                and projection
                and projection.device_ids == grant.units
                and limit.quantity == quantity == len(set(grant.units)),
                "delegation device mismatch",
            )
        used.add(key)
        require(target.host_admin_socket is not None, "missing host resource service")
        admin = checked_path(target.host_admin_socket or "")
        directory = socket_dir(admin, registration, need.role)
        require(
            admin.name == "admin.sock"
            and len(os.fsencode(directory / "host.sock")) < 108,
            "invalid host socket",
        )
        require(
            target.resource_backend != limit.kind, "competing local resource backend"
        )
        binding = bindings.setdefault(
            need.role,
            {
                "admin_socket": str(admin),
                "directory": str(directory),
                "role": need.role,
                "registration": registration,
                "limits": [],
            },
        )
        binding["limits"].append({**limit.model_dump(), "quantity": quantity})
        if projection and need.sizing != "fixed":
            binding["placement"] = projection.model_dump(mode="json")
    if placed != target.resource_placements.keys():
        raise ResourceError("unexpected resource placement")
    return bindings


def _admin(binding: Document, operation: str, **params: object) -> Document:
    admin = Path(binding["admin_socket"])
    registration, role = binding["registration"], binding["role"]
    if socket_dir(admin, registration, role) != Path(binding["directory"]):
        raise ResourceError("registration directory mismatch")
    return resource_call(
        admin, operation, registration=registration, role=role, **params
    )


def prepare_resource(binding: Document) -> None:
    """Prepare the role socket directory before container creation, without admission."""
    _admin(binding, "register", limits=binding["limits"])


def attach_resource(
    binding: Document, generation: int, container_id: str, service_uid: int
) -> None:
    """Bind a verified live consumer to the host authority."""
    _admin(
        binding,
        "attach",
        generation=generation,
        container_id=container_id,
        service_uid=service_uid,
    )


def verify_resource(binding: Document, generation: int) -> Document:
    """Report authorization separately from available capacity."""
    return _admin(binding, "verify", generation=generation)


def revoke_resource(binding: Document, generation: int) -> None:
    """Close one generation without returning outstanding capacity."""
    _admin(binding, "revoke", generation=generation)


def retire_resource(binding: Document) -> bool:
    """Report final cleanup for the selected role independently of container state."""
    return bool(_admin(binding, "retire")["retired"])
