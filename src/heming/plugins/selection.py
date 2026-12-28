"""Resolve approved release metadata before importing any managed extension."""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from importlib import metadata
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import Version

from .base import (
    ALL_ENTRY_POINT_GROUPS,
    EP_CLI_FLEET,
    EP_CLI_RUN,
    EP_FACILITIES,
    EP_HOOKS,
    EP_MGR_ROUTES,
    EP_PROVIDERS,
    EP_TASKS,
    PluginLoadError,
)
from .registry import PluginRegistry, _instantiate
from .tasks import ExtensionRef

RUN_GROUPS = (EP_FACILITIES, EP_CLI_RUN, EP_MGR_ROUTES)
HOST_GROUPS = (EP_FACILITIES, EP_HOOKS)
_ACTIVE: ContextVar[PluginRegistry | None] = ContextVar("heming_registry", default=None)
_CAPABILITIES = Path("/opt/heming/config/capabilities.json")


def managed_registry(
    refs: Iterable[ExtensionRef],
    *,
    groups: Iterable[str] = ALL_ENTRY_POINT_GROUPS,
    member: str | None = None,
) -> PluginRegistry:
    """Verify every applicable pin before loading its exact entry point.

    Parameters
    ----------
    refs
        Effective inventory from the protected operator plan.
    groups, member
        Consuming environment and optional member projection.
    """
    registry = PluginRegistry()
    registry._loaded_groups.update(ALL_ENTRY_POINT_GROUPS)
    seen = set()
    pending = []
    for ref in refs:
        identity = (ref.group, ref.name)
        if identity in seen:
            raise PluginLoadError(f"Duplicate extension {identity}")
        seen.add(identity)
        if ref.group not in groups or (
            member is not None and ref.members and member not in ref.members
        ):
            continue
        candidates = [
            ep for ep in metadata.entry_points(group=ref.group) if ep.name == ref.name
        ]
        if len(candidates) != 1:
            raise PluginLoadError(f"Missing or ambiguous extension {identity}")
        ep = candidates[0]
        dist = ep.dist
        if (
            not dist
            or canonicalize_name(dist.name) != canonicalize_name(ref.distribution)
            or Version(dist.version) != Version(ref.version)
        ):
            raise PluginLoadError(f"Incompatible distribution for {identity}")
        pending.append((ref, ep))
    for ref, ep in pending:
        try:
            plugin = _instantiate(ep.load(), ep.name, ref.group)
            registry._register_by_group(ref.group, plugin, replace=False)
        except Exception:  # noqa: BLE001 - redact arbitrary plugin import diagnostics.
            raise PluginLoadError(f"Cannot activate {ref.group}/{ref.name}") from None
        registry._selected.append((ref, plugin))
    registry.mgr_routes()
    registry.facility_topics()
    registry.facility_command_templates()
    return registry


def selected(
    runtime: dict[str, Any],
    groups: Iterable[str] = HOST_GROUPS,
    *,
    member: str | None = None,
) -> PluginRegistry:
    """Load only the consuming environment's approved task contributions."""
    return managed_registry(
        (ExtensionRef.model_validate(row) for row in runtime.get("extensions", [])),
        groups=groups,
        member=member,
    )


@contextmanager
def using_registry(registry: PluginRegistry) -> Iterator[PluginRegistry]:
    """Scope nested manager calls without mutating another run's registry."""
    token = _ACTIVE.set(registry)
    try:
        yield registry
    finally:
        _ACTIVE.reset(token)


def current_registry() -> PluginRegistry | None:
    """Read an explicit dispatch scope or an image's protected selection."""
    if (active := _ACTIVE.get()) is not None:
        return active
    path = _CAPABILITIES
    if not path.exists():
        path = Path("/etc/heming/extensions.json")
        if not path.exists():
            return None
    data = protected_selection(path)
    accounts = data.get("worker_accounts", {}).get("members", {})
    uid = os.geteuid()
    aid = next(
        (key for key, account in accounts.items() if account["uid"] == uid), None
    )
    if uid == data.get("worker_uid") and aid is None:
        aid = ""
    groups = (
        (*RUN_GROUPS, EP_CLI_FLEET, EP_PROVIDERS)
        if path == _CAPABILITIES
        else ALL_ENTRY_POINT_GROUPS
    )
    return selected(data, groups, member=aid)


def protected_selection(path: Path) -> dict[str, Any]:
    """Reject redirected or worker-writable image selections."""
    if (
        path.resolve() != path
        or path.stat().st_mode & 0o022
        or (path.stat().st_uid != 0 and not os.statvfs(path).f_flag & os.ST_RDONLY)
    ):
        raise PluginLoadError("Unsafe managed plugin inventory")
    return dict(json.loads(path.read_bytes()))


def native_pin() -> str | None:
    """Get the host's public preparation pin from the fixed image mount."""
    if not _CAPABILITIES.exists():
        return None
    pin = protected_selection(_CAPABILITIES).get("native_revision")
    if not isinstance(pin, str) or len(pin) != 64:
        raise ValueError("missing protected native revision")
    return pin


def verify_selection(
    refs: list[ExtensionRef],
    approved: list[ExtensionRef],
    task: str,
    providers: set[str],
    members: set[str],
) -> None:
    """Enforce the operator's release allowlist and actual selected identities."""
    if len(approved) != len(refs) or any(ref not in approved for ref in refs):
        raise ValueError("unapproved extension inventory")
    for ref in refs:
        if (
            set(ref.members) - members
            or (ref.group == EP_TASKS and ref.name != task)
            or (ref.group == EP_PROVIDERS and ref.name not in providers)
        ):
            raise ValueError("foreign extension or member selection")
    managed_registry(refs, groups=HOST_GROUPS)
