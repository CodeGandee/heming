"""Heming Layer 2 GPU plugin SPI implementations."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from collections.abc import Mapping, Sequence
from importlib import resources
from pathlib import Path
from typing import Any, Literal

import click

from heming.host_resources import HostProvider
from heming.plugins import (
    BaseCliPlugin,
    BaseFacilityPlugin,
    BaseResourceBackendPlugin,
    FacilityTopic,
    MgrRoute,
    ResourceAllocation,
    ResourceBusyError,
    ResourceClaimSpec,
    ResourceUnit,
    RouteContext,
    RouteResponse,
    SkillFragment,
)

from .cli_host import HOST_GPU_ERROR_DIAGNOSTICS, register_host_cli
from .cli_run import RUN_GPU_ERROR_DIAGNOSTICS, register_run_cli
from .models import RESERVED_ROLE, normalize_uuid
from .signaling import (
    NoopSignalBackend,
    SignalBackend,
    SignalController,
)
from .telemetry import (
    FakeGPUProvider,
    GPUProvider,
    NvidiaSmiProvider,
    TelemetryError,
    fleet_idle,
)


def _load_role_priority_overrides() -> dict[str, int]:
    """Read optional JSON role-priority overrides from ``HEMING_GPU_ROLE_PRIORITIES``."""
    defaults: dict[str, int] = {RESERVED_ROLE: 90}
    raw = os.environ.get("HEMING_GPU_ROLE_PRIORITIES")
    if not raw:
        return defaults
    parsed = json.loads(raw)
    if not isinstance(parsed, Mapping):
        raise TypeError("HEMING_GPU_ROLE_PRIORITIES must be a JSON object")
    for role, prio in parsed.items():
        if isinstance(prio, bool) or not isinstance(prio, int):
            raise TypeError(f"Invalid integer priority for role {role!r}")
        defaults[str(role)] = prio
    return defaults


def _default_provider() -> GPUProvider:
    """Build the default GPU telemetry provider (supports ``HEMING_GPU_SIMULATE``)."""
    simulated = os.environ.get("HEMING_GPU_SIMULATE")
    if simulated is not None and simulated.strip() != "":
        return FakeGPUProvider(gpu_count=max(0, int(simulated)))
    return NvidiaSmiProvider()


class GpuResourceBackendPlugin(BaseResourceBackendPlugin):
    """``ResourceBackendPlugin`` managing physical or simulated NVIDIA GPUs.

    Parameters
    ----------
    provider
        Optional ``GPUProvider`` implementation. Defaults to ``FakeGPUProvider``
        when ``HEMING_GPU_SIMULATE`` is set, otherwise ``NvidiaSmiProvider``.
    signal_backend
        Optional standby signaling backend (defaults to ``NoopSignalBackend``).
    role_priorities
        Optional extra lease role priority overrides (defaults to
        ``{"reserved": 90}`` plus any ``HEMING_GPU_ROLE_PRIORITIES`` JSON map).
    """

    def __init__(
        self,
        *,
        provider: GPUProvider | None = None,
        signal_backend: SignalBackend | None = None,
        role_priorities: Mapping[str, int] | None = None,
    ) -> None:
        super().__init__(kind="gpu")
        self._provider: GPUProvider = provider or _default_provider()
        self._signals = SignalController(signal_backend or NoopSignalBackend())
        self._extra_priorities: dict[str, int] = _load_role_priority_overrides()
        if role_priorities is not None:
            for role, prio in role_priorities.items():
                if isinstance(prio, bool) or not isinstance(prio, int):
                    raise TypeError(f"Invalid priority for role {role!r}")
                self._extra_priorities[str(role)] = prio
        self._lock = threading.RLock()
        self._units: dict[str, int] = {}
        self._fences: dict[str, dict[str, str]] = {}
        self._leases: dict[str, tuple[str, str, tuple[str, ...]]] = {}
        self._unit_lease: dict[str, str] = {}
        self._discovered = False

    @staticmethod
    def device_projection_v1(ids: list[str]) -> dict[str, Any]:
        """Select complete physical UUIDs and verify Docker's normalized device request."""
        if (
            not ids
            or len(set(ids)) != len(ids)
            or not all(
                re.fullmatch(r"GPU-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", v)
                for v in ids
            )
        ):
            raise ValueError("expected distinct physical GPU UUIDs")
        return {
            "args": ["--gpus", 'driver=nvidia,"device=' + ",".join(ids) + '"'],
            "request": {
                "Driver": "nvidia",
                "Count": 0,
                "DeviceIDs": ids,
                "Capabilities": [["gpu"]],
                "Options": {},
            },
            "probe": ["nvidia-smi", "--query-gpu=uuid", "--format=csv,noheader"],
        }

    @staticmethod
    def worker_adapter_v1(store: Any, guidance: Any, settings: dict[str, Any]) -> Any:
        """Route authenticated managed leases to the attached host only."""
        from .forward import ManagedLeases

        return ManagedLeases(store, guidance, settings)

    def host_provider(self, root: Path, settings: dict[str, Any]) -> HostProvider:
        """Serve physical requests through the existing persistent host authority."""
        from .host.provider import GpuHostProvider

        return GpuHostProvider(root, settings)

    def role_priorities(self) -> Mapping[str, int]:
        """Return configurable GPU lease role priorities (for example ``reserved``)."""
        return dict(self._extra_priorities)

    def _ensure_inventory_locked(self) -> None:
        if self._discovered:
            return
        try:
            discovered = self._provider.discover_gpus()
        except (OSError, TelemetryError):
            discovered = []
        for idx, uuid in discovered:
            self._units[uuid] = idx
            self._fences.setdefault(uuid, {})
        self._discovered = True

    def _snapshot_unit_locked(self, uuid: str, index: int) -> ResourceUnit:
        lease_id = self._unit_lease.get(uuid)
        holder: str | None = None
        role: str | None = None
        if lease_id is not None and lease_id in self._leases:
            holder, role, _ = self._leases[lease_id]
        fences = dict(self._fences.get(uuid, {}))
        if lease_id is not None:
            status = "LEASED"
        elif fences:
            status = "FENCED"
        else:
            status = "IDLE"
        return ResourceUnit(
            unit_id=uuid,
            kind=self.kind,
            index=index,
            status=status,
            lease_id=lease_id,
            holder=holder,
            role=role,
            fences=fences,
            metadata={"signal_bytes": self._signals.backend.active_bytes(uuid)},
        )

    def discover(self) -> Sequence[ResourceUnit]:
        """Enumerate currently visible GPUs managed by this backend."""
        with self._lock:
            self._ensure_inventory_locked()
            return tuple(
                self._snapshot_unit_locked(uuid, idx)
                for uuid, idx in sorted(self._units.items(), key=lambda kv: kv[1])
            )

    def get_unit(self, unit_id: str) -> ResourceUnit | None:
        """Inspect one managed GPU by canonical UUID or integer index."""
        with self._lock:
            self._ensure_inventory_locked()
            resolved = self._resolve_unit_locked(unit_id)
            if resolved is None:
                return None
            return self._snapshot_unit_locked(resolved, self._units[resolved])

    def _resolve_unit_locked(self, ref: str) -> str | None:
        stripped = ref.strip()
        if stripped.isdigit():
            idx = int(stripped)
            for uuid, unit_idx in self._units.items():
                if unit_idx == idx:
                    return uuid
            return None
        norm = normalize_uuid(stripped)
        for uuid in self._units:
            if normalize_uuid(uuid) == norm:
                return uuid
        return None

    def claim(self, request: ResourceClaimSpec) -> ResourceAllocation:
        """Allocate and prepare GPUs for one lease, checking fences and idleness."""
        if request.count <= 0:
            raise ValueError("GPU claim count must be positive")
        strict = bool(request.options.get("strict", False))
        idle_profile: Literal["normal", "strict"] = (
            "strict"
            if strict or request.options.get("idle_profile") == "strict"
            else "normal"
        )
        with self._lock:
            self._ensure_inventory_locked()
            candidates = [
                uuid for uuid, _ in sorted(self._units.items(), key=lambda kv: kv[1])
            ]
            if request.requested_ids:
                resolved_req: list[str] = []
                for ref in request.requested_ids:
                    match = self._resolve_unit_locked(ref)
                    if match is None:
                        raise ValueError(f"Unknown GPU identifier: {ref!r}")
                    if match not in resolved_req:
                        resolved_req.append(match)
                candidates = resolved_req
            if request.eligible_ids is not None:
                allow = {normalize_uuid(item) for item in request.eligible_ids}
                candidates = [u for u in candidates if normalize_uuid(u) in allow]
            excluded = {normalize_uuid(item) for item in request.exclude_ids}
            candidates = [
                u
                for u in candidates
                if normalize_uuid(u) not in excluded
                and u not in self._unit_lease
                and not self._fences.get(u)
            ]
            if len(candidates) < request.count:
                raise ResourceBusyError(
                    f"Insufficient idle GPUs: requested {request.count}, "
                    f"available {len(candidates)}"
                )

            since = time.monotonic()
            try:
                telemetry = self._provider.probe_all(candidates)
            except (OSError, TelemetryError) as exc:
                raise TelemetryError(
                    f"GPU telemetry unavailable for {idle_profile} claim"
                ) from exc

            selected: list[str] = []
            for uuid in candidates:
                if not fleet_idle(
                    telemetry.get(uuid),
                    uuid,
                    self._units[uuid],
                    since,
                    profile=idle_profile,
                ):
                    continue
                selected.append(uuid)
                if len(selected) == request.count:
                    break

            if len(selected) < request.count:
                raise ResourceBusyError(
                    f"Requested {request.count} idle GPU(s), but only "
                    f"{len(selected)} passed telemetry verification"
                )

            chosen = tuple(selected)
            for uuid in chosen:
                if self._signals.release_with_lock(uuid) is not None:
                    raise RuntimeError("GPU standby signal teardown failed")
            self._leases[request.lease_id] = (request.holder, request.role, chosen)
            for uuid in chosen:
                self._unit_lease[uuid] = request.lease_id

            visible = ",".join(chosen)
            return ResourceAllocation(
                kind=self.kind,
                unit_ids=chosen,
                env_vars={
                    "CUDA_VISIBLE_DEVICES": visible,
                    "HEMING_GPU_UUIDS": visible,
                },
                metadata={
                    "indices": [self._units[u] for u in chosen],
                    "strict": strict,
                    "idle_profile": idle_profile,
                    "role": request.role,
                    "holder": request.holder,
                },
            )

    def release(
        self,
        lease_id: str,
        allocation: ResourceAllocation,
        *,
        reason: str = "released",
    ) -> dict[str, Any]:
        """Release allocated GPUs back to the pool."""
        with self._lock:
            self._leases.pop(lease_id, None)
            for uuid in allocation.unit_ids:
                if self._unit_lease.get(uuid) == lease_id:
                    del self._unit_lease[uuid]
        return {
            "lease_id": lease_id,
            "unit_ids": list(allocation.unit_ids),
            "reason": reason,
            "released": True,
        }

    def fence(self, unit_id: str, owner: str, reason: str) -> None:
        """Apply an owner-scoped fence preventing new claims on ``unit_id``."""
        if not owner.strip():
            raise ValueError("Fence owner must be non-empty")
        with self._lock:
            self._ensure_inventory_locked()
            resolved = self._resolve_unit_locked(unit_id)
            if resolved is None:
                raise KeyError(f"Unknown GPU unit: {unit_id!r}")
            self._fences.setdefault(resolved, {})[owner] = reason
        self._signals.release_with_lock(resolved)

    def unfence(self, unit_id: str, owner: str) -> None:
        """Remove an owner-scoped fence on ``unit_id``."""
        with self._lock:
            self._ensure_inventory_locked()
            resolved = self._resolve_unit_locked(unit_id)
            if resolved is None:
                raise KeyError(f"Unknown GPU unit: {unit_id!r}")
            self._fences.get(resolved, {}).pop(owner, None)

    def status(self) -> dict[str, Any]:
        """Return a non-secret status summary for ``GET /v1/status`` and ``GET /v1/gpus/status``."""
        units = self.discover()
        return {
            "kind": self.kind,
            "total_units": len(units),
            "leased_units": sum(1 for u in units if u.status == "LEASED"),
            "fenced_units": sum(1 for u in units if u.status == "FENCED"),
            "idle_units": sum(1 for u in units if u.status == "IDLE"),
            "role_priorities": dict(self._extra_priorities),
            "units": [
                {
                    "uuid": u.unit_id,
                    "index": u.index,
                    "status": u.status,
                    "lease_id": u.lease_id,
                    "holder": u.holder,
                    "role": u.role,
                    "fences": dict(u.fences),
                    "metadata": dict(u.metadata),
                }
                for u in units
            ],
        }

    def audit(self) -> dict[str, Any]:
        """Return per-device GPU audit snapshot for admin inspection."""
        units = self.discover()
        return {
            "kind": self.kind,
            "devices": [
                {
                    "gpu_uuid": u.unit_id,
                    "index": u.index,
                    "status": u.status,
                    "lease_active": u.lease_id is not None,
                    "fences": dict(u.fences),
                }
                for u in units
            ],
        }

    def on_deadline(
        self,
        lease_id: str,
        allocation: ResourceAllocation,
    ) -> dict[str, Any]:
        """Settle GPU ownership cleanly when a lease or window deadline expires."""
        for uuid in allocation.unit_ids:
            self._signals.release_with_lock(uuid)
        return {
            "lease_id": lease_id,
            "unit_ids": list(allocation.unit_ids),
            "settled": True,
        }

    def close(self) -> None:
        """Release all standby signal handles held by this backend."""
        self._signals.release_all()


class GpuFacilityPlugin(BaseFacilityPlugin):
    """``FacilityPlugin`` contributing ``gpu`` and ``profile`` topics, commands, and skills."""

    def __init__(self) -> None:
        super().__init__(name="gpu")

    def topics(self) -> Sequence[FacilityTopic]:
        """Return worker guidance topics for GPU execution and strict profiling."""
        return (
            FacilityTopic(
                name="gpu",
                title="GPU execution",
                summary="Inspect GPU availability, reserve devices, and supervise local GPU workloads.",
            ),
            FacilityTopic(
                name="profile",
                title="Local GPU profiling",
                summary="Run strict-handoff local GPU profiling sessions with advertised profilers.",
            ),
        )

    def command_templates(self) -> Mapping[str, list[str]]:
        """Return GPU and profiling command catalog templates for ``heming-run-mgr``."""
        base = ["heming-run-mgr", "--config", "{manager_config}", "gpu"]
        return {
            "gpu_status": [*base, "status"],
            "gpu_queue": [*base, "queue"],
            "gpu_run": [*base, "run", "--receipt-path", "{receipt_path}", "--"],
            "gpu_profile": [
                *base,
                "run",
                "--profile",
                "--receipt-path",
                "{receipt_path}",
                "--",
            ],
            "gpu_reserve": [*base, "reserve", "--ttl", "{ttl}"],
            "gpu_release": [*base, "release", "{lease_id}"],
        }

    def skill_fragments(self) -> Sequence[SkillFragment]:
        """Return ``gpu.md`` and ``profile.md`` Markdown fragments for ``heming-agent-harness``."""
        assets_dir = resources.files("heming_resource_gpu").joinpath(
            "assets", "facilities"
        )
        gpu_bytes = assets_dir.joinpath("gpu.md").read_bytes()
        profile_bytes = assets_dir.joinpath("profile.md").read_bytes()
        return (
            SkillFragment(
                relative_path="facilities/gpu.md",
                content=gpu_bytes,
                facility_summary="Inspect GPU availability and supervise local GPU workloads.",
            ),
            SkillFragment(
                relative_path="facilities/profile.md",
                content=profile_bytes,
                facility_summary="Run strict-handoff local GPU profiling sessions.",
            ),
        )

    def validate_member_fields(
        self,
        member: Mapping[str, Any],
        *,
        phase: str,
    ) -> None:
        """Validate optional GPU extension fields on a published member record."""
        del phase
        if "allow_yellow" in member and type(member["allow_yellow"]) is not bool:
            raise ValueError("member field 'allow_yellow' must be a boolean")
        if "eligible_gpus" in member:
            raw = member["eligible_gpus"]
            if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
                raise ValueError(
                    "member field 'eligible_gpus' must be a list of strings"
                )
            if any(not isinstance(item, str) or not item.strip() for item in raw):
                raise ValueError(
                    "member field 'eligible_gpus' must contain non-empty strings"
                )
        if "gpu_profilers" in member:
            raw_prof = member["gpu_profilers"]
            if not isinstance(raw_prof, Sequence) or isinstance(raw_prof, (str, bytes)):
                raise ValueError(
                    "member field 'gpu_profilers' must be a list of strings"
                )
            if any(not isinstance(item, str) or not item.strip() for item in raw_prof):
                raise ValueError(
                    "member field 'gpu_profilers' must contain non-empty strings"
                )

    def render_topic(
        self,
        topic: str,
        context: Mapping[str, Any],
    ) -> str | None:
        """Render Markdown guidance for ``gpu`` and ``profile`` topics."""
        config_path = str(
            context.get("manager_config") or ".heming/heming-run-mgr.yaml"
        )
        if topic == "gpu":
            gpus = context.get("eligible_gpus")
            gpu_line = (
                ", ".join(str(g) for g in gpus)
                if isinstance(gpus, Sequence) and not isinstance(gpus, str) and gpus
                else "host-assigned pool"
            )
            allow_yellow = context.get("allow_yellow")
            yellow_text = (
                "enabled"
                if allow_yellow is True
                else "disabled"
                if allow_yellow is False
                else "default"
            )
            return (
                "# GPU execution\n\n"
                f"- Eligible GPUs: {gpu_line} (allow_yellow={yellow_text}).\n"
                f"- Inspect pool state: `heming-run-mgr --config {config_path} gpu status`.\n"
                f"- Run supervised workload: `heming-run-mgr --config {config_path} gpu run -- <command>`.\n"
            )
        if topic == "profile":
            profilers = context.get("profilers") or context.get("gpu_profilers")
            prof_line = (
                ", ".join(str(p) for p in profilers)
                if isinstance(profilers, Sequence)
                and not isinstance(profilers, str)
                and profilers
                else "nsys, ncu"
            )
            return (
                "# Local GPU profiling\n\n"
                f"- Advertised profilers: {prof_line}.\n"
                f"- Run strict-handoff profiling: `heming-run-mgr --config {config_path} gpu run --profile -- <profiler-command>`.\n"
            )
        return None


class GpuHostCliPlugin(BaseCliPlugin):
    """``CliPlugin`` mounting ``gpu`` and ``watchdog`` commands onto ``heming-host-mgr``."""

    def __init__(self) -> None:
        super().__init__(name="gpu", target="host")

    def register(self, group: click.Group) -> None:
        """Attach ``gpu`` and ``watchdog`` subgroups onto ``heming-host-mgr``."""
        register_host_cli(group)

    def error_diagnostics(self) -> Mapping[str, str]:
        """Return sanitized host GPU error remediation hints."""
        return dict(HOST_GPU_ERROR_DIAGNOSTICS)


class GpuRunCliPlugin(BaseCliPlugin):
    """``CliPlugin`` mounting ``gpu`` and ``watchdog`` commands onto ``heming-run-mgr``."""

    def __init__(self) -> None:
        super().__init__(name="gpu", target="run")

    def register(self, group: click.Group) -> None:
        """Attach ``gpu`` and ``watchdog`` subgroups onto ``heming-run-mgr``."""
        register_run_cli(group)

    def error_diagnostics(self) -> Mapping[str, str]:
        """Return sanitized run-level GPU error remediation hints."""
        return dict(RUN_GPU_ERROR_DIAGNOSTICS)


def _resolve_gpu_backend(service: Any) -> GpuResourceBackendPlugin | None:
    if isinstance(service, GpuResourceBackendPlugin):
        return service
    if service is None:
        return None
    direct = getattr(service, "resource_backend", None)
    if isinstance(direct, GpuResourceBackendPlugin):
        return direct
    state = getattr(service, "state", None)
    if state is not None:
        nested = getattr(state, "resource_backend", None)
        if isinstance(nested, GpuResourceBackendPlugin):
            return nested
    return None


def _resolve_state_obj(service: Any) -> Any:
    if service is None:
        return None
    if hasattr(service, "fence_resource") and hasattr(service, "unfence_resource"):
        return service
    state = getattr(service, "state", None)
    if state is not None and hasattr(state, "fence_resource"):
        return state
    return None


def _serialize_unit(unit: ResourceUnit, *, caller_scope: str) -> dict[str, Any]:
    fences = (
        dict(unit.fences)
        if caller_scope == "admin"
        else dict.fromkeys(unit.fences, "held")
    )
    return {
        "uuid": unit.unit_id,
        "index": unit.index,
        "kind": unit.kind,
        "status": unit.status,
        "lease_id": unit.lease_id,
        "holder": unit.holder,
        "role": unit.role,
        "fences": fences,
        "metadata": dict(unit.metadata),
    }


class GpuMgrRoutePlugin:
    """``MgrRoutePlugin`` exposing GPU inspection and admin fencing routes on UDS."""

    @property
    def name(self) -> str:
        """Return the unique route plugin identifier."""
        return "gpu"

    def routes(self) -> Sequence[MgrRoute]:
        """Return HTTP/UDS routes for GPU inventory, status, audit, and fencing."""
        return (
            MgrRoute(
                method="GET",
                path_pattern="/v1/gpus",
                scopes=frozenset({"agent", "admin"}),
                handler=self._list_gpus,
            ),
            MgrRoute(
                method="GET",
                path_pattern="/v1/gpus/status",
                scopes=frozenset({"agent", "admin"}),
                handler=self._gpu_status,
            ),
            MgrRoute(
                method="GET",
                path_pattern="/v1/gpus/audit",
                scopes=frozenset({"admin"}),
                handler=self._gpu_audit,
            ),
            MgrRoute(
                method="GET",
                path_pattern="/v1/gpus/{gpu_id}",
                scopes=frozenset({"agent", "admin"}),
                handler=self._get_gpu,
            ),
            MgrRoute(
                method="POST",
                path_pattern="/v1/gpus/{gpu_id}/fences/{owner}",
                scopes=frozenset({"admin"}),
                handler=self._fence_gpu,
                strict_json=True,
            ),
            MgrRoute(
                method="DELETE",
                path_pattern="/v1/gpus/{gpu_id}/fences/{owner}",
                scopes=frozenset({"admin"}),
                handler=self._unfence_gpu,
            ),
        )

    @staticmethod
    def _list_gpus(ctx: RouteContext) -> RouteResponse:
        backend = _resolve_gpu_backend(ctx.service)
        if backend is None:
            return RouteResponse(
                status_code=503,
                payload={"error": "gpu_backend_unavailable"},
            )
        units = backend.discover()
        return RouteResponse(
            status_code=200,
            payload={
                "gpus": [
                    _serialize_unit(unit, caller_scope=ctx.scope) for unit in units
                ],
                "count": len(units),
            },
        )

    @staticmethod
    def _gpu_status(ctx: RouteContext) -> RouteResponse:
        backend = _resolve_gpu_backend(ctx.service)
        if backend is None:
            return RouteResponse(
                status_code=503,
                payload={"error": "gpu_backend_unavailable"},
            )
        payload = backend.status()
        if ctx.scope != "admin":
            for unit in payload.get("units", []):
                unit["fences"] = dict.fromkeys(unit.get("fences", {}), "held")
        return RouteResponse(status_code=200, payload=payload)

    @staticmethod
    def _gpu_audit(ctx: RouteContext) -> RouteResponse:
        backend = _resolve_gpu_backend(ctx.service)
        if backend is None:
            return RouteResponse(
                status_code=503,
                payload={"error": "gpu_backend_unavailable"},
            )
        return RouteResponse(status_code=200, payload=backend.audit())

    @staticmethod
    def _get_gpu(ctx: RouteContext) -> RouteResponse:
        backend = _resolve_gpu_backend(ctx.service)
        if backend is None:
            return RouteResponse(
                status_code=503,
                payload={"error": "gpu_backend_unavailable"},
            )
        gpu_id = ctx.params["gpu_id"]
        unit = backend.get_unit(gpu_id)
        if unit is None:
            return RouteResponse(
                status_code=404,
                payload={"error": "gpu_not_found", "gpu_id": gpu_id},
            )
        return RouteResponse(
            status_code=200,
            payload=_serialize_unit(unit, caller_scope=ctx.scope),
        )

    @staticmethod
    def _fence_gpu(ctx: RouteContext) -> RouteResponse:
        backend = _resolve_gpu_backend(ctx.service)
        if backend is None:
            return RouteResponse(
                status_code=503,
                payload={"error": "gpu_backend_unavailable"},
            )
        gpu_id = ctx.params["gpu_id"]
        owner = ctx.params["owner"]
        reason = str(ctx.body.get("reason", ""))
        state_obj = _resolve_state_obj(ctx.service)
        try:
            if state_obj is not None:
                res = state_obj.fence_resource(gpu_id, owner, reason=reason)
                return RouteResponse(status_code=200, payload=dict(res))
            backend.fence(gpu_id, owner, reason)
        except KeyError:
            return RouteResponse(
                status_code=404,
                payload={"error": "gpu_not_found", "gpu_id": gpu_id},
            )
        except ValueError as exc:
            return RouteResponse(
                status_code=400,
                payload={"error": "invalid_request", "detail": str(exc)},
            )
        unit = backend.get_unit(gpu_id)
        assert unit is not None
        return RouteResponse(
            status_code=200,
            payload={
                "gpu_uuid": unit.unit_id,
                "owner": owner,
                "fenced": bool(unit.fences),
                "lease_active": unit.lease_id is not None,
                "fences": dict(unit.fences),
            },
        )

    @staticmethod
    def _unfence_gpu(ctx: RouteContext) -> RouteResponse:
        backend = _resolve_gpu_backend(ctx.service)
        if backend is None:
            return RouteResponse(
                status_code=503,
                payload={"error": "gpu_backend_unavailable"},
            )
        gpu_id = ctx.params["gpu_id"]
        owner = ctx.params["owner"]
        state_obj = _resolve_state_obj(ctx.service)
        try:
            if state_obj is not None:
                res = state_obj.unfence_resource(gpu_id, owner)
                return RouteResponse(status_code=200, payload=dict(res))
            backend.unfence(gpu_id, owner)
        except KeyError:
            return RouteResponse(
                status_code=404,
                payload={"error": "gpu_not_found", "gpu_id": gpu_id},
            )
        unit = backend.get_unit(gpu_id)
        assert unit is not None
        return RouteResponse(
            status_code=200,
            payload={
                "gpu_uuid": unit.unit_id,
                "owner": owner,
                "fenced": bool(unit.fences),
                "remaining_owners": sorted(unit.fences),
                "fences": dict(unit.fences),
            },
        )
