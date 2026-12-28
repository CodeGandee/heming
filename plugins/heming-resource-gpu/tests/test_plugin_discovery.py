"""Unit tests for Heming Layer 2 GPU plugin SPI discovery, facilities, and routes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from heming.mgr.catalog import command_catalog
from heming.mgr.config import ServeConfig
from heming.mgr.state import ClaimRequest, RunState
from heming.mgr.storage import ManagerStore
from heming.plugins import (
    DEFAULT_ROLE_PRIORITIES,
    EP_CLI_HOST,
    EP_CLI_RUN,
    EP_FACILITIES,
    EP_MGR_ROUTES,
    EP_RESOURCES,
    PluginRegistry,
    ResourceClaimSpec,
    RouteContext,
    RoutePermissionError,
    dispatch_route,
    match_route,
)
from heming_resource_gpu.plugin import (
    GpuFacilityPlugin,
    GpuHostCliPlugin,
    GpuMgrRoutePlugin,
    GpuResourceBackendPlugin,
    GpuRunCliPlugin,
)
from heming_resource_gpu.telemetry import FakeGPUProvider

_FORBIDDEN_TOKENS = (
    "rsikern",
    "rsi_kernel_study",
    "kernelbot",
    "judge",
    "oj_",
    "/run/rsi",
    "/etc/rsi",
    "/opt/rsi",
    "/var/lib/rsi",
)


def test_entrypoint_discovery_registers_all_gpu_plugins() -> None:
    """Verify ``PluginRegistry.load_entry_points()`` discovers all 5 GPU SPIs."""
    registry = PluginRegistry(include_builtins=True)
    loaded = registry.load_entry_points(
        groups=(EP_RESOURCES, EP_FACILITIES, EP_CLI_HOST, EP_CLI_RUN, EP_MGR_ROUTES)
    )
    assert loaded >= 5

    backend = registry.get_resource_backend("gpu")
    assert isinstance(backend, GpuResourceBackendPlugin)
    assert backend.kind == "gpu"

    priorities = registry.role_priorities()
    for role, prio in DEFAULT_ROLE_PRIORITIES.items():
        assert priorities[role] == prio
    assert priorities["reserved"] == 90
    assert registry.role_priorities({"training": 95})["training"] == 95

    facility_names = [f.name for f in registry.facilities()]
    assert "gpu" in facility_names
    topics = registry.facility_topics()
    assert {"gpu", "profile"} <= topics.keys()

    host_cli = {p.name: p for p in registry.cli_plugins("host")}
    run_cli = {p.name: p for p in registry.cli_plugins("run")}
    assert isinstance(host_cli["gpu"], GpuHostCliPlugin)
    assert isinstance(run_cli["gpu"], GpuRunCliPlugin)

    route_plugins = {p.name: p for p in registry.mgr_route_plugins()}
    assert isinstance(route_plugins["gpu"], GpuMgrRoutePlugin)


def test_facility_plugin_topics_commands_skills_and_validation() -> None:
    """Verify ``GpuFacilityPlugin`` topics, catalog merge, skill fragments, and rendering."""
    registry = PluginRegistry(include_builtins=True)
    plugin = GpuFacilityPlugin()
    registry.register_facility(plugin)

    catalog = command_catalog(registry)
    for cmd_name in (
        "gpu_status",
        "gpu_queue",
        "gpu_run",
        "gpu_profile",
        "gpu_reserve",
        "gpu_release",
    ):
        assert cmd_name in catalog["commands"]
        assert catalog["commands"][cmd_name][0] == "heming-run-mgr"

    fragments = registry.facility_skill_fragments()
    by_path = {frag.relative_path: frag for frag in fragments}
    assert set(by_path) == {"facilities/gpu.md", "facilities/profile.md"}
    for frag in fragments:
        text = frag.content.decode("utf-8")
        assert text.startswith("# ")
        for forbidden in _FORBIDDEN_TOKENS:
            assert forbidden not in text.lower()

    plugin.validate_member_fields(
        {
            "allow_yellow": False,
            "eligible_gpus": ["GPU-00000000-0000-0000-0000-000000000000"],
        },
        phase="active",
    )
    with pytest.raises(ValueError, match="allow_yellow"):
        plugin.validate_member_fields({"allow_yellow": "yes"}, phase="active")
    with pytest.raises(ValueError, match="eligible_gpus"):
        plugin.validate_member_fields({"eligible_gpus": "GPU-0"}, phase="active")

    rendered_gpu = plugin.render_topic(
        "gpu", {"eligible_gpus": ["GPU-0"], "allow_yellow": True}
    )
    assert rendered_gpu is not None and "GPU-0" in rendered_gpu
    assert ".heming/heming-run-mgr.yaml" in rendered_gpu
    rendered_prof = plugin.render_topic("profile", {"profilers": ["nsys"]})
    assert rendered_prof is not None and "nsys" in rendered_prof
    assert ".heming/heming-run-mgr.yaml" in rendered_prof
    assert plugin.render_topic("unknown", {}) is None


def test_resource_backend_integrates_with_core_run_state(tmp_path: Path) -> None:
    """Verify ``GpuResourceBackendPlugin`` works end-to-end inside core ``RunState``."""
    provider = FakeGPUProvider(gpu_count=2)
    backend = GpuResourceBackendPlugin(
        provider=provider, role_priorities={"reserved": 95, "benchmark": 85}
    )
    registry = PluginRegistry(include_builtins=True)
    registry.register_resource_backend(backend)

    cfg = ServeConfig(
        run_id="gpu-plugin-core-test",
        slots={"worker_slots": 2},
        resource_backend="gpu",
    )
    store = ManagerStore(tmp_path / "run", cfg)
    try:
        state = RunState(cfg, store=store, registry=registry)
        status = state.get_status()
        assert len(status["resources"]) == 2
        assert status["role_priorities"]["reserved"] == 95
        assert status["role_priorities"]["benchmark"] == 85

        code, grant = state.claim_lease(
            ClaimRequest(holder="agent-1", role="agent", resources=1)
        )
        assert code == 200
        assert len(grant["resource_ids"]) == 1
        assert grant["env"]["CUDA_VISIBLE_DEVICES"] == grant["resource_ids"][0]
        assert grant["env"]["HEMING_GPU_UUIDS"] == grant["resource_ids"][0]

        lease_id = grant["lease_id"]
        rel = state.release_lease(lease_id, caller_id="agent-1", from_admin=False)
        assert rel["status"] == "released"
    finally:
        backend.close()
        store.close()


def test_resource_backend_direct_claim_fence_and_deadline() -> None:
    """Verify ``GpuResourceBackendPlugin`` direct claim, fence, unfence, and deadline."""
    provider = FakeGPUProvider(gpu_count=2)
    backend = GpuResourceBackendPlugin(provider=provider)
    units = backend.discover()
    assert len(units) == 2
    u0, u1 = units[0].unit_id, units[1].unit_id

    backend.fence(u0, "maintenance", "thermal check")
    assert backend.get_unit(u0) is not None
    assert backend.get_unit(u0).status == "FENCED"  # type: ignore[union-attr]

    alloc = backend.claim(
        ResourceClaimSpec(lease_id="lease-1", holder="agent-1", role="agent", count=1)
    )
    assert alloc.unit_ids == (u1,)
    assert alloc.env_vars["CUDA_VISIBLE_DEVICES"] == u1

    with pytest.raises(RuntimeError, match="Insufficient idle GPUs"):
        backend.claim(
            ResourceClaimSpec(
                lease_id="lease-2", holder="agent-2", role="agent", count=1
            )
        )

    settled = backend.on_deadline("lease-1", alloc)
    assert settled["settled"] is True
    released = backend.release("lease-1", alloc, reason="completed")
    assert released["released"] is True

    backend.unfence(u0, "maintenance")
    assert backend.get_unit(u0).status == "IDLE"  # type: ignore[union-attr]
    backend.close()


def test_mgr_route_plugin_dispatch_and_scope_isolation() -> None:
    """Verify ``GpuMgrRoutePlugin`` routes, admin-only fence checks, and redaction."""
    provider = FakeGPUProvider(gpu_count=2)
    backend = GpuResourceBackendPlugin(provider=provider)
    u0 = backend.discover()[0].unit_id
    route_plugin = GpuMgrRoutePlugin()
    routes = route_plugin.routes()

    def call(
        method: str,
        path: str,
        *,
        scope: Any = "admin",
        body: dict[str, Any] | None = None,
    ) -> Any:
        matched = match_route(routes, method, path)
        assert matched is not None
        route, params = matched
        ctx = RouteContext(
            method=method,
            path=path,
            query={},
            params=params,
            scope=scope,
            caller="admin" if scope == "admin" else "agent-1",
            body=body or {},
            service=backend,
        )
        return dispatch_route(route, ctx)

    resp = call("GET", "/v1/gpus", scope="agent")
    assert resp.status_code == 200
    assert resp.payload["count"] == 2

    status_resp = call("GET", "/v1/gpus/status", scope="admin")
    assert status_resp.status_code == 200
    assert status_resp.payload["total_units"] == 2

    # Admin-only routes must fail closed on agent socket
    with pytest.raises(RoutePermissionError):
        call("GET", "/v1/gpus/audit", scope="agent")
    with pytest.raises(RoutePermissionError):
        call(
            "POST",
            f"/v1/gpus/{u0}/fences/watchdog",
            scope="agent",
            body={"reason": "repair"},
        )

    fence_resp = call(
        "POST",
        f"/v1/gpus/{u0}/fences/watchdog",
        scope="admin",
        body={"reason": "private host path /var/log/x"},
    )
    assert fence_resp.status_code == 200
    assert fence_resp.payload["fenced"] is True

    # Agent view redacts operator fence text to "held"
    agent_gpu = call("GET", f"/v1/gpus/{u0}", scope="agent")
    assert agent_gpu.status_code == 200
    assert agent_gpu.payload["fences"] == {"watchdog": "held"}

    audit_resp = call("GET", "/v1/gpus/audit", scope="admin")
    assert audit_resp.status_code == 200
    assert len(audit_resp.payload["devices"]) == 2

    unfence_resp = call("DELETE", f"/v1/gpus/{u0}/fences/watchdog", scope="admin")
    assert unfence_resp.status_code == 200
    assert unfence_resp.payload["fenced"] is False

    missing = call("GET", "/v1/gpus/GPU-nonexistent", scope="agent")
    assert missing.status_code == 404
