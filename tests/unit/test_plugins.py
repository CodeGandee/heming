"""Unit tests for Heming's 6 typed plugin SPIs and entry-point PluginRegistry."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from importlib import metadata
from pathlib import Path
from typing import Any

import click
import pytest
from click.testing import CliRunner

from heming.commands import ManagerGroup, mount_cli_plugins
from heming.plugins import (
    DEFAULT_ROLE_PRIORITIES,
    EP_CLI_FLEET,
    EP_CLI_RUN,
    EP_FACILITIES,
    EP_HOOKS,
    EP_MGR_ROUTES,
    EP_PROVIDERS,
    EP_RESOURCES,
    EP_TASKS,
    AuditCheckSpec,
    AuditFinding,
    BaseCliPlugin,
    BaseFacilityPlugin,
    BaseLifecycleAuditHook,
    BaseResourceBackendPlugin,
    BaseServiceProviderPlugin,
    BaseTaskPlugin,
    FacilityTopic,
    MgrRoute,
    PluginConflictError,
    PluginError,
    PluginLoadError,
    PluginRegistry,
    ResourceAllocation,
    ResourceClaimSpec,
    ResourceUnit,
    RouteContext,
    RoutePermissionError,
    RouteResponse,
    ServiceKindSpec,
    SkillFragment,
    dispatch_route,
    get_registry,
    match_route,
    reset_registry,
    set_registry,
)
from heming.service_bindings import ServiceBindings, checked_endpoint


@pytest.fixture(autouse=True)
def _isolated_registry() -> Any:
    """Restore a clean global registry around every test."""
    reset_registry()
    yield
    reset_registry()


# ---------------------------------------------------------------------------
# Sample plugin implementations for SPI tests
# ---------------------------------------------------------------------------


class _BenchmarkTaskPlugin(BaseTaskPlugin):
    def __init__(self) -> None:
        super().__init__(kind="benchmark", policy_section="benchmark_limits")

    def validate_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        services: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        data = super().validate_task(task_spec, services=services)
        if not isinstance(data.get("suite"), str) or not data["suite"]:
            raise ValueError("benchmark task requires non-empty suite")
        return data

    def freeze_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        source_root: Path | None = None,
        files: Mapping[str, bytes] | None = None,
    ) -> dict[str, Any]:
        validated = self.validate_task(task_spec)
        return {**validated, "frozen": True, "file_count": len(files or {})}

    def bind_task(
        self,
        frozen_spec: Mapping[str, Any],
        *,
        bindings: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {**frozen_spec, "bound_run": (bindings or {}).get("run_id", "")}

    def validate_policy(self, policy: Mapping[str, Any]) -> dict[str, Any]:
        data = super().validate_policy(policy)
        limit = data.get("max_submissions")
        if not isinstance(limit, int) or limit <= 0:
            raise ValueError("max_submissions must be a positive integer")
        return data

    def policy_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {"max_submissions": {"type": "integer", "minimum": 1}},
            "required": ["max_submissions"],
        }


class _TelemetryProviderPlugin(BaseServiceProviderPlugin):
    def __init__(self) -> None:
        super().__init__(
            ServiceKindSpec(
                kind="telemetry",
                service_names=("metrics",),
                allowed_schemes=frozenset({"https"}),
                requires_https=True,
                support_service_name="telemetry",
                internal_port=19000,
                client_port=9000,
                configured=True,
                worker_route_names=("telemetry",),
            )
        )

    def validate_consumer_view(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        view: Mapping[str, Any],
        *,
        effective_endpoint: str | None,
    ) -> None:
        del service_name, assignment
        if view.get("endpoint") != effective_endpoint:
            raise ValueError("metrics.endpoint disagrees with services.metrics")


class _AcceleratorFacilityPlugin(BaseFacilityPlugin):
    def __init__(self) -> None:
        super().__init__(name="accelerator")

    def topics(self) -> Sequence[FacilityTopic]:
        return (
            FacilityTopic(
                name="accelerator",
                title="Accelerator Pool",
                summary="Run workloads on leased accelerator devices.",
            ),
        )

    def command_templates(self) -> Mapping[str, list[str]]:
        return {
            "accel_status": [
                "heming-run-mgr",
                "--config",
                "{manager_config}",
                "accel",
                "status",
            ]
        }

    def skill_fragments(self) -> Sequence[SkillFragment]:
        return (
            SkillFragment(
                relative_path="facilities/accelerator.md",
                content=b"# Accelerator Facility\n\nLease exclusive devices.\n",
                facility_summary="Exclusive accelerator execution leases.",
            ),
        )

    def render_topic(self, topic: str, context: Mapping[str, Any]) -> str | None:
        if topic != "accelerator":
            return None
        return f"## Accelerator ({context.get('pool', 'default')})\n"


class _AcceleratorResourceBackend(BaseResourceBackendPlugin):
    def __init__(self) -> None:
        super().__init__(kind="accelerator")
        self._fences: dict[str, dict[str, str]] = {}
        self._leased: dict[str, str] = {}
        self.closed = False

    def role_priorities(self) -> Mapping[str, int]:
        return {"evaluator": 95}

    def discover(self) -> Sequence[ResourceUnit]:
        return (
            ResourceUnit(
                unit_id="accel-0",
                kind=self.kind,
                index=0,
                status="FENCED"
                if self._fences.get("accel-0")
                else ("LEASED" if "accel-0" in self._leased else "IDLE"),
                lease_id=self._leased.get("accel-0"),
                fences=dict(self._fences.get("accel-0", {})),
            ),
        )

    def claim(self, request: ResourceClaimSpec) -> ResourceAllocation:
        if "accel-0" in self._leased or self._fences.get("accel-0"):
            raise RuntimeError("no available accelerator")
        self._leased["accel-0"] = request.lease_id
        return ResourceAllocation(
            kind=self.kind,
            unit_ids=("accel-0",),
            env_vars={"HEMING_MGR_RESOURCE_IDS": "accel-0"},
            metadata={"holder": request.holder},
        )

    def release(
        self,
        lease_id: str,
        allocation: ResourceAllocation,
        *,
        reason: str = "released",
    ) -> dict[str, Any]:
        for unit_id in allocation.unit_ids:
            if self._leased.get(unit_id) == lease_id:
                del self._leased[unit_id]
        return {"released": list(allocation.unit_ids), "reason": reason}

    def fence(self, unit_id: str, owner: str, reason: str) -> None:
        self._fences.setdefault(unit_id, {})[owner] = reason

    def unfence(self, unit_id: str, owner: str) -> None:
        self._fences.get(unit_id, {}).pop(owner, None)

    def status(self) -> dict[str, Any]:
        return {"kind": self.kind, "units": len(self.discover())}

    def on_deadline(
        self,
        lease_id: str,
        allocation: ResourceAllocation,
    ) -> dict[str, Any]:
        return {"settled_lease": lease_id, "units": list(allocation.unit_ids)}

    def close(self) -> None:
        self.closed = True


class _DemoCliPlugin(BaseCliPlugin):
    def __init__(self, target: Any = "run") -> None:
        super().__init__(name="demo-cli", target=target)

    def register(self, group: click.Group) -> None:
        @group.command("demo-ping")
        @click.option("--fail", is_flag=True, default=False)
        @click.option("--json", "as_json", is_flag=True, default=False)
        def demo_ping(fail: bool, as_json: bool) -> None:
            del as_json
            if fail:
                raise click.ClickException("demo_device_busy")
            click.echo("pong")

    def error_diagnostics(self) -> Mapping[str, str]:
        return {
            "demo_device_busy": "Inspect demo pool occupancy before retrying.",
        }


class _DemoRoutePlugin:
    @property
    def name(self) -> str:
        return "demo-routes"

    def routes(self) -> Sequence[MgrRoute]:
        return (
            MgrRoute(
                method="GET",
                path_pattern="/v1/demo/units/{unit_id}",
                scopes=frozenset({"agent", "admin"}),
                handler=lambda ctx: RouteResponse(
                    status_code=200,
                    payload={
                        "unit_id": ctx.params["unit_id"],
                        "caller": ctx.caller,
                        "scope": ctx.scope,
                    },
                ),
            ),
            MgrRoute(
                method="POST",
                path_pattern="/v1/demo/units/{unit_id}/fence",
                scopes=frozenset({"admin"}),
                handler=lambda ctx: RouteResponse(
                    status_code=200,
                    payload={"fenced": ctx.params["unit_id"]},
                ),
            ),
        )


class _DemoAuditHook(BaseLifecycleAuditHook):
    def __init__(self) -> None:
        super().__init__(
            name="demo-audit",
            stages=frozenset({"qualification", "canary", "release_gate", "closeout"}),
        )

    def release_gate_checks(self) -> Sequence[AuditCheckSpec]:
        return (
            AuditCheckSpec(
                check_id="demo.custom_preflight",
                guide="demo-guide.md",
                section="Preflight",
                description="Verify custom domain preflight invariants.",
            ),
        )

    def run_qualification(self, context: Mapping[str, Any]) -> Sequence[AuditFinding]:
        return (
            AuditFinding(
                hook_name=self.name,
                stage="qualification",
                check_id="demo.qual",
                passed=True,
                detail="ok",
                data={"host": context.get("host", "local")},
            ),
        )

    def run_canary(self, context: Mapping[str, Any]) -> Sequence[AuditFinding]:
        return (
            AuditFinding(
                hook_name=self.name,
                stage="canary",
                check_id="demo.canary",
                passed=bool(context.get("canary_ok", True)),
                detail="canary verified",
            ),
        )


# ---------------------------------------------------------------------------
# Zero-plugin baseline tests
# ---------------------------------------------------------------------------


def test_zero_plugin_registry_defaults() -> None:
    reg = PluginRegistry(include_builtins=True)

    assert reg.task_kinds() == ("general",)
    general = reg.require_task("general")
    assert general.policy_section is None
    assert general.validate_task({"note": "open-ended"}) == {"note": "open-ended"}
    assert general.freeze_task({"note": "open-ended"}) == {"note": "open-ended"}
    assert general.bind_task({"note": "open-ended"}) == {"note": "open-ended"}
    assert general.policy_schema() is None

    assert reg.service_kinds() == ("cccc", "git", "jmap", "observer", "postgresql")
    assert reg.support_ports() == {
        "forgejo": 13000,
        "cccc": 18849,
        "stalwart": 10080,
        "observer": 18002,
    }
    assert reg.support_client_ports() == {
        "forgejo": 3000,
        "cccc": 8849,
        "stalwart": 8080,
        "observer": 8002,
    }
    assert reg.configured_services() == ("observer",)
    assert reg.postgres_dependent_services() == frozenset({"forgejo", "stalwart"})
    assert reg.worker_route_services() == frozenset(
        {"forgejo", "cccc", "stalwart", "observer"}
    )

    assert reg.facilities() == ()
    assert reg.facility_topics() == {}
    assert reg.facility_command_templates() == {}
    assert reg.facility_skill_fragments() == []
    assert reg.resource_backends() == {}
    assert reg.role_priorities() == dict(DEFAULT_ROLE_PRIORITIES)
    assert "judge" not in reg.role_priorities()
    assert reg.mgr_routes() == ()
    assert reg.audit_hooks() == ()
    assert reg.release_gate_checks() == ()


def test_task_plugin_lifecycle_and_policy_validation() -> None:
    reg = PluginRegistry(include_builtins=True)
    plugin = _BenchmarkTaskPlugin()
    reg.register_task(plugin)

    assert reg.task_kinds() == ("benchmark", "general")
    assert reg.require_task("benchmark") is plugin
    assert plugin.freeze_task({"suite": "alpha"}, files={"a": b"1"}) == {
        "suite": "alpha",
        "frozen": True,
        "file_count": 1,
    }
    assert plugin.bind_task({"suite": "alpha"}, bindings={"run_id": "r1"}) == {
        "suite": "alpha",
        "bound_run": "r1",
    }
    assert reg.validate_policy_extensions(
        {"benchmark_limits": {"max_submissions": 5}}
    ) == {"benchmark_limits": {"max_submissions": 5}}

    with pytest.raises(ValueError, match="unknown run_policy extension"):
        reg.validate_policy_extensions({"unregistered": {}})
    with pytest.raises(ValueError, match="positive integer"):
        reg.validate_policy_extensions({"benchmark_limits": {"max_submissions": 0}})
    with pytest.raises(PluginConflictError):
        reg.register_task(_BenchmarkTaskPlugin())
    with pytest.raises(PluginError, match="Unknown task kind"):
        reg.require_task("missing")


def test_service_provider_plugin_integration_with_service_bindings() -> None:
    reg = PluginRegistry(include_builtins=True)
    reg.register_service_provider(_TelemetryProviderPlugin())
    set_registry(reg)

    assert checked_endpoint("https://metrics.example.invalid/ingest", "telemetry") == (
        "https://metrics.example.invalid/ingest"
    )
    with pytest.raises(ValueError, match="valid protocol"):
        checked_endpoint("http://metrics.example.invalid/ingest", "telemetry")

    assert reg.support_ports()["telemetry"] == 19000
    assert "telemetry" in reg.configured_services()
    assert "telemetry" in reg.worker_route_services()

    bindings = ServiceBindings.from_documents(
        catalog={
            "service_providers": {
                "tele": {
                    "kind": "telemetry",
                    "endpoint": "https://metrics.example.invalid/v1",
                }
            }
        },
        config={
            "services": {
                "metrics": {
                    "provider": "tele",
                    "provisioning": "managed",
                }
            },
            "metrics": {
                "endpoint": "https://metrics.example.invalid/v1",
            },
        },
    )
    assert (
        bindings.effective_endpoint("metrics") == "https://metrics.example.invalid/v1"
    )

    with pytest.raises(ValueError, match="disagrees"):
        ServiceBindings.from_documents(
            catalog={
                "service_providers": {
                    "tele": {
                        "kind": "telemetry",
                        "endpoint": "https://metrics.example.invalid/v1",
                    }
                }
            },
            config={
                "services": {
                    "metrics": {
                        "provider": "tele",
                        "provisioning": "managed",
                    }
                },
                "metrics": {
                    "endpoint": "https://other.example.invalid/v1",
                },
            },
        )


def test_facility_plugin_topics_commands_and_skill_fragments() -> None:
    reg = PluginRegistry(include_builtins=True)
    plugin = _AcceleratorFacilityPlugin()
    reg.register_facility(plugin)

    topics = reg.facility_topics()
    assert "accelerator" in topics
    assert topics["accelerator"].title == "Accelerator Pool"
    assert "accel_status" in reg.facility_command_templates()
    fragments = reg.facility_skill_fragments()
    assert len(fragments) == 1
    assert fragments[0].relative_path == "facilities/accelerator.md"
    assert (
        plugin.render_topic("accelerator", {"pool": "west"})
        == "## Accelerator (west)\n"
    )

    with pytest.raises(PluginConflictError):
        reg.register_facility(_AcceleratorFacilityPlugin())


def test_resource_backend_plugin_claim_fence_release_and_priorities() -> None:
    reg = PluginRegistry(include_builtins=True)
    backend = _AcceleratorResourceBackend()
    reg.register_resource_backend(backend)

    assert reg.get_resource_backend("accelerator") is backend
    assert reg.role_priorities()["evaluator"] == 95
    assert reg.role_priorities({"evaluator": 120, "custom": 75})["evaluator"] == 120
    assert reg.role_priorities({"custom": 75})["custom"] == 75

    alloc = backend.claim(
        ResourceClaimSpec(lease_id="lease-1", holder="w1", role="worker", count=1)
    )
    assert alloc.unit_ids == ("accel-0",)
    assert alloc.env_vars["HEMING_MGR_RESOURCE_IDS"] == "accel-0"
    assert backend.discover()[0].status == "LEASED"

    settlement = backend.on_deadline("lease-1", alloc)
    assert settlement == {"settled_lease": "lease-1", "units": ["accel-0"]}

    released = backend.release("lease-1", alloc, reason="completed")
    assert released == {"released": ["accel-0"], "reason": "completed"}
    assert backend.discover()[0].status == "IDLE"

    backend.fence("accel-0", "ops", "maintenance")
    assert backend.discover()[0].status == "FENCED"
    with pytest.raises(RuntimeError, match="no available accelerator"):
        backend.claim(
            ResourceClaimSpec(lease_id="lease-2", holder="w1", role="worker", count=1)
        )
    backend.unfence("accel-0", "ops")
    assert backend.discover()[0].status == "IDLE"
    backend.close()
    assert backend.closed is True


def test_cli_plugin_mounting_and_redacted_error_diagnostics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(metadata, "entry_points", lambda *, group: [])
    reg = PluginRegistry(include_builtins=True)
    reg.register_cli(_DemoCliPlugin("run"))
    set_registry(reg)

    root = ManagerGroup(name="heming-run-mgr")
    mounted = mount_cli_plugins(root, "run")
    assert mounted == ["demo-cli"]

    runner = CliRunner()
    ok = runner.invoke(root, ["demo-ping"])
    assert ok.exit_code == 0
    assert ok.output.strip() == "pong"

    failed = runner.invoke(root, ["demo-ping", "--fail", "--json"])
    assert failed.exit_code == 1
    assert '"error": "demo_device_busy"' in failed.output
    assert "Inspect demo pool occupancy" in failed.output


def test_mgr_route_plugin_matching_and_scope_enforcement() -> None:
    reg = PluginRegistry(include_builtins=True)
    reg.register_mgr_route(_DemoRoutePlugin())

    routes = reg.mgr_routes()
    matched = match_route(routes, "GET", "/v1/demo/units/accel%200")
    assert matched is not None
    route, params = matched
    assert params == {"unit_id": "accel 0"}

    # Traversal and encoded slashes must never match a route param.
    assert match_route(routes, "GET", "/v1/demo/units/..") is None
    assert match_route(routes, "GET", "/v1/demo/units/a%2Fb") is None
    assert match_route(routes, "DELETE", "/v1/demo/units/accel-0") is None

    resp = dispatch_route(
        route,
        RouteContext(
            method="GET",
            path="/v1/demo/units/accel-0",
            query={},
            params=params,
            scope="agent",
            caller="worker-1",
        ),
    )
    assert resp.status_code == 200
    assert resp.payload == {
        "unit_id": "accel 0",
        "caller": "worker-1",
        "scope": "agent",
    }

    admin_match = match_route(routes, "POST", "/v1/demo/units/accel-0/fence")
    assert admin_match is not None
    admin_route, admin_params = admin_match
    with pytest.raises(RoutePermissionError):
        dispatch_route(
            admin_route,
            RouteContext(
                method="POST",
                path="/v1/demo/units/accel-0/fence",
                query={},
                params=admin_params,
                scope="agent",
                caller="worker-1",
            ),
        )
    admin_resp = dispatch_route(
        admin_route,
        RouteContext(
            method="POST",
            path="/v1/demo/units/accel-0/fence",
            query={},
            params=admin_params,
            scope="admin",
            caller="admin",
        ),
    )
    assert admin_resp.status_code == 200
    assert admin_resp.payload == {"fenced": "accel-0"}


def test_lifecycle_audit_hook_stages_and_release_checks() -> None:
    reg = PluginRegistry(include_builtins=True)
    reg.register_hook(_DemoAuditHook())

    checks = reg.release_gate_checks()
    assert len(checks) == 1
    assert checks[0].check_id == "demo.custom_preflight"

    qual_findings = reg.run_audit_hooks("qualification", {"host": "box-1"})
    assert len(qual_findings) == 1
    assert qual_findings[0].to_dict()["data"] == {"host": "box-1"}

    canary_findings = reg.run_audit_hooks("canary", {"canary_ok": False})
    assert len(canary_findings) == 1
    assert canary_findings[0].passed is False


def test_entry_point_discovery_loads_all_spi_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeEntryPoint:
        def __init__(self, name: str, value: Any) -> None:
            self.name = name
            self._value = value

        def load(self) -> Any:
            return self._value

    ep_map: dict[str, list[_FakeEntryPoint]] = {
        EP_TASKS: [_FakeEntryPoint("benchmark", _BenchmarkTaskPlugin)],
        EP_PROVIDERS: [
            _FakeEntryPoint("telemetry", lambda: _TelemetryProviderPlugin())
        ],
        EP_FACILITIES: [_FakeEntryPoint("accel", _AcceleratorFacilityPlugin())],
        EP_RESOURCES: [_FakeEntryPoint("accel", _AcceleratorResourceBackend)],
        EP_CLI_RUN: [_FakeEntryPoint("demo", lambda: _DemoCliPlugin("run"))],
        EP_CLI_FLEET: [],
        EP_MGR_ROUTES: [_FakeEntryPoint("demo", _DemoRoutePlugin)],
        EP_HOOKS: [_FakeEntryPoint("demo", _DemoAuditHook)],
    }

    def _fake_entry_points(*, group: str) -> list[_FakeEntryPoint]:
        return ep_map.get(group, [])

    monkeypatch.setattr(metadata, "entry_points", _fake_entry_points)
    reg = get_registry(load_entrypoints=True)

    assert "benchmark" in reg.task_kinds()
    assert "telemetry" in reg.service_kinds()
    assert "accelerator" in reg.facility_topics()
    assert reg.get_resource_backend("accelerator") is not None
    assert len(reg.cli_plugins("run")) == 1
    assert len(reg.mgr_routes()) == 2
    assert len(reg.audit_hooks()) == 1

    # Second scan is idempotent.
    assert reg.load_entry_points() == 0


def test_entry_point_rejects_invalid_plugin_object(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _BadEntryPoint:
        name = "broken"

        def load(self) -> Any:
            return object()

    monkeypatch.setattr(
        metadata,
        "entry_points",
        lambda *, group: [_BadEntryPoint()] if group == EP_TASKS else [],
    )
    reg = PluginRegistry(include_builtins=True)
    with pytest.raises(PluginLoadError, match="Expected TaskPlugin"):
        reg.load_entry_points(groups=(EP_TASKS,))


def test_runtime_declaration_is_optional_and_closed() -> None:
    from heming.plugins import TaskBindingContext, TaskRuntimeSpec, task_runtime

    ctx = TaskBindingContext(
        registration="run", task={}, members={}, services={}, policy={}
    )
    assert task_runtime(_BenchmarkTaskPlugin(), ctx) == TaskRuntimeSpec()
    role = {
        "role": "reports",
        "image_key": "app",
        "protocol": "v1",
        "private_port": 443,
    }
    schema = {"type": "object", "additionalProperties": False}
    op = {
        "name": "publish",
        "action": "publish",
        "service": "reports",
        "targets": {"a": ["t"]},
        "mutating": True,
        "access": "mediated",
        "input_schema": schema,
        "result_schema": schema,
    }
    for roles, ops in [
        ([role, role], []),
        ([{**role, "dependencies": ["missing"]}], []),
        ([{**role, "dependencies": ["reports"]}], []),
        ([role], [op, op]),
        ([role], [{**op, "access": "direct"}]),
        ([role], [{**op, "input_schema": {}}]),
        ([role], [{**op, "service": "unknown"}]),
    ]:
        with pytest.raises(ValueError):
            TaskRuntimeSpec.model_validate({"services": roles, "operations": ops})


def test_scoped_activation_checks_metadata_before_loading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from importlib import metadata
    from types import SimpleNamespace

    from heming.plugins import (
        ExtensionRef,
        PluginLoadError,
        managed_registry,
        using_registry,
    )

    loaded = []

    def point(name, plugin):
        return SimpleNamespace(
            name=name,
            dist=SimpleNamespace(name="example", version="1.0"),
            load=lambda: loaded.append(name) or plugin,
        )

    inventory = {
        EP_TASKS: [
            point("red", BaseTaskPlugin("red")),
            point("blue", BaseTaskPlugin("blue")),
        ]
    }
    monkeypatch.setattr(
        metadata, "entry_points", lambda *, group: inventory.get(group, [])
    )

    def pin(name):
        return ExtensionRef(
            group=EP_TASKS, name=name, distribution="example", version="1.0"
        )

    with using_registry(managed_registry([pin("red")])):
        assert get_registry().task_kinds() == ("general", "red")
        assert loaded == ["red"]
        with using_registry(managed_registry([pin("blue")])):
            assert get_registry().task_kinds() == ("blue", "general")
        assert get_registry().get_task("blue") is None
    assert loaded == ["red", "blue"]
    for refs in (
        [pin("red"), pin("red")],
        [pin("absent")],
        [pin("red").model_copy(update={"version": "2"})],
    ):
        with pytest.raises(PluginLoadError):
            managed_registry(refs)
    inventory[EP_TASKS].append(inventory[EP_TASKS][0])
    with pytest.raises(PluginLoadError):
        managed_registry([pin("red")])
    assert loaded == ["red", "blue"]


@pytest.mark.parametrize("target", ["host", "run", "support", "fleet"])
def test_managed_contributions_are_scoped_to_member_and_run(
    monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    from importlib import metadata
    from types import SimpleNamespace

    from click.testing import CliRunner

    from heming.commands import mount_cli_plugins
    from heming.mgr.catalog import command_catalog
    from heming.mgr.guidance_render import available_topics
    from heming.plugins import (
        EP_FACILITIES,
        EP_HOOKS,
        EP_MGR_ROUTES,
        ExtensionRef,
        managed_registry,
        using_registry,
    )

    groups = {
        f"heming.cli.{target}": _DemoCliPlugin(target),
        EP_FACILITIES: _AcceleratorFacilityPlugin(),
        EP_MGR_ROUTES: _DemoRoutePlugin(),
        EP_HOOKS: _DemoAuditHook(),
    }
    monkeypatch.setattr(
        metadata,
        "entry_points",
        lambda *, group: [
            SimpleNamespace(
                name="extra",
                dist=SimpleNamespace(name="package", version="1"),
                load=lambda: groups[group],
            )
        ],
    )
    refs = [
        ExtensionRef(
            group=g,
            name="extra",
            distribution="package",
            version="1",
            members=["publisher"],
        )
        for g in groups
    ]
    all_plugins = managed_registry(refs)
    assert all_plugins.run_audit_hooks("qualification", {"host": "test"})
    assert not managed_registry([]).run_audit_hooks("qualification", {})
    for name, allowed in (("publisher", True), ("reader", False)):
        with using_registry(all_plugins.for_member(name)) as registry:
            root = click.Group("test")
            mount_cli_plugins(root, target)
            result = CliRunner().invoke(root, ["demo-ping"])
            assert (result.exit_code == 0) == allowed
            assert (
                "demo-ping" in CliRunner().invoke(root, ["--help"]).output
            ) == allowed
            assert bool(registry.mgr_routes()) == allowed
            assert ("accelerator" in available_topics()) == allowed
            assert ("accel_status" in command_catalog()["commands"]) == allowed
            assert bool(registry.facility_skill_fragments()) == allowed


def test_cli_remount_removes_inactive_commands_and_rejects_collisions() -> None:
    from click.testing import CliRunner

    from heming.plugins import PluginConflictError

    root = click.Group("test")
    enabled = PluginRegistry()
    enabled.register_cli(_DemoCliPlugin())
    for _ in range(2):
        enabled.mount_cli_plugins("run", root)
        assert CliRunner().invoke(root, ["demo-ping"]).exit_code == 0
    PluginRegistry().mount_cli_plugins("run", root)
    assert CliRunner().invoke(root, ["demo-ping"]).exit_code != 0
    protected = click.Command("demo-ping")
    root.add_command(protected)
    with pytest.raises(PluginConflictError):
        enabled.mount_cli_plugins("run", root)
    assert root.commands == {"demo-ping": protected}
