"""Unit and integration tests for Heming core manager daemon, scheduler, and plugins."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from heming.mgr.admin_auth import admin_token, provision_admin, verifier
from heming.mgr.admission import AdmissionPolicy, Reading, ResourceAdmission
from heming.mgr.catalog import CATALOG_VERSION, command_catalog
from heming.mgr.client import HemingMgrClient, HemingMgrError
from heming.mgr.config import ServeConfig, load_config_file
from heming.mgr.guidance import Guidance
from heming.mgr.guidance_render import available_topics
from heming.mgr.health import HealthPolicy, Incident, ResourceHealth
from heming.mgr.models import ResourceTelemetry, resolve_role_priority
from heming.mgr.monitor import ResourceMonitor
from heming.mgr.notices import NoticeJournal
from heming.mgr.proc import (
    ProcIdentity,
    descendant_pids,
    parse_proc_stat,
    parse_proc_status,
)
from heming.mgr.server import HemingMgrService
from heming.mgr.state import ClaimRequest, RunState, StateError
from heming.mgr.storage import ManagerStore
from heming.mgr.supervisor import RunSpec, run_supervised_workload
from heming.mgr.web_policy import PENALTY_WARNING, WebError, WebPolicy
from heming.mgr.web_rules import Rule, RuleSet
from heming.plugins import (
    BaseFacilityPlugin,
    BaseResourceBackendPlugin,
    FacilityTopic,
    MgrRoute,
    PluginRegistry,
    ResourceAllocation,
    ResourceClaimSpec,
    ResourceUnit,
    RouteContext,
    RouteResponse,
)
from heming.worker.guidance import render_response, validate_response
from heming.worker_guidance import (
    CATALOG_VERSION as DESCRIPTION_CATALOG,
)
from heming.worker_guidance import (
    GuidanceDocument,
    Task,
)


@contextmanager
def _short_socks_dir() -> Iterator[Path]:
    """Create a short temporary directory so AF_UNIX paths stay well under 107 bytes."""
    with tempfile.TemporaryDirectory(prefix="hm-sock-") as raw:
        yield Path(raw)


class _DummyResourceBackend(BaseResourceBackendPlugin):
    """In-memory ResourceBackendPlugin test double exercising the generic SPI."""

    def __init__(self, unit_ids: tuple[str, ...] = ("ACC-0", "ACC-1")) -> None:
        super().__init__(kind="dummy-accel")
        self._unit_ids = unit_ids
        self._fences: dict[str, dict[str, str]] = {rid: {} for rid in unit_ids}
        self._leased: dict[str, str] = {}
        self.allocated: dict[str, tuple[str, ...]] = {}
        self.released: list[tuple[str, str]] = []
        self.deadlined: list[str] = []

    def role_priorities(self) -> Mapping[str, int]:
        return {"verifier": 90}

    def discover(self) -> Sequence[ResourceUnit]:
        return [
            ResourceUnit(
                unit_id=rid,
                kind=self.kind,
                index=idx,
                status=(
                    "FENCED"
                    if self._fences[rid]
                    else ("LEASED" if rid in self._leased else "IDLE")
                ),
                fences=dict(self._fences[rid]),
                metadata={"vendor": "synthetic"},
            )
            for idx, rid in enumerate(self._unit_ids)
        ]

    def claim(self, request: ResourceClaimSpec) -> ResourceAllocation:
        candidates = (
            list(request.requested_ids)
            if request.requested_ids
            else [
                rid
                for rid in self._unit_ids
                if rid not in self._leased
                and not self._fences[rid]
                and rid not in request.exclude_ids
            ]
        )
        chosen = tuple(candidates[: request.count])
        if len(chosen) < request.count:
            raise RuntimeError("Insufficient dummy units")
        for rid in chosen:
            self._leased[rid] = request.lease_id
        self.allocated[request.lease_id] = chosen
        return ResourceAllocation(
            kind=self.kind,
            unit_ids=chosen,
            env_vars={
                "SYNTHETIC_ACCEL_DEVICES": ",".join(chosen),
                "SYNTHETIC_ACCEL_LEASE": request.lease_id,
            },
            metadata={"backend": self.kind},
        )

    def release(
        self,
        lease_id: str,
        allocation: ResourceAllocation,
        *,
        reason: str = "released",
    ) -> dict[str, Any]:
        for rid in allocation.unit_ids:
            self._leased.pop(rid, None)
        self.allocated.pop(lease_id, None)
        self.released.append((lease_id, reason))
        return {"released": list(allocation.unit_ids)}

    def fence(self, unit_id: str, owner: str, reason: str) -> None:
        self._fences.setdefault(unit_id, {})[owner] = reason

    def unfence(self, unit_id: str, owner: str) -> None:
        self._fences.setdefault(unit_id, {}).pop(owner, None)

    def status(self) -> dict[str, Any]:
        return {"kind": self.kind, "units": len(self._unit_ids)}

    def on_deadline(
        self,
        lease_id: str,
        allocation: ResourceAllocation,
    ) -> dict[str, Any]:
        del allocation
        self.deadlined.append(lease_id)
        return {"settled": True}


class _DummyFacilityPlugin(BaseFacilityPlugin):
    """Custom FacilityPlugin adding a domain topic and command template."""

    def __init__(self) -> None:
        super().__init__(name="dummy-lab")

    def topics(self) -> Sequence[FacilityTopic]:
        return (
            FacilityTopic(
                name="lab",
                title="Synthetic Lab",
                summary="Run synthetic domain experiments.",
                requires_branch=True,
                required_origins=("lab_api",),
            ),
        )

    def command_templates(self) -> Mapping[str, list[str]]:
        return {
            "lab_run": ["heming-run-mgr", "lab", "run", "--target", "{target}"],
        }

    def render_topic(
        self,
        topic: str,
        context: Mapping[str, Any],
    ) -> str | None:
        if topic != "lab":
            return None
        origin = context["member"]["origins"]["lab_api"]
        return f"Lab origin: {origin}"


class _DummyRoutePlugin:
    """Custom MgrRoutePlugin mounting both an admin-only route and an agent route."""

    name = "dummy-routes"

    def routes(self) -> Sequence[MgrRoute]:
        def _admin_echo(ctx: RouteContext) -> RouteResponse:
            return RouteResponse(
                status_code=200,
                payload={
                    "scope": ctx.scope,
                    "caller": ctx.caller,
                    "item": ctx.params["item"],
                    "payload": ctx.body,
                },
            )

        def _agent_ping(ctx: RouteContext) -> RouteResponse:
            return RouteResponse(
                status_code=200,
                payload={"pong": True, "caller": ctx.caller, "scope": ctx.scope},
            )

        return (
            MgrRoute(
                method="POST",
                path_pattern="/v1/custom/admin/{item}",
                scopes=frozenset({"admin"}),
                handler=_admin_echo,
            ),
            MgrRoute(
                method="GET",
                path_pattern="/v1/custom/ping",
                scopes=frozenset({"agent", "admin"}),
                handler=_agent_ping,
            ),
        )


def test_role_priorities_and_slot_only_scheduling(tmp_path: Path) -> None:
    """Verify configurable role priorities and slot-only leases without any plugins."""
    assert resolve_role_priority("admin") == 100
    assert resolve_role_priority("service") == 80
    assert resolve_role_priority("worker") == 50
    assert resolve_role_priority("custom", {"custom": 75}) == 75
    with pytest.raises(ValueError, match="Unknown lease role"):
        resolve_role_priority("unknown_role")

    now = [1000.0]
    cfg = ServeConfig(
        run_id="slot-run",
        slots={"cpu_eval": 1},
        role_priorities={"priority_worker": 85},
        agent_tokens={"w1": "tok-1", "w2": "tok-2"},
    )
    registry = PluginRegistry()
    store = ManagerStore(tmp_path / "run", cfg)
    try:
        state = RunState(cfg, store=store, clock=lambda: now[0], registry=registry)
        assert state.get_status()["resources"] == []

        # First claim acquires the only cpu_eval slot.
        code1, res1 = state.claim_lease(
            ClaimRequest(
                holder="w1",
                role="worker",
                resources=0,
                slots={"cpu_eval": 1},
                ttl_s=60.0,
                nonblock=True,
            )
        )
        assert code1 == 200
        assert res1["status"] == "granted"
        assert res1["slots"] == {"cpu_eval": 1}

        # Nonblocking claim when busy raises 409 busy.
        with pytest.raises(StateError) as exc_info:
            state.claim_lease(
                ClaimRequest(
                    holder="w2",
                    role="worker",
                    resources=0,
                    slots={"cpu_eval": 1},
                    ttl_s=60.0,
                    nonblock=True,
                )
            )
        assert exc_info.value.status_code == 409
        assert exc_info.value.error_code == "busy"

        # Enqueue a standard worker and a higher-priority role concurrently; higher priority wins.
        results: dict[str, tuple[int, dict[str, Any]]] = {}

        def _wait_claim(key: str, role: str) -> None:
            results[key] = state.claim_lease(
                ClaimRequest(
                    holder=key,
                    role=role,
                    resources=0,
                    slots={"cpu_eval": 1},
                    ttl_s=60.0,
                    wait_s=5.0,
                    nonblock=False,
                ),
                queue_deadline=time.monotonic() + 5.0,
            )

        t_low = threading.Thread(target=_wait_claim, args=("low", "worker"))
        t_high = threading.Thread(target=_wait_claim, args=("high", "priority_worker"))
        t_low.start()
        time.sleep(0.05)
        t_high.start()
        time.sleep(0.05)

        queue = state.get_queue()["queue"]
        assert [entry["holder"] for entry in queue] == ["high", "low"]

        # Releasing w1's lease grants "high" first.
        released = state.release_lease(
            res1["lease_id"], caller_id="w1", from_admin=False
        )
        assert released["status"] == "released"
        t_high.join(timeout=2.0)
        assert results["high"][0] == 200
        assert results["high"][1]["status"] == "granted"

        # Releasing "high" grants "low".
        state.release_lease(
            results["high"][1]["lease_id"], caller_id="high", from_admin=False
        )
        t_low.join(timeout=2.0)
        assert results["low"][0] == 200
        assert results["low"][1]["status"] == "granted"

        # Heartbeat & TTL expiry.
        hb = state.heartbeat_lease(
            results["low"][1]["lease_id"], caller_id="low", from_admin=False
        )
        assert hb["lease_id"] == results["low"][1]["lease_id"]
        now[0] += 120.0
        expired = state.expire_stale_leases()
        assert results["low"][1]["lease_id"] in expired
    finally:
        store.close()


def test_resource_backend_plugin_allocation_fencing_and_deadline(
    tmp_path: Path,
) -> None:
    """Verify ResourceBackendPlugin discovery, allocation env injection, fencing, and expiry."""
    backend = _DummyResourceBackend(("ACC-0", "ACC-1"))
    registry = PluginRegistry()
    registry.register_resource_backend(backend)

    now = [2000.0]
    cfg = ServeConfig(
        run_id="accel-run",
        resource_backend="dummy-accel",
        agent_tokens={"w1": "tok-1"},
    )
    store = ManagerStore(tmp_path / "run", cfg)
    try:
        state = RunState(cfg, store=store, clock=lambda: now[0], registry=registry)
        assert len(state.get_status()["resources"]) == 2
        assert state.role_priorities["verifier"] == 90

        with pytest.raises(StateError) as duplicate:
            state.claim_lease(
                ClaimRequest(holder="w1", resources=2, resource_ids=["ACC-0", "acc-0"])
            )
        assert duplicate.value.error_code == "unsatisfiable"

        # Fence ACC-0 so only ACC-1 can be allocated.
        fenced = state.fence_resource("ACC-0", owner="watchdog", reason="maintenance")
        assert fenced["fenced"] is True
        assert fenced["fences"] == {"watchdog": "maintenance"}

        code, lease = state.claim_lease(
            ClaimRequest(
                holder="w1",
                role="worker",
                resources=1,
                ttl_s=30.0,
                nonblock=True,
            )
        )
        assert code == 200
        assert lease["resource_ids"] == ["ACC-1"]
        assert lease["env"]["SYNTHETIC_ACCEL_DEVICES"] == "ACC-1"

        # Advance time past TTL so on_deadline + release hooks fire.
        now[0] += 45.0
        expired = state.expire_stale_leases()
        assert expired == [lease["lease_id"]]
        assert lease["lease_id"] in backend.deadlined
        assert (lease["lease_id"], "lease_expired") in backend.released

        # Unfencing restores ACC-0 to IDLE.
        unfenced = state.unfence_resource("ACC-0", owner="watchdog")
        assert unfenced["fenced"] is False
        assert unfenced["remaining_owners"] == []
    finally:
        store.close()


@pytest.mark.parametrize(
    ("count", "returned_ids"),
    [
        pytest.param(1, None, id="exception"),
        pytest.param(1, ("ACC-0", "ACC-1"), id="too-many"),
        pytest.param(1, ("ACC-1",), id="ineligible"),
        pytest.param(2, ("ACC-0", "ACC-0"), id="duplicate"),
    ],
)
def test_backend_failure_cancels_claim_and_preserves_capacity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    count: int,
    returned_ids: tuple[str, ...] | None,
) -> None:
    """A failed backend claim cannot acquire slots or be retried after recovery."""
    backend = _DummyResourceBackend()
    cfg = ServeConfig(run_id="reject-claim", slots={"worker": 1})
    store = ManagerStore(tmp_path / "run", cfg)
    request = ClaimRequest(
        holder="w1",
        stable_id="rejected",
        resources=count,
        eligible_resource_ids=["ACC-0"] if count == 1 else None,
        slots={"worker": 1},
        nonblock=True,
    )

    def fail_claim(spec: ResourceClaimSpec) -> ResourceAllocation:
        if returned_ids is None:
            raise RuntimeError("private diagnostic")
        return ResourceAllocation(kind=backend.kind, unit_ids=returned_ids)

    try:
        state = RunState(cfg, store=store, resource_backend=backend)
        with monkeypatch.context() as patch:
            patch.setattr(backend, "claim", fail_claim)
            with pytest.raises(StateError) as err:
                state.claim_lease(request)
        assert err.value.error_code == "resource_backend_error"
        assert "private diagnostic" not in err.value.detail
        if returned_ids is not None:
            assert backend.released == [("rejected", "invalid_allocation")]
        assert state.get_queue()["queue"] == []
        restored = RunState(cfg, store=store, resource_backend=backend)
        restored.set_slot("worker", 2)
        _, replay = restored.claim_lease(request)
        assert replay["status"] == "cancelled"
        assert replay["end_reason"] == "resource_backend_error"
        assert restored.get_slot("worker")["in_use"] == 0
        assert not backend.allocated
    finally:
        store.close()


def test_dual_socket_daemon_auth_plugin_routes_and_supervised_workload(
    tmp_path: Path,
) -> None:
    """Test HemingMgrService dual UDS sockets, X-Heming-* auth, MgrRoutePlugin, and supervision."""
    backend = _DummyResourceBackend(("ACC-0",))
    registry = PluginRegistry()
    registry.register_resource_backend(backend)
    registry.register_mgr_route(_DummyRoutePlugin())

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    worker_tok = "worker-secret-token-001"
    admin_hash = provision_admin(run_dir, workers=[worker_tok])
    adm_tok = admin_token(run_dir)
    assert verifier(adm_tok) == admin_hash

    with _short_socks_dir() as socks_dir:
        cfg = ServeConfig(
            run_id="daemon-test",
            admin_token_sha256=admin_hash,
            socks_dir=str(socks_dir),
            slots={"eval": 2},
            resource_backend="dummy-accel",
            agent_tokens={"worker-a": worker_tok},
        )
        svc = HemingMgrService(run_dir, cfg, registry=registry)
        svc.start()
        try:
            agent_client = HemingMgrClient(svc.layout.agent.host_path, token=worker_tok)
            admin_client = HemingMgrClient(svc.layout.admin.host_path, token=adm_tok)
            unauth_client = HemingMgrClient(
                svc.layout.agent.host_path, token="wrong-token"
            )

            # Unauthenticated worker request is rejected with 401.
            with pytest.raises(HemingMgrError) as unauth_err:
                unauth_client.status()
            assert unauth_err.value.status_code == 401

            # Worker cannot invoke admin lifecycle mutations on agent.sock.
            with pytest.raises(HemingMgrError) as forbidden_err:
                agent_client.request("POST", "/v1/lifecycle/pause", body={})
            assert forbidden_err.value.status_code == 403

            # Admin can pause and resume lifecycle.
            _, paused = admin_client.request("POST", "/v1/lifecycle/pause", body={})
            assert paused["state"] == "paused"
            _, resumed = admin_client.request("POST", "/v1/lifecycle/resume", body={})
            assert resumed["state"] == "active"

            # Plugin routes enforce socket scope cleanly.
            _, ping = agent_client.request("GET", "/v1/custom/ping")
            assert ping == {"pong": True, "caller": "worker-a", "scope": "agent"}

            with pytest.raises(HemingMgrError) as route_forbidden:
                agent_client.request(
                    "POST", "/v1/custom/admin/demo", body={"hello": "world"}
                )
            assert route_forbidden.value.status_code == 403

            _, echo = admin_client.request(
                "POST", "/v1/custom/admin/demo", body={"hello": "world"}
            )
            assert echo["scope"] == "admin"
            assert echo["item"] == "demo"
            assert echo["payload"] == {"hello": "world"}

            # Supervised workload runs a real child process with plugin env vars and writes receipt.
            receipt_path = tmp_path / "receipt.json"
            probe_code = (
                "import json, os; "
                "print(json.dumps({"
                "'lease': os.environ['HEMING_MGR_LEASE_ID'], "
                "'rids': os.environ['HEMING_MGR_RESOURCE_IDS'], "
                "'accel': os.environ['SYNTHETIC_ACCEL_DEVICES']}"
                "))"
            )
            result = run_supervised_workload(
                agent_client,
                RunSpec(
                    command=[sys.executable, "-c", probe_code],
                    role="worker",
                    resources=1,
                    slots={"eval": 1},
                    timeout_s=30.0,
                    receipt_path=receipt_path,
                ),
            )
            assert result.exit_code == 0
            assert result.quality == "good"
            assert result.receipt["resource_ids"] == ["ACC-0"]
            assert receipt_path.is_file()
            saved = json.loads(receipt_path.read_text(encoding="utf-8"))
            assert saved["resource_ids"] == ["ACC-0"]
            assert saved["slots"] == {"eval": 1}
            assert saved["attempts"][0]["lease_id"].startswith("lease-")
        finally:
            svc.stop()


def test_guidance_facility_plugin_deadline_hook_and_worker_render(
    tmp_path: Path,
) -> None:
    """Verify FacilityPlugin topics, DeadlineLedger extension hooks, and worker guidance render."""
    registry = PluginRegistry()
    registry.register_facility(_DummyFacilityPlugin())

    topics = available_topics(registry)
    assert {"git", "communicate", "research", "lab"} <= set(topics)
    assert "eval" not in topics
    assert "judge" not in topics
    assert "gpu" not in topics

    catalog = command_catalog(registry=registry)
    assert catalog["version"] == CATALOG_VERSION
    assert "lab_run" in catalog["commands"]

    now = [1_700_000_000.0]
    cfg = ServeConfig(
        run_id="guide-run",
        agent_tokens={"w1": "tok-1"},
    )
    run_dir = tmp_path / "run"
    store = ManagerStore(run_dir, cfg)
    try:
        state = RunState(cfg, store=store, clock=lambda: now[0], registry=registry)
        guidance = Guidance(
            store, state, run_dir, clock=lambda: now[0], registry=registry
        )
        hook_calls: list[dict[str, Any]] = []

        def _ext_hook(
            settings: dict[str, Any],
            publication: dict[str, Any],
            wire: dict[str, Any],
        ) -> dict[str, Any]:
            del settings, publication
            hook_calls.append(dict(wire))
            return dict(wire)

        guidance.deadlines.register_extension_hook(_ext_hook)

        doc = GuidanceDocument(
            schema_version=1,
            task=Task(
                objectives=[
                    "Analyze evidence and produce a concise peer-reviewed synthesis."
                ],
                reminders=["Check shared chat before finalizing."],
            ),
        )
        publish_payload = {
            "version": 2,
            "run_id": "guide-run",
            "revision": "rev-1",
            "phase": "attached",
            "description_catalog": DESCRIPTION_CATALOG,
            "catalog": catalog,
            "task": {
                "task_id": "research-debate-1",
                "kind": "research",
                "objectives": doc.task.objectives,
                "digest": "b" * 64,
                "reporting": ["Commit findings to agent/w1"],
            },
            "guidance": doc.wire(),
            "control": {
                "desired": "active",
                "deadline_utc": now[0] + 3600.0,
                "epoch": 2,
            },
            "members": {
                "w1": {
                    "workdir": str(tmp_path / "agents" / "w1"),
                    "generation": "gen-1",
                    "branch": "agent/w1",
                    "topics": ["git", "research", "lab"],
                    "origins": {
                        "git": "https://git.example.test/org/repo.git",
                        "lab_api": "https://lab.example.test/api",
                    },
                    "channels": {},
                    "operator_replies": False,
                    "reporting": ["Commit findings to agent/w1"],
                    "peer_directory": [
                        {
                            "agent_id": "w2",
                            "name": "Aria Chen",
                            "role": "critic",
                            "team": "review",
                            "summary": "Questions assumptions and validates citations.",
                        }
                    ],
                }
            },
        }
        inspected = guidance.publish(publish_payload)
        assert inspected["phase"] == "attached"

        # Worker retrieves task, topics, and dynamic FacilityPlugin topic "lab".
        for topic_name in ("task", "topics", "lab"):
            resp = guidance.query("w1", topic_name, {}, generation="gen-1")
            validate_response(resp, registry=registry)
            rendered = render_response(resp)
            assert isinstance(rendered, str) and len(rendered) > 20
            if topic_name == "lab":
                assert "Lab origin: https://lab.example.test/api" in rendered

        # DeadlineLedger.amend invokes registered extension hook and increments revision.
        amended = guidance.deadlines.amend(
            {
                "deadline_utc": now[0] + 7200.0,
                "expected_revision": 0,
                "reason": "extend research window",
            },
            caller="admin",
        )
        assert amended["revision"] == 1
        assert amended["deadline_utc"] == now[0] + 7200.0
        assert len(hook_calls) == 1
        assert hook_calls[0]["revision"] == 1
    finally:
        store.close()


def test_notices_journal_web_policy_rules_and_helpers(tmp_path: Path) -> None:
    """Verify NoticeJournal, WebPolicy/RuleSet, ResourceHealth/Admission/Monitor, and proc."""
    cfg = ServeConfig(run_id="notice-run", agent_tokens={"w1": "tok-1"})
    store = ManagerStore(tmp_path / "run", cfg)
    try:
        journal = NoticeJournal(store, frozenset({"w1"}))
        binding = journal.bind(
            {
                "run_id": "notice-run",
                "revision": "rev-1",
                "allow_replies": False,
                "routes": [
                    {
                        "worker": "w1",
                        "generation": "gen-1",
                        "channel": "cccc",
                        "namespace": "grp-1",
                        "address": "w1@chat",
                        "binding_id": "b-1",
                        "operator": "admin-operator",
                        "operator_binding_id": "op-1",
                    }
                ],
            }
        )
        assert binding["run_id"] == "notice-run"
        req = {
            "run_id": "notice-run",
            "revision": "rev-1",
            "binding_digest": binding["digest"],
            "notice_id": "n-1",
            "body": "Please summarize progress.",
            "ack": False,
            "probe": False,
            "epoch": 2,
            "request_id": "req-1",
        }
        accepted = journal.accept(req)
        assert accepted["accepted"] is True
        assert journal.accept(req)["notice_id"] == "n-1"
    finally:
        store.close()

    # WebPolicy & RuleSet
    assert "online judge" not in PENALTY_WARNING.casefold()
    policy = WebPolicy.parse(
        {
            "enabled": True,
            "provider_order": ["tavily", "deepseek"],
            "rate_limits": {"default_rpm": 10},
            "request_limit": 50,
        }
    )
    assert policy.enabled is True
    assert policy.provider_order == ("tavily", "deepseek")

    rules = RuleSet(
        (
            Rule(id="1" * 32, kind="url", value="*.forbidden.example.com"),
            Rule(id="2" * 32, kind="keyword", value="restricted phrase"),
        )
    )
    assert rules.has_urls is True
    assert rules.blocks_url("https://sub.forbidden.example.com/page") is True
    assert rules.blocks_url("https://allowed.example.org/docs") is False

    err = WebError(403, "blocked", "Denied")
    assert err.status == 403
    assert err.payload["error"] == "blocked"

    # Health, Admission, Monitor, and proc parsing
    hp = HealthPolicy(faults_to_red=2, fault_cooldown_seconds=5.0)
    health = ResourceHealth()
    assert (
        health.record(Incident(key="i1", reason="fault_a", at=10.0, policy="p1"), hp)
        is True
    )
    assert (
        health.record(Incident(key="i1", reason="fault_a", at=11.0, policy="p1"), hp)
        is False
    )
    assert health.red is False
    assert health.due(12.0, hp) is False
    assert health.due(16.0, hp) is True
    assert (
        health.record(Incident(key="i2", reason="fault_b", at=17.0, policy="p1"), hp)
        is True
    )
    assert health.red is True

    admission = ResourceAdmission(policy=AdmissionPolicy(window_seconds=10.0))
    avg = admission.window.append(
        Reading(at=1.0, used_bytes=100.0, utilization_pct=5.0)
    )
    assert avg.used_bytes == 100.0
    admission.reset()
    assert admission.average is None

    class _FakeProbeProvider:
        def discover_resources(self) -> list[tuple[int, str]]:
            return [(0, "R0")]

        def probe_all(
            self, resource_ids: Sequence[str]
        ) -> dict[str, ResourceTelemetry]:
            now_m = time.monotonic()
            return {
                rid: ResourceTelemetry(
                    resource_id=rid,
                    index=idx,
                    probed_at=now_m,
                    memory_used_bytes=0,
                    memory_total_bytes=1024,
                    utilization_pct=0.0,
                )
                for idx, rid in enumerate(resource_ids)
            }

        def probe_resource(
            self, resource_id: str, timeout: float
        ) -> ResourceTelemetry | None:
            del timeout
            return ResourceTelemetry(
                resource_id=resource_id,
                index=0,
                probed_at=time.monotonic(),
                memory_used_bytes=0,
                memory_total_bytes=1024,
                utilization_pct=0.0,
            )

    mon = ResourceMonitor(_FakeProbeProvider(), hp)
    since = time.monotonic()
    scoped = mon.scoped(["R0"], since=since)
    assert "R0" in scoped

    stat_rec = parse_proc_stat(
        "1234 (python worker) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 98765"
    )
    assert stat_rec == (1234, 1, 98765)

    nspids, eff_uid = parse_proc_status(
        "Name:\tpython\nNSpid:\t1234\t12\nUid:\t1000\t1000\t1000\t1000\n"
    )
    assert nspids == (1234, 12)
    assert eff_uid == 1000

    class _FakeProcReader:
        def boot_id(self) -> str:
            return "boot-1"

        def read_process(self, pid: int) -> ProcIdentity | None:
            return self.list_processes().get(pid)

        def list_processes(self) -> dict[int, ProcIdentity]:
            return {
                100: ProcIdentity(pid=100, ppid=1, start_ticks=10),
                101: ProcIdentity(pid=101, ppid=100, start_ticks=20),
                200: ProcIdentity(pid=200, ppid=1, start_ticks=30),
            }

    tree = descendant_pids(100, 10, _FakeProcReader())
    assert set(tree) == {100, 101}

    # Config file JSON loading roundtrip
    cfg_file = tmp_path / "serve.json"
    cfg_file.write_text(
        json.dumps({"run_id": "cfg-run", "slots": {"cpu": 4}}), encoding="utf-8"
    )
    loaded = load_config_file(cfg_file)
    assert loaded["run_id"] == "cfg-run"
    assert loaded["slots"] == {"cpu": 4}


def _operation_config(tmp_path: Path, **changes: Any) -> ServeConfig:
    import os

    token = "private-token"
    schema = {"type": "object", "additionalProperties": False}
    operation = {
        "name": "report.publish",
        "service": "report",
        "action": "publish",
        "access": "mediated",
        "mutating": True,
        "targets": {"a": ["primary"]},
        "input_schema": {**schema, "properties": {"value": {"type": "integer"}}},
        "result_schema": {
            **schema,
            "properties": {"status": {"enum": ["published", "rejected"]}},
        },
    }
    host = {
        "worker_gid": os.getgid(),
        "worker_accounts": {
            "mode": "per-agent",
            "members": {"a": {"uid": os.getuid()}, "b": {"uid": os.getuid()}},
        },
        "registration": "example",
        "generation": 1,
        "task_revision": "pin",
        "task_runtime": {
            "services": [
                {
                    "role": "report",
                    "image_key": "report",
                    "protocol": "v1",
                    "private_port": 443,
                }
            ],
            "operations": [
                operation,
                {
                    **operation,
                    "name": "system.stop",
                    "access": "administrator",
                    "action": "stop",
                    "targets": {},
                },
            ],
        },
        "task_clients": {"report": "/private/unused"},
    }
    return ServeConfig(
        agent_tokens={"a": token, "b": "another-token"},
        run_id="organization-test",
        host_binding=host,
        **changes,
    )


def _prepare_operation_manager(root: Path, cfg: ServeConfig) -> HemingMgrService:
    svc = HemingMgrService(root, cfg, start_background_monitor=False)
    svc.guidance._verified = True
    now = time.time()
    svc.guidance.supervision = lambda: {
        "healthy": True,
        "cutoff": now + 60,
        "authoring": True,
        "generation": 1,
    }
    svc.store.put_documents(
        {
            ("guidance", "active"): {
                "phase": "attached",
                "members": {"a": {"generation": 1}, "b": {"generation": 1}},
                "control": {"desired": "active", "epoch": 2, "deadline_utc": now + 60},
            }
        },
        "test-setup",
    )
    return svc


def test_operations_real_socket_auth_and_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from heming.task_client import TaskClient

    effects = []

    def execute(self, action, **params):
        effects.append(params)
        return {"status": "rejected"}

    monkeypatch.setattr(TaskClient, "call", execute)
    with _short_socks_dir() as socks:
        cfg = _operation_config(tmp_path, socks_dir=str(socks))
        svc = _prepare_operation_manager(tmp_path, cfg)
        svc.start()
        try:
            path = svc.layout.agent.host_path
            worker = HemingMgrClient(path, token=cfg.agent_tokens["a"])
            other = HemingMgrClient(path, token=cfg.agent_tokens["b"])
            request = {
                "name": "report.publish",
                "target": "primary",
                "request_key": "request-01",
                "input": {"value": 1},
            }
            url = "/v1/operations/"
            assert (
                worker.request("GET", url + "list")[1]["operations"]["report.publish"][
                    "access"
                ]
                == "mediated"
            )
            assert (
                "system.stop"
                not in worker.request("GET", url + "list")[1]["operations"]
            )
            assert (
                other.request("GET", url + "list")[1]["operations"]["report.publish"][
                    "access"
                ]
                == "unavailable"
            )
            for client, overrides in [
                (HemingMgrClient(path), {}),
                (other, {}),
                (worker, {"target": "another"}),
                (worker, {"name": "system.stop"}),
                (worker, {"name": "unknown"}),
                (worker, {"input": {"approval": "admin-operator"}}),
                (worker, {"input": {"command": "stop"}}),
                (worker, {"member": "b"}),
                (
                    HemingMgrClient(
                        path,
                        token=cfg.agent_tokens["a"],
                        expected_worker=(cfg.run_id, "b"),
                    ),
                    {},
                ),
                (
                    HemingMgrClient(
                        svc.layout.admin.host_path, token=cfg.agent_tokens["a"]
                    ),
                    {},
                ),
            ]:
                with pytest.raises(HemingMgrError):
                    client.request(
                        "POST", url + "request", body={**request, **overrides}
                    )
            assert cfg.host_binding
            account = cfg.host_binding["worker_accounts"]["members"]["a"]
            account["uid"] += 1
            with pytest.raises(HemingMgrError):
                worker.request("GET", url + "list")
            account["uid"] -= 1
            svc.state.set_lifecycle("pause")
            with pytest.raises(HemingMgrError):
                worker.request("POST", url + "request", body=request)
            svc.state.set_lifecycle("resume")
            assert effects == []
            reply = worker.request("POST", url + "request", body=request)[1]
            assert reply["result"] == {"status": "rejected"}
            assert len(effects) == 1
            assert set(effects[0]) == {"member", "target", "key", "deadline", "input"}
            with pytest.raises(HemingMgrError):
                other.request(
                    "POST", url + "status", body={"request_key": "request-01"}
                )
            svc.store.put_documents(
                {("guidance", "active"): {"phase": "retired"}}, "retire"
            )
            with pytest.raises(HemingMgrError):
                worker.request("GET", url + "list")
        finally:
            svc.stop()


def test_operation_journal_and_interruption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os
    from concurrent.futures import ThreadPoolExecutor

    from heming.mgr.config import StateStoreConfig
    from heming.mgr.storage import StorageError
    from heming.task_client import TaskClient

    records = {}
    calls = []

    def simulated(self, action, **payload):
        if action == "lookup":
            return records[payload["key"]]
        calls.append(payload)
        records[payload["key"]] = {"status": "published"}
        raise TimeoutError

    monkeypatch.setattr(TaskClient, "call", simulated)
    dsn = os.environ.get("HEMING_DEV_TEST_POSTGRES_DSN_FILE")
    cfg = _operation_config(
        tmp_path,
        state_store=StateStoreConfig("postgresql", Path(dsn))
        if dsn
        else StateStoreConfig(),
    )
    cfg.run_id = tmp_path.name + str(time.time_ns())
    svc = _prepare_operation_manager(tmp_path, cfg)
    request = {
        "name": "report.publish",
        "target": "primary",
        "request_key": "stable",
        "input": {"value": 101},
    }

    def invoke(_: int) -> dict[str, Any]:
        return svc.operations.handle("a", "request", request)

    try:
        with ThreadPoolExecutor(2) as pool:
            assert sorted(r["state"] for r in pool.map(invoke, range(2))) == [
                "settled",
                "uncertain",
            ]
        assert len(calls) == 1
        with pytest.raises(StateError, match="conflicting_request"):
            svc.operations.handle("a", "request", {**request, "input": {"value": 4}})
        request["request_key"] = "again"
        assert invoke(0)["state"] == "uncertain"
        stored = json.dumps(svc.store.documents("organization_operation"))
        assert "private-token" not in stored and "value" not in stored
    finally:
        svc.store.close()
    svc = _prepare_operation_manager(tmp_path, cfg)
    try:
        assert invoke(0)["result"] == {"status": "published"}
        assert len(calls) == 2
        request["request_key"] = "new"

        def fail(stage: str) -> None:
            if stage == "before_commit":
                raise OSError()

        svc.store._fault = fail
        with pytest.raises(StorageError):
            invoke(0)
        assert len(calls) == 2
    finally:
        svc.store.close()


def test_cutoff_after_intent_prevents_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from heming.task_client import TaskClient

    svc = _prepare_operation_manager(tmp_path, _operation_config(tmp_path))
    try:
        saved = svc.operations._save

        def after_intent(key, row):
            saved(key, row)
            if row["state"] == "intent":
                svc.guidance.supervision = lambda: {"healthy": False}

        monkeypatch.setattr(svc.operations, "_save", after_intent)
        monkeypatch.setattr(
            TaskClient, "call", lambda *a, **kw: pytest.fail("late effect")
        )
        before = svc.operations.handle("a", "list", {})
        svc.store.put_documents(
            {("reminders", "a"): {"text": "Do not publish"}}, "reminder"
        )
        assert svc.operations.handle("a", "list", {}) == before
        request = {
            "name": "report.publish",
            "target": "primary",
            "request_key": "late",
            "input": {},
        }
        with pytest.raises(StateError, match="authoring_closed"):
            svc.operations.handle("a", "request", request)
        assert (
            svc.operations.handle("a", "status", {"request_key": "late"})["state"]
            == "denied"
        )
    finally:
        svc.store.close()


def test_managed_routes_use_selected_members_and_block_local_bypass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from importlib import metadata
    from types import SimpleNamespace

    from heming.plugins import EP_MGR_ROUTES

    loads = []

    def points(*, group):
        return (
            [
                SimpleNamespace(
                    name=name,
                    dist=SimpleNamespace(name="demo", version="1"),
                    load=lambda name=name: loads.append(name) or _DummyRoutePlugin(),
                )
                for name in ("active", "inactive")
            ]
            if group == EP_MGR_ROUTES
            else []
        )

    monkeypatch.setattr(metadata, "entry_points", points)
    with _short_socks_dir() as socks:
        cfg = _operation_config(tmp_path, socks_dir=str(socks), slots={"local": 1})
        assert cfg.host_binding
        cfg.host_binding["task_runtime"]["extensions"] = [
            {
                "name": "active",
                "group": EP_MGR_ROUTES,
                "distribution": "demo",
                "version": "1",
                "members": ["a"],
            }
        ]
        service = _prepare_operation_manager(tmp_path, cfg)
        service.start()
        try:
            a, b = (
                HemingMgrClient(
                    service.layout.agent.host_path, token=cfg.agent_tokens[k]
                )
                for k in ("a", "b")
            )
            assert a.request("GET", "/v1/custom/ping")[1]["caller"] == "a"
            with pytest.raises(HemingMgrError) as inactive:
                b.request("GET", "/v1/custom/ping")
            assert inactive.value.status_code == 404
            assert loads == ["active"]
            for body in ({"slots": {"host.claim": 1}}, {"resources": 1}):
                with pytest.raises(HemingMgrError):
                    a.request("POST", "/v1/leases", body=body)
            service.state.set_lifecycle("pause")
            with pytest.raises(HemingMgrError):
                a.request("POST", "/v1/leases", body={"slots": {"local": 1}})
        finally:
            service.stop()
