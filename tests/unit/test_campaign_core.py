"""Unit tests for Heming generic campaign manifest, release gate, canary, and proofs."""

from __future__ import annotations

import hashlib
import json
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from heming.campaign.canary import CanarySpec, run_canary_preflight
from heming.campaign.manifest import (
    DEFAULT_MAX_SOCKET_BYTES,
    ExternalEndpoints,
    ManifestError,
    ModelTransportConfig,
    RunConfig,
    SupportReceiptRef,
    agent_socket_bind_mount,
    build_run_manifest,
    load_run_manifest,
    validate_agent_container_mounts,
    validate_model_transport,
)
from heming.campaign.operator_proofs import OperatorProofError, verify_proofs
from heming.campaign.release_gate import (
    CHECK_SPECS,
    CheckRecord,
    effective_check_registry,
    evaluate_release_gate,
    validate_release_assessment_dir,
)
from heming.mgr.config import load_config_file
from heming.plugins import (
    AuditCheckSpec,
    AuditFinding,
    BaseLifecycleAuditHook,
    PluginRegistry,
)


@contextmanager
def _short_tmp_dir() -> Iterator[Path]:
    """Provide a short temporary directory so Unix socket paths fit safely."""
    with tempfile.TemporaryDirectory(prefix="hm-camp-") as raw:
        yield Path(raw)


def _sample_endpoints() -> ExternalEndpoints:
    return ExternalEndpoints(
        model_transport=ModelTransportConfig(
            mode="direct_ip",
            endpoint_url="http://127.0.0.1:8000/v1",
            model="test-model",
        )
    )


class _DummyAuditHook(BaseLifecycleAuditHook):
    """LifecycleAuditHook adding one required release-gate check and custom checks."""

    def __init__(self, *, pass_gate: bool = True, pass_canary: bool = True) -> None:
        super().__init__(name="dummy-audit-hook")
        self.pass_gate = pass_gate
        self.pass_canary = pass_canary
        self.seen_stages: list[str] = []

    def release_gate_checks(self) -> Sequence[AuditCheckSpec]:
        return (
            AuditCheckSpec(
                check_id="plugin.synthetic_ready",
                guide="agent-fleet-checklist.md",
                section="Runtime placement",
                description="Synthetic plugin preflight verified.",
                required=True,
            ),
        )

    def run_canary(self, context: Mapping[str, Any]) -> Sequence[AuditFinding]:
        self.seen_stages.append(f"canary:{context.get('task_id')}")
        return (
            AuditFinding(
                hook_name=self.name,
                stage="canary",
                check_id="plugin.canary_probe",
                passed=self.pass_canary,
                detail="synthetic canary check ok"
                if self.pass_canary
                else "synthetic canary failure",
            ),
        )

    def run_release_gate(self, context: Mapping[str, Any]) -> Sequence[AuditFinding]:
        self.seen_stages.append(f"release_gate:{context.get('run_id')}")
        return (
            AuditFinding(
                hook_name=self.name,
                stage="release_gate",
                check_id="plugin.synthetic_ready",
                passed=self.pass_gate,
                detail="synthetic release gate ok"
                if self.pass_gate
                else "synthetic release gate failure",
            ),
        )


def test_manifest_build_load_transport_and_mount_isolation(tmp_path: Path) -> None:
    """Verify RunManifest persistence, short sockets, transport checks, and mount boundaries."""
    # Rejects Accept=yes socket launchers and non-persistent SSH tunnels.
    with pytest.raises(ManifestError, match="Accept=yes"):
        validate_model_transport(
            ModelTransportConfig(
                mode="ssh_tunnel",
                endpoint_url="http://127.0.0.1:8000/v1",
                model="m1",
                ssh_persistent=True,
                systemd_socket_accept=True,
            )
        )
    with pytest.raises(ManifestError, match="ssh_persistent=True"):
        ModelTransportConfig(
            mode="ssh_tunnel",
            endpoint_url="http://127.0.0.1:8000/v1",
            model="m1",
            ssh_persistent=False,
        )

    run_dir = tmp_path / "run-alpha"
    # Verify strict 65-byte budget when using a short root like /tmp/s.
    short_manifest = build_run_manifest(
        RunConfig(
            run_id="campaign-alpha-01",
            run_dir=run_dir,
            endpoints=_sample_endpoints(),
            socks_root=Path("/tmp/s"),
            max_socket_path_bytes=DEFAULT_MAX_SOCKET_BYTES,
        ),
        write_files=False,
    )
    for binding in short_manifest.sockets.values():
        assert len(str(binding.host_path).encode("utf-8")) < DEFAULT_MAX_SOCKET_BYTES

    with _short_tmp_dir() as socks_root:
        cfg = RunConfig(
            run_id="campaign-alpha-01",
            run_dir=run_dir,
            endpoints=_sample_endpoints(),
            slots={"cpu_eval": 2},
            agent_ids=("w1", "w2"),
            socks_root=socks_root,
        )
        manifest = build_run_manifest(cfg)
        assert (run_dir / "run-manifest.json").is_file()
        assert (run_dir / "heming-run-mgr-serve.yaml").is_file()
        for binding in manifest.sockets.values():
            assert len(str(binding.host_path).encode("utf-8")) <= 107

        reloaded = load_run_manifest(run_dir)
        assert reloaded.run_id == manifest.run_id
        assert reloaded.slots == {"cpu_eval": 2}
        assert set(reloaded.agents) == {"w1", "w2"}
        for member in reloaded.agents.values():
            assert load_config_file(member.config_path)["socket"] == str(
                reloaded.socket_path("resource_agent")
            )

        # Single-file agent.sock bind mount passes validation.
        agent_mount = agent_socket_bind_mount(reloaded)
        validate_agent_container_mounts(reloaded, [agent_mount])

        # Exposing admin.sock or run_dir fails validation.
        with pytest.raises(ManifestError, match="privileged socket path"):
            validate_agent_container_mounts(
                reloaded,
                [
                    agent_mount,
                    (
                        reloaded.sockets["resource_admin"].host_path,
                        "/run/heming/admin.sock",
                    ),
                ],
            )
        with pytest.raises(ManifestError, match="private host run directory"):
            validate_agent_container_mounts(
                reloaded,
                [agent_mount, (run_dir, "/run/host-dir")],
            )

    # SupportReceiptRef verifies digest and run_id.
    receipt_path = tmp_path / "support-receipt.json"
    receipt_bytes = json.dumps(
        {"run_id": "campaign-alpha-01", "schema_version": 1, "services": {}}
    ).encode("utf-8")
    receipt_path.write_bytes(receipt_bytes)
    ref = SupportReceiptRef(
        path=receipt_path.resolve(),
        sha256=hashlib.sha256(receipt_bytes).hexdigest(),
    )
    assert ref.read("campaign-alpha-01")["run_id"] == "campaign-alpha-01"
    with pytest.raises(ManifestError, match="Foreign or incompatible"):
        ref.read("other-run")


def test_release_gate_core_and_lifecycle_audit_hook(tmp_path: Path) -> None:
    """Verify stable-ID release gating with LifecycleAuditHook extensions."""
    hook = _DummyAuditHook(pass_gate=True)
    registry = PluginRegistry()
    registry.register_hook(hook)

    effective = effective_check_registry(registry)
    assert "plugin.synthetic_ready" in effective
    assert all(spec.check_id in effective for spec in CHECK_SPECS)

    all_checks = [
        CheckRecord(
            check_id=cid,
            status="passed",
            evidence=(f"verified {cid}",),
        )
        for cid in sorted(effective)
    ]
    checklist_bytes = json.dumps(
        {"checks": [c.to_dict() for c in all_checks]}
    ).encode("utf-8")
    native_bindings: dict[str, dict[str, str]] = {
        "w1": {"generation": "g1", "native_session_id": "s1"},
        "w2": {"generation": "g2", "native_session_id": "s2"},
    }
    gate: dict[str, Any] = {
        "passed": True,
        "run_id": "run-gate-1",
        "container_id": "cid-1",
        "container_started_at": "2026-12-25T00:00:00Z",
        "roster": ["w1", "w2"],
        "checklist_sha256": hashlib.sha256(checklist_bytes).hexdigest(),
        "native_bindings": native_bindings,
    }

    report = evaluate_release_gate(
        gate=gate,
        checks=all_checks,
        expected_run_id="run-gate-1",
        expected_container_id="cid-1",
        expected_container_started_at="2026-12-25T00:00:00Z",
        expected_roster=["w1", "w2"],
        checklist_bytes=checklist_bytes,
        current_native_bindings=native_bindings,
        registry=registry,
    )
    assert report.passed is True
    assert report.errors == ()
    assert len(report.hook_findings) == 1
    assert "release_gate:run-gate-1" in hook.seen_stages

    # Missing plugin required check fails gate.
    reduced = [c for c in all_checks if c.check_id != "plugin.synthetic_ready"]
    missing_report = evaluate_release_gate(
        gate=gate,
        checks=reduced,
        expected_run_id="run-gate-1",
        expected_container_id="cid-1",
        expected_container_started_at="2026-12-25T00:00:00Z",
        expected_roster=["w1", "w2"],
        registry=registry,
    )
    assert missing_report.passed is False
    assert "plugin.synthetic_ready" in missing_report.missing_ids

    # Failing hook causes gate failure even when checklist records are passed.
    fail_reg = PluginRegistry()
    fail_reg.register_hook(_DummyAuditHook(pass_gate=False))
    fail_report = evaluate_release_gate(
        gate=gate,
        checks=all_checks,
        expected_run_id="run-gate-1",
        expected_container_id="cid-1",
        expected_container_started_at="2026-12-25T00:00:00Z",
        expected_roster=["w1", "w2"],
        registry=fail_reg,
    )
    assert fail_report.passed is False
    assert any("synthetic release gate failure" in err for err in fail_report.errors)

    # Disk assessment directory validation roundtrip.
    assess_dir = tmp_path / "assessment"
    assess_dir.mkdir()
    (assess_dir / "release.json").write_text(json.dumps(gate), encoding="utf-8")
    (assess_dir / "checklist.json").write_bytes(checklist_bytes)
    disk_report = validate_release_assessment_dir(
        assess_dir,
        expected_run_id="run-gate-1",
        expected_container_id="cid-1",
        expected_container_started_at="2026-12-25T00:00:00Z",
        expected_roster=["w1", "w2"],
        registry=registry,
    )
    assert disk_report.passed is True


def test_canary_preflight_end_to_end_with_audit_hook(tmp_path: Path) -> None:
    """Run a real 1-worker throwaway canary preflight and verify clean teardown."""
    hook = _DummyAuditHook(pass_canary=True)
    registry = PluginRegistry()
    registry.register_hook(hook)

    prod_dir = tmp_path / "prod-run"
    with _short_tmp_dir() as tmp_parent:
        prod_cfg = RunConfig(
            run_id="prod-campaign-01",
            run_dir=prod_dir,
            endpoints=_sample_endpoints(),
            slots={"eval": 2},
            agent_ids=("w1",),
        )
        report = run_canary_preflight(
            CanarySpec(
                production_config=prod_cfg,
                task_id="research-canary",
                tmp_parent=tmp_parent,
                keep_artifacts=False,
            ),
            registry=registry,
        )
        assert report.passed is True, [
            s.to_dict() for s in report.stages if not s.passed
        ]
        assert report.teardown_clean is True
        assert not report.canary_dir.exists()
        assert not prod_dir.exists()
        stage_names = {s.name for s in report.stages}
        assert {
            "service_health_and_isolation",
            "slot_lease_supervision",
            "hook:dummy-audit-hook:plugin.canary_probe",
            "storage_durability",
        } <= stage_names
        assert "canary:research-canary" in hook.seen_stages


def test_operator_proofs_valid_and_tampered(tmp_path: Path) -> None:
    """Verify sealed operator route proofs pass when intact and fail when tampered."""
    route = {
        "worker": "w1",
        "generation": "gen-1",
        "channel": "cccc",
        "namespace": "grp-1",
        "address": "w1@chat",
        "binding_id": "b-1",
        "operator": "admin-operator",
        "operator_binding_id": "op-1",
    }
    binding_payload = {
        "run_id": "proof-run",
        "revision": "rev-1",
        "operator": "admin-operator",
        "routes": [route],
    }
    binding_digest = hashlib.sha256(
        json.dumps(binding_payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    binding = {**binding_payload, "digest": binding_digest}
    scope = {
        "run_id": "proof-run",
        "revision": "rev-1",
        "binding_digest": binding_digest,
        "attempt_id": "att-1",
    }

    def _make_evidence(*, notice_id: str, ack: bool, notif_id: str) -> bytes:
        msg_id = f"msg-{notice_id}"
        ack_id = f"ack-{notice_id}" if ack else None
        body_text = f"[TEST att-1] notice {notice_id}"
        obs: list[dict[str, Any]] = [
            {"status": "accepted", "message_id": msg_id},
            {"status": "delivered", "message_id": msg_id},
        ]
        if ack:
            obs.append(
                {"status": "acknowledged", "message_id": msg_id, "ack_id": ack_id}
            )
        notice: dict[str, Any] = {
            "run_id": "proof-run",
            "revision": "rev-1",
            "binding_digest": binding_digest,
            "operator": "admin-operator",
            "accepted": True,
            "ack": ack,
            "probe": ack,
            "notice_id": notice_id,
            "request_id": f"req-{notice_id}",
            "reply_to": None,
            "body": body_text,
            "epoch": 2,
            "target": "w1" if ack else None,
            "channel": "cccc" if ack else None,
            "pending_ack": [],
            "routes": [
                {
                    **route,
                    "operation_id": f"op-{notice_id}",
                    "message_id": msg_id,
                    "ack_id": ack_id,
                    "observations": obs,
                }
            ],
        }
        received_payload = {
            "run_id": "proof-run",
            "notice_id": notice_id,
            "body": body_text,
            "epoch": 2,
            "request_id": f"req-{notice_id}",
            "probe": ack,
            "ack_requested": ack,
        }
        record: dict[str, Any] = {
            **scope,
            "route": route,
            "notice": notice,
            "gateway": {
                "notification_id": notif_id,
                "turn_id": f"turn-{notice_id}",
                "reminders_enabled": False,
                "message_id": msg_id,
                "worker": "w1",
                "generation": "gen-1",
                "channel": "cccc",
                "binding_id": "b-1",
            },
            "received": {
                "id": msg_id,
                "by": "admin-operator",
                "to": ["w1"],
                "text": json.dumps(received_payload),
            },
        }
        if ack:
            record["response"] = {
                "id": ack_id,
                "by": "w1",
                "to": ["admin-operator"],
                "text": json.dumps(
                    {
                        "ack": True,
                        "agent_id": "w1",
                        "run_id": "proof-run",
                        "notice_id": notice_id,
                        "epoch": 2,
                        "request_id": f"req-{notice_id}",
                    }
                ),
            }
        return json.dumps(record).encode("utf-8")

    ord_bytes = _make_evidence(notice_id="n-ord", ack=False, notif_id="notif-1")
    prb_bytes = _make_evidence(notice_id="n-prb", ack=True, notif_id="notif-2")
    (tmp_path / "ord.json").write_bytes(ord_bytes)
    (tmp_path / "prb.json").write_bytes(prb_bytes)
    interactions = {
        **scope,
        "operator_binding": binding,
        "operator_proofs": [
            {
                "route": route,
                "ordinary": {
                    "ref": "ord.json",
                    "sha256": hashlib.sha256(ord_bytes).hexdigest(),
                },
                "probe": {
                    "ref": "prb.json",
                    "sha256": hashlib.sha256(prb_bytes).hexdigest(),
                },
            }
        ],
    }
    (tmp_path / "interactions.json").write_text(
        json.dumps(interactions), encoding="utf-8"
    )

    verify_proofs(
        tmp_path,
        run_id="proof-run",
        revision="rev-1",
        binding=binding,
        attempt_id="att-1",
        generations={"w1": "gen-1"},
    )

    # Tampering with ord.json breaks digest verification.
    (tmp_path / "ord.json").write_bytes(ord_bytes + b" ")
    with pytest.raises(OperatorProofError):
        verify_proofs(
            tmp_path,
            run_id="proof-run",
            revision="rev-1",
            binding=binding,
            attempt_id="att-1",
            generations={"w1": "gen-1"},
        )
