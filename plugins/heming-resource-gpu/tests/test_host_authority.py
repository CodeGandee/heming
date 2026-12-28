"""CPU-safe unit tests for host GPU authority, contracts, policies, and workarounds."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from heming_resource_gpu.host.authority import Authority
from heming_resource_gpu.host.contracts import (
    WEBSEARCH_TARGET,
    Allocation,
    Pin,
    PoolRequest,
    parse_contract,
)
from heming_resource_gpu.host.gpu_policy import (
    GpuPolicy,
    GpuPolicyError,
    load_gpu_policy,
)
from heming_resource_gpu.host.profiles import prefix_digest
from heming_resource_gpu.host.workaround_policy import (
    WorkaroundPolicyError,
    load_workarounds,
)
from heming_resource_gpu.models import HostGpuOverride
from heming_resource_gpu.scheduling import GpuOrder
from heming_resource_gpu.telemetry import FakeGPUProvider

U0 = "GPU-00000000-0000-0000-0000-000000000000"
U1 = "GPU-00000000-0000-0000-0000-000000000001"


def test_host_contracts_allocation_and_pool_request() -> None:
    """Verify host contracts generalize roles, reserved_slots, and Heming paths."""
    assert WEBSEARCH_TARGET == "/run/heming/websearch"

    alloc = parse_contract(
        Allocation,
        {
            "version": "v1",
            "uuids": [U0, U1],
            "gpu_order": {
                "version": 1,
                "workers": [U0],
                "reserved": [U1],
                "reserved_exclusive": [U1],
            },
            "pins": {U0: {"role": "agent"}, U1: {"role": "reserved"}},
        },
    )
    assert alloc.visible() == [U0]
    assert alloc.placement().reserved == (U1,)
    assert alloc.slots["reserved_slots"] == 1
    assert "eval_slots" not in alloc.slots

    # Custom high-priority role pins are valid identifiers
    pin = Pin(role="training", owner="trainer-01")
    assert pin.role == "training"

    # Host-only GPU policy keys rejected in allocation contracts
    with pytest.raises(HostGpuOverride):
        parse_contract(
            Allocation,
            {"version": "v1", "uuids": [U0], "gpu_reservation": {}},
        )

    req = PoolRequest(
        version="v1",
        operation="add",
        request_id="req-add-1",
        payload={"uuids": [U0, U1]},
    )
    assert req.operation == "add"
    order = GpuOrder(workers=[U0], reserved=[U1], reserved_exclusive=[U1])
    assert order.reserved == [U1]


def test_gpu_policy_and_workaround_policy_parsing(tmp_path: Path) -> None:
    """Verify host GPU policy and workaround policy YAML loading and validation."""
    default_policy = load_gpu_policy(None)
    assert isinstance(default_policy, GpuPolicy)
    assert len(default_policy.fingerprint) == 64

    policy_file = tmp_path / "gpu-policy.yaml"
    policy_file.write_text(
        "gpu_reservation:\n"
        "  vram:\n"
        "    target_ratio: 0.02\n"
        "    release_on_booking: true\n"
        "  sm:\n"
        "    target_utilization_pct: 0.0\n"
        "gpu_busyness:\n"
        "  averaging_window_seconds: 5.0\n"
        "  cooldown_seconds: 10.0\n",
        encoding="utf-8",
    )
    loaded = load_gpu_policy(policy_file)
    assert loaded.gpu_reservation.vram.release_on_booking is True
    assert loaded.gpu_busyness.cooldown_seconds == 10.0

    bad_policy = tmp_path / "bad-gpu-policy.yaml"
    bad_policy.write_text("gpu_reservation:\n  unknown_field: 1\n", encoding="utf-8")
    with pytest.raises(GpuPolicyError):
        load_gpu_policy(bad_policy)

    wa_file = tmp_path / "workarounds.yaml"
    wa_file.write_text("workarounds: {}\n", encoding="utf-8")
    parsed_wa = load_workarounds(wa_file)
    assert parsed_wa == {"workarounds": {}}

    bad_wa = tmp_path / "bad-workarounds.yaml"
    bad_wa.write_text("- not-a-mapping\n", encoding="utf-8")
    with pytest.raises(WorkaroundPolicyError):
        load_workarounds(bad_wa)


def test_prefix_digest_is_deterministic_and_tracks_changes(tmp_path: Path) -> None:
    """Verify self-contained ``prefix_digest`` hashes manifest, lock, and prefix."""
    project = tmp_path / "pixi-proj"
    project.mkdir(mode=0o700)
    prefix = project / ".pixi" / "envs" / "default"
    (prefix / "bin").mkdir(parents=True)
    (project / "pixi.toml").write_text("[workspace]\nname = 'test'\n", encoding="utf-8")
    (project / "pixi.lock").write_text("version: 6\n", encoding="utf-8")
    (prefix / "bin" / "tool").write_text("#!/bin/sh\n", encoding="utf-8")

    digest_a = prefix_digest(prefix)
    digest_b = prefix_digest(prefix)
    assert digest_a == digest_b
    assert len(digest_a) == 64

    (prefix / "bin" / "tool").write_text("#!/bin/sh\necho updated\n", encoding="utf-8")
    assert prefix_digest(prefix) != digest_a


def test_host_authority_pool_add_status_and_release_cpu_safe(tmp_path: Path) -> None:
    """Verify ``Authority`` pool membership add, status, and forced release using ``FakeGPUProvider``."""
    state_dir = tmp_path / "host-state"
    state_dir.mkdir(mode=0o700)
    provider = FakeGPUProvider(gpu_count=2)
    authority = Authority(
        state_dir,
        provider=provider,
        reservation_id="simulation-2",
    )
    try:
        add_req = PoolRequest(
            version="v1",
            operation="add",
            request_id="pool-add-1",
            payload={"uuids": [U0, U1]},
        )
        added = authority.pool_admin(add_req)
        assert set(added["members"]) == {U0, U1}
        assert added["members"][U0]["state"] == "managed"

        status_req = PoolRequest(
            version="v1",
            operation="status",
            request_id="pool-status-1",
            payload={},
        )
        status = authority.pool_admin(status_req)
        assert set(status["members"]) == {U0, U1}

        generations = {u: status["members"][u]["generation"] for u in (U0, U1)}
        release_req = PoolRequest(
            version="v1",
            operation="release",
            request_id="pool-release-1",
            payload={"member_generations": generations, "force": True},
        )
        released = authority.pool_admin(release_req)
        assert released["members"][U0]["state"] == "released"
    finally:
        authority.close()


def test_heming_run_mgr_cli_mounts_gpu_and_watchdog_entry_points() -> None:
    """Verify installed ``heming-run-mgr`` dynamically mounts ``gpu`` and ``watchdog``."""
    from heming_run_mgr.cli import main as run_mgr_main

    runner = CliRunner()
    root_help = runner.invoke(run_mgr_main, ["--help"])
    assert root_help.exit_code == 0
    assert "gpu" in root_help.output
    assert "watchdog" in root_help.output

    gpu_help = runner.invoke(run_mgr_main, ["gpu", "--help"])
    assert gpu_help.exit_code == 0
    assert "status" in gpu_help.output
    assert "run" in gpu_help.output
