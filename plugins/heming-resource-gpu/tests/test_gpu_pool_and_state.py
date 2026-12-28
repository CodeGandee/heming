"""CPU-safe unit tests for GPU telemetry, signaling, admission, bookings, and pool state."""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path

import pytest

from heming_resource_gpu.admission import Admission, AdmissionPolicy
from heming_resource_gpu.gpu_bookings import gpu_booking_exclusion
from heming_resource_gpu.gpu_health import DeviceHealth, Incident
from heming_resource_gpu.gpu_state import ClaimRequest, GpuRunState, GpuServeConfig
from heming_resource_gpu.models import (
    GpuDeviceRecord,
    GpuProcess,
    HostGpuOverride,
    reject_gpu_overrides,
)
from heming_resource_gpu.signaling import (
    FakeSignalBackend,
    SignalController,
    verify_proof,
)
from heming_resource_gpu.telemetry import (
    FakeGPUProvider,
    GpuSnapshot,
    check_idle_eligibility,
    fleet_idle,
    is_telemetry_idle,
    parse_nvidia_smi_apps_csv,
    parse_nvidia_smi_gpu_csv,
)


def test_nvidia_smi_csv_parsing_and_idle_checks() -> None:
    """Verify CSV telemetry parsers and strict vs normal idle classification."""
    gpu_csv = (
        "0, GPU-11111111-1111-1111-1111-111111111111, 0, 2, 81920\n"
        "1, GPU-22222222-2222-2222-2222-222222222222, [N/A], 512, 81920\n"
    )
    parsed = parse_nvidia_smi_gpu_csv(gpu_csv, probed_at=100.0)
    u0 = "GPU-11111111-1111-1111-1111-111111111111"
    u1 = "GPU-22222222-2222-2222-2222-222222222222"
    assert parsed[u0].utilization_pct == 0
    assert parsed[u0].memory_total_mib == 81920
    assert parsed[u1].utilization_pct is None
    assert parsed[u1].memory_used_mib == 512

    apps_csv = f"{u1}, 4242, 500, python3\n"
    apps = parse_nvidia_smi_apps_csv(apps_csv)
    assert apps[u1.lower()][0] == GpuProcess(
        pid=4242, memory_mib=500, process_name="python3"
    )

    assert is_telemetry_idle(parsed[u0], profile="strict", clean_vram=True)
    assert not is_telemetry_idle(parsed[u1], profile="strict", clean_vram=True)

    snap = GpuSnapshot(
        uuid=u0,
        name="Simulated GPU",
        driver_version="570.00",
        utilization_gpu_pct=0,
        memory_used_mib=0,
        graphics_mhz=1800,
        memory_mhz=2000,
        temperature_c=35.0,
        power_draw_w=40.0,
        pids=(),
        observed_at=1000.0,
    )
    assert snap.idle is True
    assert GpuSnapshot.from_dict(snap.to_dict(include_pids=True)) == snap
    ok, reasons = check_idle_eligibility(snap)
    assert ok is True and reasons == ()


def test_fake_signal_backend_proof_and_controller() -> None:
    """Verify simulated standby VRAM/SM signals, lifetime proof verification, and release."""
    provider = FakeGPUProvider(gpu_count=2)
    u0 = provider.discover_gpus()[0][1]
    backend = FakeSignalBackend(provider)
    controller = SignalController(backend)

    alloc = backend.allocate(u0, 64, "vram_and_sm_pulse")
    assert alloc.allocated_bytes == 64 * 1024 * 1024
    snap = backend.snapshot(u0)
    assert snap.active is True
    assert snap.proof is not None
    assert verify_proof(snap.proof, u0) is True
    assert verify_proof(snap.proof, "GPU-other") is False

    err = controller.release_with_lock(u0)
    assert err is None
    assert backend.snapshot(u0).active is False
    assert verify_proof(snap.proof, u0) is False


def test_gpu_admission_health_escalation_and_recovery() -> None:
    """Verify ``Admission`` classification and ``DeviceHealth`` escalation to red and recovery."""
    provider = FakeGPUProvider(gpu_count=1)
    u0 = provider.discover_gpus()[0][1]
    gpu = GpuDeviceRecord(uuid=u0, index=0)
    policy = AdmissionPolicy(
        target_bytes=lambda total: 0,
        threshold_bytes=lambda total: float(total) * 0.05,
        release_memory=False,
        release_sm=True,
        sm_target=0.0,
        sm_threshold=5.0,
        window_seconds=5.0,
        cooldown_seconds=5.0,
        fingerprint="test-rev",
    )
    adm = Admission(policy)
    since = time.monotonic()
    sample = provider.probe_all([u0])[u0]
    assert fleet_idle(sample, u0, 0, since) is True
    assert adm.observe(gpu, sample, since, time.monotonic(), None) is True
    color, reason = adm.classify(gpu, time.monotonic())
    assert color == "green" and reason is None

    status = adm.status(gpu, time.time(), time.monotonic())
    assert status["worker_eligible"] is True
    assert status["reserved_eligible"] is True
    assert "judge_eligible" not in status

    health = DeviceHealth()
    for i in range(3):
        assert health.record(
            Incident(key=f"fault-{i}", reason="xid_43", at=100.0 + i, policy="rev1"),
            policy.health,
        )
    assert health.red is True
    assert health.due(
        100.0 + 2 + policy.health.recovery.interval_seconds, policy.health
    )
    assert health.checked(True, 200.0, policy.health, "rev1") is False
    assert health.checked(True, 265.0, policy.health, "rev1") is True
    assert health.red is False and health.blocked is None


def test_gpu_run_state_priority_leasing_fencing_and_restore(tmp_path: Path) -> None:
    """Verify ``GpuRunState`` priority scheduling with configurable reserved role and persistence."""
    provider = FakeGPUProvider(gpu_count=1)
    u0 = provider.discover_gpus()[0][1]
    cfg = GpuServeConfig.from_mapping(
        {
            "run_id": "pool-state-test",
            "eligible_gpus": [u0],
            "slots": {"reserved_slots": 1},
            "reserved_role": "reserved",
            "reserved_slot_name": "reserved_slots",
        }
    )
    events_log = tmp_path / "events.jsonl"
    state = GpuRunState(cfg, provider, events_log_path=events_log)

    code, lease_a = state.claim_lease(
        ClaimRequest(holder="agent-1", role="agent", gpus=1, wait_s=0)
    )
    assert code == 200
    assert lease_a["gpu_uuids"] == [u0]

    # Enqueue ordinary agent, then high-priority reserved request -> reserved dequeues ahead
    code_b, lease_b = state.claim_lease(
        ClaimRequest(holder="agent-2", role="agent", gpus=1, wait_s=0)
    )
    assert code_b == 202
    code_r, lease_r = state.claim_lease(
        ClaimRequest(
            holder="reserved",
            role="reserved",
            gpus=1,
            slots={"reserved_slots": 1},
            clean_vram=True,
            idle_profile="strict",
            from_admin_socket=True,
            wait_s=0,
        )
    )
    assert code_r == 202
    queue = state.get_queue()["queue"]
    assert queue[0]["lease_id"] == lease_r["lease_id"]
    assert queue[1]["lease_id"] == lease_b["lease_id"]

    # Releasing agent-1 should grant reserved first
    state.release_lease(lease_a["lease_id"], caller_id="agent-1", from_admin=False)
    r_detail = state.get_lease(
        lease_r["lease_id"], caller_id="reserved", from_admin=True
    )
    assert r_detail["status"] == "granted"

    # Fence and unfence
    fenced = state.fence_gpu(u0, "watchdog", reason="stale_context")
    assert fenced["fenced"] is True
    assert fenced["lease_active"] is True
    unfenced = state.unfence_gpu(u0, "watchdog")
    assert unfenced["fenced"] is False

    # Reject host-only GPU overrides in run-level mappings
    with pytest.raises(HostGpuOverride, match="heming-host-mgr"):
        reject_gpu_overrides({"gpu_reservation": {"vram": {"target_ratio": 0.05}}})


def test_gpu_booking_exclusion_reads_external_registry(tmp_path: Path) -> None:
    """Verify ``gpu_booking_exclusion`` reads verified external bookings and fails closed."""
    u0 = "GPU-11111111-1111-1111-1111-111111111111"
    u1 = "GPU-22222222-2222-2222-2222-222222222222"
    uid = os.getuid()
    tmp_path.chmod(0o755)
    assert gpu_booking_exclusion(tmp_path, u0, uid) == "booking_authority_unavailable"

    reg_dir = tmp_path / "external-bookings"
    reg_dir.mkdir(mode=0o700)
    db = reg_dir / "registry.sqlite3"
    boot_id = (
        Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
    )
    conn = sqlite3.connect(db)
    try:
        conn.execute(
            "CREATE TABLE policy_state (id INTEGER PRIMARY KEY, applied_revision TEXT, published_boot TEXT)"
        )
        conn.execute("CREATE TABLE bookings (gpu_uuid TEXT PRIMARY KEY)")
        conn.execute(
            "INSERT INTO policy_state (id, applied_revision, published_boot) VALUES (1, 'rev-1', ?)",
            (boot_id,),
        )
        conn.execute("INSERT INTO bookings (gpu_uuid) VALUES (?)", (u0,))
        conn.commit()
    finally:
        conn.close()
    db.chmod(0o600)

    assert gpu_booking_exclusion(tmp_path, u0, uid) == "external_booking"
    assert gpu_booking_exclusion(tmp_path, u1, uid) is None
