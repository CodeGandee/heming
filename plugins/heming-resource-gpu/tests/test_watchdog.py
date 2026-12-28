"""CPU-safe unit tests for the extracted CUDA watchdog subsystem."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

import pytest

from heming_resource_gpu.watchdog.gpu_telemetry import GpuSample
from heming_resource_gpu.watchdog.http_service import (
    HttpWatchdogConfig,
    WatchdogHttpApp,
)
from heming_resource_gpu.watchdog.lease_journal import check_gpu_uuid
from heming_resource_gpu.watchdog.ledger import Ledger, WatchdogError
from heming_resource_gpu.watchdog.policy import PolicyError, compose_policy

U0 = "GPU-11111111-1111-1111-1111-111111111111"


def test_watchdog_policy_composes_bundled_host_and_job_configs(tmp_path: Path) -> None:
    """Verify Hydra policy composition works for ``host/gpu`` and ``host/cpu`` configs."""
    cfg_file = tmp_path / "watchdog.yaml"
    cfg_file.write_text(
        "\n".join(
            [
                "defaults:",
                "  - host: gpu",
                "  - executor: cgroup",
                "  - job_policy@jobs.default: hard_deadline",
                "  - job_policy@jobs.explore: exploratory",
                "  - maintenance_policy@maintenance.stale: stale_cuda_context",
                "  - _self_",
                "host:",
                f"  gpu_uuids: [{U0}]",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    policy = compose_policy(cfg_file, ["host.default_reserved_s=90"])
    assert policy.policy.host.name == "gpu"
    assert policy.policy.host.default_reserved_s == 90
    assert policy.policy.jobs["default"].wall_time_s == 90
    assert policy.policy.jobs["explore"].allow_amendment is True
    assert policy.policy.maintenance["stale"].handler == "stale_cuda_context"
    assert policy.source == str(cfg_file.resolve())

    # Reject invalid GPU UUIDs
    with pytest.raises(PolicyError):
        compose_policy(cfg_file, ["host.gpu_uuids=[not-a-uuid]"])


def test_watchdog_cuda_check_source_and_configs_bundled() -> None:
    """Verify ``cuda/check.cu`` and YAML configs are packaged cleanly with zero leaks."""
    wd_root = resources.files("heming_resource_gpu.watchdog")
    check_cu = wd_root.joinpath("cuda", "check.cu").read_text(encoding="utf-8")
    assert "cudaDeviceReset" in check_cu or "__global__" in check_cu
    assert "rsikern" not in check_cu.lower()

    host_gpu = wd_root.joinpath("configs", "host", "gpu.yaml").read_text(
        encoding="utf-8"
    )
    assert "default_reserved_s:" in host_gpu
    assert "b200" not in host_gpu.lower()
    assert "judge" not in host_gpu.lower()


def test_watchdog_ledger_lease_validation_and_http_app_lifecycle(
    tmp_path: Path,
) -> None:
    """Verify Ledger, GPU UUID validation, GpuSample, and WatchdogHttpApp."""
    assert check_gpu_uuid(U0) == U0
    with pytest.raises(ValueError):
        check_gpu_uuid("GPU-invalid")

    sample = GpuSample(
        gpu_uuid=U0,
        pci="0000:01:00.0",
        observed_boot_ns=1_000,
        utilization=0,
        used_mib=0,
        graphics_pct=0.0,
        sm_pct=0.0,
        processes=(),
        clients=(),
    )
    assert sample.occupants == frozenset()

    db_path = tmp_path / "ledger.sqlite3"
    ledger = Ledger(db_path)
    with pytest.raises(WatchdogError):
        ledger.active()

    state_dir = tmp_path / "wd-state"
    state_dir.mkdir(mode=0o700)
    app = WatchdogHttpApp(
        HttpWatchdogConfig(
            socket_path=tmp_path / "watchdog.sock",
            mgr_admin_socket=tmp_path / "admin.sock",
            run_id="wd-unit-run",
            state_dir=state_dir,
            database_path=state_dir / "ledger.sqlite3",
            host_name="test-host",
        )
    )
    try:
        health = app.health()
        assert health["service"] == "heming-watchdog"
        assert health["run_id"] == "wd-unit-run"
    finally:
        app.close()
