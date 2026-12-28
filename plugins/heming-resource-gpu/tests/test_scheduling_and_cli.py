"""Unit tests for generalized GPU scheduling, selection, and host/run CLI plugins."""

from __future__ import annotations

import json

import click
import pytest
from click.testing import CliRunner

from heming.commands import ManagerGroup, mount_cli_plugins
from heming.plugins import reset_registry
from heming_resource_gpu.gpu_selection import (
    ActorPools,
    GpuSelectionError,
    resolve_gpus,
)
from heming_resource_gpu.models import PinSpec
from heming_resource_gpu.scheduling import (
    GpuOrder,
    drain_offsets,
    placement,
    reject_overrides,
    resolve_schedule,
    validate_grant,
    worker_permissions,
)
from heming_resource_gpu.telemetry import FakeGPUProvider

U0 = "GPU-00000000-0000-0000-0000-000000000000"
U1 = "GPU-00000000-0000-0000-0000-000000000001"
U2 = "GPU-00000000-0000-0000-0000-000000000002"


def test_generalized_placement_and_schedule_with_custom_reserved_role() -> None:
    """Verify placement and schedule resolution support arbitrary reserved role names."""
    order = GpuOrder(workers=[U0, U1], reserved=[U1, U2], reserved_exclusive=[U2])
    pins = {U0: PinSpec(role="agent"), U2: PinSpec(role="benchmark")}
    pool = placement(
        [U0, U1, U2],
        [],
        pins,
        order=order,
        reserved_role="benchmark",
    )
    assert pool.workers == (U0, U1)
    assert pool.reserved == (U1, U2)
    assert pool.width == 2

    perms = worker_permissions(["a1", "a2"], {"a1": False})
    assert perms == {"a1": False, "a2": True}

    report = resolve_schedule(
        "run-1",
        ["a1", "a2"],
        [U0, U1, U2],
        [],
        pins,
        {"reserved": {"max_pending_per_agent": 2, "execution_timeout_seconds": 300}},
        order=order,
        worker_overrides={"a1": False},
        reserved_role="benchmark",
    )
    assert report["reserved_role"] == "benchmark"
    assert report["reserved_width"] == 2
    assert report["max_pending"] == 4
    assert report["worst_grant_offset_seconds"] == 600
    assert report["worst_execution_offset_seconds"] == 900
    assert "judge_width" not in report

    # Verify validate_grant accepts matching drain authority
    grant_off, end_off = drain_offsets(2, 2, 300)
    assert (grant_off, end_off) == (300, 600)
    validate_grant(
        {
            "schedule_revision": report["schedule_revision"],
            "phase": "drain",
            "cutoff_utc": 1000.0,
            "acquire_before_utc": 1200.0,
            "grant_before_utc": 1300.0,
            "execution_end_utc": 1600.0,
            "drain": {
                "registration_id": "reg-1",
                "run_id": "run-1",
                "schedule_revision": report["schedule_revision"],
                "cutoff_utc": 1000.0,
                "unfinished_count": 2,
                "reserved_width": 2,
                "execution_timeout_seconds": 300,
                "grant_before_utc": 1300.0,
                "execution_end_utc": 1600.0,
                "operation_ids": ["op-1", "op-2"],
            },
        },
        registration_id="reg-1",
        run_id="run-1",
        operation_id="op-1",
        purpose="reserved-run",
        schedule_revision=report["schedule_revision"],
        reserved_width=2,
        execution_timeout_seconds=300,
    )

    with pytest.raises(ValueError, match="retired"):
        reject_overrides({"drain_seconds": 60})


def test_gpu_selection_resolves_indices_and_rejects_conflicts() -> None:
    """Verify ``resolve_gpus`` resolves indices via provider and enforces exclusions."""
    provider = FakeGPUProvider(gpu_count=3)
    pools = ActorPools(workers=[0, 1], reserved=[1, 2], reserved_exclusive=[2])
    sel = resolve_gpus(pools, [], {}, provider=provider)
    assert sel.devices == (U0, U1, U2)
    assert sel.pins[U0].role == "agent"
    assert sel.pins[U2].role == "reserved"
    assert sel.indices == {U0: 0, U1: 1, U2: 2}

    with pytest.raises(GpuSelectionError, match="conflicts with exclusions"):
        resolve_gpus(pools, [1], {}, provider=provider)


def test_host_cli_plugin_mount_help_and_commands() -> None:
    """Verify ``GpuHostCliPlugin`` mounts ``gpu`` and ``watchdog`` via entry points."""
    reset_registry()
    try:

        @click.group("heming-host-mgr", cls=ManagerGroup)
        def root() -> None:
            """Test host CLI root."""

        mounted = mount_cli_plugins(root, "host")
        assert "gpu" in mounted
        runner = CliRunner()

        for args in (
            ["--help"],
            ["gpu", "--help"],
            ["gpu", "pool", "--help"],
            ["gpu", "serve", "--help"],
            ["gpu", "discover", "--help"],
            ["gpu", "select", "--help"],
            ["gpu", "schedule", "--help"],
            ["watchdog", "--help"],
            ["watchdog", "serve", "--help"],
            ["watchdog", "config", "--help"],
            ["watchdog", "maintenance", "--help"],
            ["watchdog", "resources", "--help"],
            ["watchdog", "workarounds", "--help"],
        ):
            res = runner.invoke(root, args)
            assert res.exit_code == 0, f"{args} failed: {res.output}"

        # Retired verbs produce clean PublicError diagnostics
        retired = runner.invoke(root, ["gpu", "allocate"])
        assert retired.exit_code != 0
        assert "retired_gpu_command" in retired.output

        # Discover & select & schedule run cleanly on CPU with simulated GPUs
        disc = runner.invoke(
            root, ["gpu", "discover", "--simulate-gpus", "2", "--json"]
        )
        assert disc.exit_code == 0
        assert len(json.loads(disc.output)["gpus"]) == 2

        sel = runner.invoke(
            root,
            [
                "gpu",
                "select",
                "--simulate-gpus",
                "2",
                "--worker-gpu",
                "0",
                "--reserved-gpu",
                "1",
            ],
        )
        assert sel.exit_code == 0
        assert json.loads(sel.output)["devices"] == [U0, U1]

        sched = runner.invoke(
            root,
            [
                "gpu",
                "schedule",
                "--run-id",
                "r1",
                "--member",
                "m1",
                "--device",
                U0,
            ],
        )
        assert sched.exit_code == 0
        assert json.loads(sched.output)["reserved_width"] == 1
    finally:
        reset_registry()


def test_run_cli_plugin_mount_and_help() -> None:
    """Verify ``GpuRunCliPlugin`` mounts ``gpu`` and ``watchdog`` via entry points."""
    reset_registry()
    try:

        @click.group("heming-run-mgr", cls=ManagerGroup)
        def root() -> None:
            """Test run CLI root."""

        mounted = mount_cli_plugins(root, "run")
        assert "gpu" in mounted
        runner = CliRunner()

        for args in (
            ["--help"],
            ["gpu", "--help"],
            ["gpu", "status", "--help"],
            ["gpu", "queue", "--help"],
            ["gpu", "run", "--help"],
            ["gpu", "reserve", "--help"],
            ["gpu", "release", "--help"],
            ["gpu", "cancel", "--help"],
            ["gpu", "fence", "--help"],
            ["gpu", "unfence", "--help"],
            ["watchdog", "--help"],
            ["watchdog", "status", "--help"],
            ["watchdog", "inspect", "--help"],
        ):
            res = runner.invoke(root, args)
            assert res.exit_code == 0, f"{args} failed: {res.output}"

        missing_sep = runner.invoke(root, ["gpu", "run", "echo", "hi"])
        assert missing_sep.exit_code != 0
        assert "--" in missing_sep.output
    finally:
        reset_registry()


def test_run_cli_resolve_client_prefers_worker_client_for_non_admin() -> None:
    """Verify ``cli_run._resolve_client`` delegates non-admin calls to ``worker_client()``."""
    from heming.mgr.client import HemingMgrClient
    from heming.mgr.config import ClientConfig
    from heming_resource_gpu.cli_run import _resolve_client

    calls: list[str] = []

    class _FakeParentCtx:
        def worker_client(self) -> tuple[HemingMgrClient, ClientConfig]:
            calls.append("worker_client")
            return HemingMgrClient("/tmp/agent.sock"), ClientConfig(
                socket="/tmp/agent.sock"
            )

        def resolve_client(
            self, *, prefer_admin: bool = False
        ) -> tuple[HemingMgrClient, ClientConfig]:
            calls.append(f"resolve_client(prefer_admin={prefer_admin})")
            return HemingMgrClient("/tmp/admin.sock"), ClientConfig(
                socket="/tmp/admin.sock"
            )

    ctx = click.Context(click.Command("gpu"), obj=_FakeParentCtx())
    worker_client, _ = _resolve_client(ctx, prefer_admin=False)
    admin_client, _ = _resolve_client(ctx, prefer_admin=True)
    assert worker_client.socket_path == "/tmp/agent.sock"
    assert admin_client.socket_path == "/tmp/admin.sock"
    assert calls == ["worker_client", "resolve_client(prefer_admin=True)"]
