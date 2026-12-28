"""Host retirement must use the current administrative manager contract."""

from __future__ import annotations

import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import pytest

from heming.campaign import RunManifest
from heming.campaign.supervisor import UdsResponse
from heming.mgr.admin_auth import provision_admin
from heming.mgr.config import ServeConfig
from heming.mgr.server import HemingMgrService
from heming.support import Request
from heming_host_mgr import runtime_plan, support_checks, support_workers
from heming_host_mgr.deployment import Deployment
from heming_host_mgr.support_inputs import Blocked, Object


def _deployment(run: Path, socket: Path) -> Deployment:
    manifest = Mock(spec=RunManifest)
    manifest.socket_path.return_value = socket
    return Deployment(
        run,
        {"generation": 1, "host_services": ["manager"], "manager_backend": "sqlite"},
        Request.model_construct(run_id="run-01", registration_id="reg-01"),
        manifest,
    )


def test_live_manager_closeout(tmp_path: Path) -> None:
    """Check actual admin responses through idle, drain and stop on one socket."""
    with TemporaryDirectory(prefix="hm-sock-") as socks:
        service = HemingMgrService(
            tmp_path,
            ServeConfig(
                run_id="run-01",
                socks_dir=socks,
                admin_token_sha256=provision_admin(tmp_path),
                slots={"work": 1},
            ),
        )
        service.start()
        try:
            dep = _deployment(tmp_path, service.layout.admin.host_path)
            support_checks._manager_idle(dep, time.monotonic() + 5)
            with (
                patch.object(Deployment, "load", return_value=dep),
                patch.object(support_workers, "worker_plan", return_value={}),
                patch.object(support_workers, "_worker", return_value={"Id": "test"}),
            ):
                result = runtime_plan.control(tmp_path, "drain", timeout=2, wait=True)
            assert result["drained"] and result["final_status"]["state"] == "draining"
            proof = support_checks._stop(dep, time.monotonic() + 5)
            assert proof["run_id"] == "run-01" and proof["state"] == "stopped"
        finally:
            service.stop()


def _status() -> Object:
    return {
        "run_id": "run-01",
        "state": "active",
        "effective_state": "active",
        "queue_depth": 0,
        "unresolved_operations": 0,
        "slots": {},
        "resources": [],
        "leases": [],
        "state_store": {
            "ready": True,
            "backend": "sqlite",
            "generation": 1,
            "revision": 23,
        },
    }


def test_incomplete_or_busy_status_blocks_stop(tmp_path: Path) -> None:
    """Never issue stop for stale, unverified, incomplete or busy live status."""
    dep = _deployment(tmp_path, tmp_path / "admin.sock")
    provision_admin(tmp_path)
    idle = _status()
    store = idle["state_store"]
    invalid = [{k: v for k, v in idle.items() if k != missing} for missing in idle] + [
        {**idle, key: value}
        for key, value in (
            ("run_id", "other"),
            ("state_store", {**store, "backend": "postgresql"}),
            ("state_store", {**store, "ready": False}),
            ("state", "stopped"),
            ("effective_state", "paused"),
            ("stale", True),
            ("stale", None),
            ("stale", 0),
            ("unresolved_operations", 1),
            ("queue_depth", 1),
            ("queue_depth", False),
            ("leases", [{}]),
            ("leases", None),
            ("resources", [{"lease_id": "job", "holder": "worker"}]),
            ("slots", []),
            ("slots", {"work": {"in_use": 1, "holders": ["worker"]}}),
            ("slots", {"work": {"in_use": 0, "holders": ["worker"]}}),
            ("slots", {"work": {"in_use": False, "holders": []}}),
        )
    ]
    for status in invalid:
        with patch.object(
            support_checks, "uds_request", return_value=UdsResponse(200, status)
        ) as call:
            with pytest.raises(Blocked):
                support_checks._stop(dep, time.monotonic() + 5)
            call.assert_called_once()
            assert call.call_args.args[1:] == ("GET", "/v1/status")


def test_stop_requires_matching_confirmation(tmp_path: Path) -> None:
    """An explicit fresh marker is valid but a foreign or partial stop reply is not."""
    dep = _deployment(tmp_path, tmp_path / "admin.sock")
    provision_admin(tmp_path)
    fresh = UdsResponse(200, {**_status(), "stale": False})
    stopped = {"run_id": "run-01", "state": "stopped", "effective_state": "stopped"}
    for invalid in (
        {**stopped, "run_id": "another"},
        {**stopped, "effective_state": "draining"},
        {**stopped, "stale": True},
        {"state": "stopped"},
    ):
        with (
            patch.object(
                support_checks,
                "uds_request",
                side_effect=[fresh, UdsResponse(200, invalid)],
            ),
            pytest.raises(Blocked, match="logical stop unconfirmed"),
        ):
            support_checks._stop(dep, time.monotonic() + 5)
