"""Exercise physical lease forwarding through a managed worker socket."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from heming.host_resources import ResourceClient
from heming.mgr.client import HemingMgrClient, HemingMgrError
from heming.mgr.config import ServeConfig
from heming.mgr.server import HemingMgrService
from heming.mgr.supervisor import RunSpec, run_supervised_workload
from heming_resource_gpu.host.contracts import fingerprint

type Row = dict[str, Any]
_DEVICE = "GPU-11111111-1111-1111-1111-111111111111"
_OTHER = "GPU-22222222-2222-2222-2222-222222222222"


class _Host:
    """Stand in for the physical provider after its authenticated transport boundary."""

    def __init__(self) -> None:
        self.leases: dict[str, Row] = {}
        self.claims: list[Row] = []
        self.heartbeats = 0
        self.queued = False
        self.contended = False
        self.device = _DEVICE

    def call(self, client: ResourceClient, purpose: str, request: Row) -> Row:
        assert (client.registration, client.generation, client.role, purpose) == (
            "fleet",
            1,
            "agent",
            "worker",
        )
        assert request["registration"] == "fleet" and request["generation"] == 1
        action = request["operation"]
        data = request["payload"]
        if action == "resource.claim":
            self.claims.append(data)
            lease = "worker-" + fingerprint([1, request["request_id"]])
            row = {
                "holder": data["holder"],
                "lease_id": lease,
                "authorized_until": data["authorized_until"],
                "window_id": data["window_id"],
                "control_epoch": data["control_epoch"],
                "status": "queued" if self.queued else "granted",
                "queue_expires_at": data["queue_deadline"],
                "gpu_uuids": [self.device],
                "gpu_indices": [3],
                "slots": {},
                "profile": data["profile"],
            }
            self.leases[lease] = row
            return {"result": {"code": 202 if self.queued else 200, "data": row.copy()}}
        if action == "resource.status":
            return {
                "result": {
                    "gpus": [
                        {"uuid": _DEVICE, "admission": {"worker_allowed": True}},
                        {"uuid": _OTHER, "pins": {"role": "reserved"}},
                    ],
                    "leases": [
                        r.copy()
                        for r in self.leases.values()
                        if r["status"] == "granted"
                    ],
                    "gpu_policy": {"internal": True},
                }
            }
        if action == "resource.queue":
            return {
                "result": {
                    "queue": [
                        r.copy()
                        for r in self.leases.values()
                        if r["status"] == "queued"
                    ]
                }
            }
        if action == "resource.withdraw":
            for row in self.leases.values():
                if row["window_id"] in data["windows"]:
                    row["status"] = "cancelled"
            return {"result": {}}
        row = self.leases[data["lease_id"]]
        if data["from_admin"] is not False or data["caller_id"] != row["holder"]:
            return {"error": "forbidden", "status": 403}
        if action == "resource.heartbeat":
            self.heartbeats += 1
            return {"result": {"alive": True, "contended": self.contended}}
        if action == "resource.contention":
            return {"result": {"quality": "degraded"}}
        if action == "resource.release":
            row.update(status="released", quality=data["quality"])
        elif action == "resource.cancel":
            row.update(status="cancelled")
        else:
            assert action == "resource.lease"
        return {"result": row.copy()}


@pytest.fixture
def managed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[_Host, HemingMgrClient, HemingMgrClient, Path]]:
    """Use the installed worker adapter and actual SO_PEERCRED on both worker identities."""
    host = _Host()

    def provider(client: ResourceClient, purpose: str, request: Row) -> Row:
        return host.call(client, purpose, request)

    monkeypatch.setattr(ResourceClient, "provider", provider)
    tokens = {"ada": "ada-token", "bo": "bo-token"}
    observation = tmp_path / "heartbeat.json"
    deadline = time.time() + 120
    binding = {
        "generation": 1,
        "registration": "fleet",
        "task_revision": "revision",
        "worker_gid": os.getgid(),
        "worker_accounts": {
            "mode": "per-agent",
            "members": {k: {"uid": os.getuid()} for k in tokens},
        },
        "supervision_file": str(observation),
        "resource_attachment": {
            "role": "agent",
            "purpose": "worker",
            "registration": "fleet",
            "generation": 1,
            "socket": str(tmp_path / "host.sock"),
            "placement": {
                "version": 1,
                "device_ids": [_DEVICE],
                "kind": "gpu",
                "permissions": {"ada": True, "bo": False},
            },
        },
        "task_runtime": {
            "extensions": [
                {
                    "group": "heming.resources",
                    "name": "gpu",
                    "distribution": "heming-resource-gpu",
                    "version": "0.1.0",
                }
            ]
        },
    }
    with tempfile.TemporaryDirectory() as sockets:
        config = ServeConfig(
            run_id="gpu-test",
            agent_tokens=tokens,
            host_binding=binding,
            socks_dir=sockets,
        )
        service = HemingMgrService(tmp_path, config, start_background_monitor=False)
        service.guidance._verified = True
        service.store.put_documents(
            {
                ("guidance", "active"): {
                    "phase": "attached",
                    "members": {k: {"generation": 1} for k in tokens},
                    "control": {
                        "desired": "active",
                        "epoch": 2,
                        "deadline_utc": deadline,
                    },
                }
            },
            "test-setup",
        )
        observation.write_text(
            json.dumps(
                {
                    "healthy": True,
                    "cutoff": deadline,
                    "authoring": True,
                    "registration": "fleet",
                    "generation": 1,
                    "observed_at": time.time(),
                }
            )
        )
        service.start()
        try:
            path = service.layout.agent.host_path
            yield (
                host,
                HemingMgrClient(path, token=tokens["ada"]),
                HemingMgrClient(path, token=tokens["bo"]),
                observation,
            )
        finally:
            service.stop()


def test_managed_polling_and_return(
    managed: tuple[_Host, HemingMgrClient, HemingMgrClient, Path],
) -> None:
    """Retry one queued request, then poll, verify and return only the caller's lease."""
    host, ada, bo, _ = managed
    host.queued = True
    options: Row = {
        "claim_id": "a" * 32,
        "resources": 1,
        "wait_s": 0,
        "queue_timeout_s": 45,
    }
    start = time.time()
    code, row = ada.create_lease(**options)
    assert code == 202 and ada.create_lease(**options) == (code, row)
    assert len(host.claims) == 1
    claim = host.claims[0]
    assert claim["allow_yellow"] and claim["holder"] == "ada" and not claim["slots"]
    assert claim["peer"]["pid"] == os.getpid()
    assert start + 45 <= claim["queue_deadline"] <= time.time() + 45
    key = row["lease_id"]
    assert ada.queue()["queue"][0]["lease_id"] == key
    assert bo.queue()["queue"] == []
    with pytest.raises(HemingMgrError):
        bo.get_lease(key)
    host.leases[key]["status"] = "granted"
    assert ada.get_lease(key)["env"] == {"CUDA_VISIBLE_DEVICES": _DEVICE}
    assert ada.heartbeat(key)["alive"]
    view = ada.status()
    assert [row["uuid"] for row in view["gpus"]] == [_DEVICE]
    assert "gpu_policy" not in view and bo.status()["leases"] == []
    with pytest.raises(HemingMgrError) as busy:
        ada.request(
            "POST",
            "/v1/operations/request",
            body={
                "request_key": "key1",
                "name": "report.publish",
                "target": "report",
                "input": {},
            },
        )
    assert busy.value.error_code == "worker_lease_active"
    assert ada.release_lease(key)["status"] == "released"
    assert ada.status()["leases"] == []


def test_managed_security_and_window(
    managed: tuple[_Host, HemingMgrClient, HemingMgrClient, Path],
) -> None:
    """Refuse unauthorized selectors and return a lease after the worker window ends."""
    host, ada, bo, observation = managed
    options: Row = {"claim_id": "c" * 32, "resources": 1, "wait_s": 0}
    for bad in (
        {"role": "reserved"},
        {"holder": "ada"},
        {"resource_ids": ["0"]},
        {"eligible_resource_ids": [_OTHER]},
        {"exclude_resource_ids": ["GPU-111"]},
        {"slots": {"reserved_slots": 1}},
        {"ttl_s": 1},
        {"metadata": {"priority": 0}},
        {"resources": 2},
    ):
        with pytest.raises(HemingMgrError):
            bo.create_lease(**{**options, **bad})
    assert not host.claims
    _, row = bo.create_lease(**options)
    assert not host.claims[0]["allow_yellow"]
    key = row["lease_id"]
    with pytest.raises(HemingMgrError):
        ada.release_lease(key)
    observation.write_text(
        json.dumps({**json.loads(observation.read_text()), "cutoff": time.time() - 1})
    )
    with pytest.raises(HemingMgrError):
        bo.heartbeat(key)
    assert not host.heartbeats
    with pytest.raises(HemingMgrError):
        ada.create_lease(**options)
    assert len(host.claims) == 1
    assert bo.release_lease(key)["status"] == "released"


def test_managed_supervised_launch(
    managed: tuple[_Host, HemingMgrClient, HemingMgrClient, Path], tmp_path: Path
) -> None:
    """Launch a real child with the granted UUID and retain contention evidence."""
    host, ada, _, _ = managed
    host.contended = True
    output = tmp_path / "device"
    result = run_supervised_workload(
        ada,
        RunSpec(
            resources=1,
            wait_s=5,
            timeout_s=10,
            command=[
                sys.executable,
                "-c",
                "import os,sys,pathlib; pathlib.Path(sys.argv[1]).write_text(os.environ['CUDA_VISIBLE_DEVICES'])",
                str(output),
            ],
        ),
    )
    assert result.exit_code == 0 and output.read_text() == _DEVICE
    assert result.quality == "degraded" and host.heartbeats >= 1
    assert result.receipt["resource_ids"] == [_DEVICE]
    assert next(iter(host.leases.values()))["status"] == "released"


def test_managed_withdrawal_and_stale_claim(
    managed: tuple[_Host, HemingMgrClient, HemingMgrClient, Path],
) -> None:
    """Withdraw a pending claim permanently and reject stale member generation."""
    host, ada, _, _ = managed
    host.queued = True
    options: Row = {"claim_id": "d" * 32, "resources": 1, "wait_s": 0, "strict": True}
    stale = HemingMgrClient(ada.socket_path, token="ada-token", expected_generation="2")
    with pytest.raises(HemingMgrError):
        stale.create_lease(**options)
    assert not host.claims
    _, row = ada.create_lease(**options)
    assert host.claims[0]["profile"] and not host.claims[0]["allow_yellow"]
    ada.request("DELETE", "/v1/claims/" + options["claim_id"])
    assert host.leases[row["lease_id"]]["status"] == "cancelled"
    with pytest.raises(HemingMgrError):
        ada.create_lease(**options)
    assert len(host.claims) == 1


def test_unapproved_device_cannot_launch(
    managed: tuple[_Host, HemingMgrClient, HemingMgrClient, Path], tmp_path: Path
) -> None:
    """Fail before launching the command when a grant names an unapproved device."""
    host, ada, _, _ = managed
    host.device = _OTHER
    marker = tmp_path / "launched"
    with pytest.raises(HemingMgrError) as denied:
        run_supervised_workload(
            ada,
            RunSpec(
                resources=1,
                wait_s=0,
                timeout_s=5,
                command=[
                    sys.executable,
                    "-c",
                    "import pathlib,sys; pathlib.Path(sys.argv[1]).touch()",
                    str(marker),
                ],
            ),
        )
    assert denied.value.error_code == "invalid_worker_grant"
    assert not marker.exists()
