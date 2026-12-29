"""Persistent host provider integration on a simulated device inventory."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

import pytest

from heming.host_resources import (
    Document,
    ResourceClient,
    ResourceError,
    ResourceLimit,
    resource_call,
)
from heming.mgr.storage import StorageError
from heming_host_mgr.resource_plans import socket_dir
from heming_host_mgr.resource_server import ResourceServer
from heming_resource_gpu.host.client import HostClient, HostError, PoolClient
from heming_resource_gpu.host.contracts import BindRequest
from heming_resource_gpu.host.provider import GpuHostProvider, ProviderConfig
from heming_resource_gpu.plugin import GpuResourceBackendPlugin


class _Runtime:
    """Use a single local process in place of the observed container."""

    def observe(self, container_id: str) -> Document:
        return {
            "init": os.getpid(),
            "init_uid": os.getuid(),
            "start": 1,
            "boot": "test",
            "started_at": "2025-01-01T00:00:00Z",
            "group": "test",
        }

    def member(self, identity: Document, pid: int, uid: int) -> bool:
        return pid == identity["init"] and uid == os.getuid()


def test_generic_provider_excludes_native_writer_and_recovers() -> None:
    """Exercise the generic role socket against the original scheduler and ledger."""
    settings = {"exclusive_host": True, "simulate_gpus": 3}
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        root = Path(directory)
        exchange = root / "exchange"
        exchange.mkdir()
        state = root / "provider"
        plugin = GpuResourceBackendPlugin()
        provider = plugin.host_provider(state, settings)
        assert isinstance(provider, GpuHostProvider)
        server = ResourceServer(state, runtime=_Runtime(), provider=provider)
        server.start()
        try:
            with pytest.raises(StorageError):
                ProviderConfig.model_validate(settings).open(state)
            admin = provider.authority.sockets / "admin.sock"
            ids = [uuid for _, uuid in provider.authority.provider.discover_gpus()]
            PoolClient(admin).call("add", uuids=ids)
            snapshot = PoolClient(admin).call("status")
            host = HostClient(admin, "run1", 0)
            host.call(
                "register",
                version="v1",
                fleet_id="fleet",
                run_id="run1",
                service_uid=20001,
                worker_uid=20002,
                image="sha256:" + "a" * 64,
                network="fleet-run1",
                exchange=str(exchange),
                mounts={"/run/heming/exchange": [str(exchange), False]},
            )
            selected = {
                "version": "v1",
                "uuids": ids,
                "pins": {
                    ids[0]: {"role": "agent"},
                    ids[1]: {"role": "agent"},
                    ids[2]: {"role": "reserved"},
                },
                "gpu_order": {
                    "version": 1,
                    "workers": [ids[1], ids[0]],
                    "reserved": [ids[2]],
                    "reserved_exclusive": [ids[2]],
                },
            }
            receipt = host.call("bind", **BindRequest.select(selected, snapshot))
            assert receipt["visible"] == [ids[1], ids[0]]
            limit = ResourceLimit(
                pool=receipt["allocation_id"],
                kind="gpu",
                quantity=2,
                role="agent",
                purpose="compute",
            )
            assert provider.available("run1", limit) in (0, 1, 2)
            reserved = limit.model_copy(
                update={"role": "report", "quantity": 1, "purpose": "run"}
            )
            assert provider.available("run1", reserved) in (0, 1)
            with pytest.raises(PermissionError):
                provider.available("run1", limit.model_copy(update={"quantity": 3}))
            scope = {"registration": "run1", "role": "agent"}
            resource_call(
                server.admin, "register", limits=[limit.model_dump()], **scope
            )
            resource_call(
                server.admin,
                "attach",
                generation=1,
                service_uid=os.getuid(),
                container_id="a" * 64,
                **scope,
            )
            path = socket_dir(server.admin, "run1", "agent") / "host.sock"
            client = HostClient(path, "run1", 1, role="agent", purpose="compute")
            status = client.call("resource.status")
            assert [row["uuid"] for row in status["gpus"]] == [ids[1], ids[0]]
            assert "reserved_slots" not in status["slots"]
            assert (
                provider.authority.pools["run1"].state.get_slots()["slots"][
                    "reserved_slots"
                ]["capacity"]
                == 1
            )
            with pytest.raises(HostError):
                client.call("job.open")
            with pytest.raises(HostError):
                client.call("resource.claim", gpus=3)
            with pytest.raises(ResourceError):
                ResourceClient(path, "run1", "report", 1).status()
            assert not plugin._leases
        finally:
            server.close()
        provider = GpuHostProvider(state, settings)
        server = ResourceServer(state, runtime=_Runtime(), provider=provider)
        server.start()
        try:
            assert client.call("resource.status")["leases"] == []
            assert not provider.released("run1", limit)
            resource_call(server.admin, "revoke", generation=1, **scope)
            assert not resource_call(server.admin, "retire", **scope)["retired"]
            host.call(
                "unbind",
                **{k: receipt[k] for k in ("allocation_id", "allocation_generation")},
            )
            assert provider.released("run1", limit)
            assert resource_call(server.admin, "retire", **scope)["retired"]
        finally:
            server.close()


def test_reserved_job_claim_and_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise the real scoped job scheduler with one simulated device."""
    from heming_resource_gpu.host.jobs import read, write
    from heming_resource_gpu.host.profiles import ExecutionProfile

    def guard(directory: Path) -> None:
        """Simulate a guard with no workload to stop on cancellation."""
        row = read(directory)
        if row["closing"] == "cancel":
            row.update(
                status="failed",
                clock_restored=True,
                execution_closed=True,
                finished_at=time.time(),
                failure_kind="cancelled",
            )
            write(directory / "session.json", row)

    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        root = Path(directory)
        exchange = root / "exchange"
        exchange.mkdir()
        state = root / "provider"
        provider = GpuHostProvider(state, {"simulate_gpus": 1, "exclusive_host": True})
        server = ResourceServer(state, runtime=_Runtime(), provider=provider)
        server.start()
        try:
            admin = provider.authority.sockets / "admin.sock"
            inventory = PoolClient(admin)
            gpu = provider.authority.provider.discover_gpus()[0][1]
            inventory.call("add", uuids=[gpu])
            host = HostClient(admin, "run1", 0)
            profile = ExecutionProfile.from_dict(
                {
                    "version": 1,
                    "image": "sha256:" + "a" * 64,
                    "entrypoint": "/bin/task",
                    "purposes": ["render"],
                    "phases": ["public"],
                    "timeout_s": 60,
                    "inputs": ["input.json"],
                    "outputs": ["output.json"],
                }
            )
            host.call(
                "register",
                version="v1",
                fleet_id="fleet",
                run_id="run1",
                service_uid=os.getuid() or 20003,
                worker_uid=20002,
                image="sha256:" + "a" * 64,
                network="fleet-run1",
                exchange=str(exchange),
                mounts={"/run/heming/exchange": [str(exchange), False]},
                profiles={"task": profile.to_dict()},
            )
            selected = {
                "version": "v1",
                "uuids": [gpu],
                "pins": {gpu: {"role": "reserved"}},
            }
            receipt = host.call(
                "bind", **BindRequest.select(selected, inventory.call("status"))
            )
            assert receipt["visible"] == []
            scope = {"registration": "run1", "role": "renderer"}
            limit = ResourceLimit(
                pool=receipt["allocation_id"],
                kind="gpu",
                quantity=1,
                role="renderer",
                purpose="render",
            )
            resource_call(
                server.admin, "register", limits=[limit.model_dump()], **scope
            )
            resource_call(
                server.admin,
                "attach",
                generation=1,
                service_uid=os.getuid(),
                container_id="a" * 64,
                **scope,
            )
            path = socket_dir(server.admin, "run1", "renderer") / "host.sock"
            client = HostClient(path, "run1", 1, role="renderer", purpose="render")
            pool = provider.authority.pools["run1"]
            monkeypatch.setattr(pool.jobs, "arm", guard)
            for _ in range(100):
                if provider.available("run1", limit):
                    break
                time.sleep(0.05)
            assert provider.available("run1", limit) == 1
            payload: Document = {
                "profile": "task",
                "profile_digest": profile.digest,
                "purpose": "render",
                "attempt": 1,
                "timeout_s": 60,
                "wait_s": 0,
            }
            opened = client.call("job.open", job_id="frame1", **payload)
            assert opened["gpu_uuid"] == gpu
            assert opened["lease_id"] == "reserved-" + opened["session_id"]
            retry = client.call("job.open", job_id="frame1", **payload)
            assert retry["lease_id"] == opened["lease_id"]
            with pytest.raises(HostError, match="busy"):
                client.call("job.open", job_id="frame2", **payload)
            assert len(host.call("status")["physical"]["leases"]) == 1
            lease = pool.state.get_lease(
                opened["lease_id"], caller_id="reserved", from_admin=True
            )
            assert lease["slots"] == {"reserved_slots": 1}
            assert lease["gpu_uuids"] == [gpu]
            assert (
                client.call("job.cancel", session_id=opened["session_id"])["status"]
                == "failed"
            )
            assert host.call("status")["physical"]["leases"] == []
            # An explicit queue deadline opts into durable, nonblocking opens.
            assert provider.durable_job_queue
            pool.state.fence_gpu(gpu, "operator")
            queued = {**payload, "queue_deadline": time.time() + 60}
            for job in ("first", "second", "third", "second"):
                with pytest.raises(HostError, match="deferred"):
                    client.call("job.open", job_id=job, **queued)
            original = pool.state.get_queue()["queue"]
            assert len(original) == 3
            assert all(
                row["queue_expires_at"] == queued["queue_deadline"] for row in original
            )
            server.close()
            provider = GpuHostProvider(
                state, {"simulate_gpus": 1, "exclusive_host": True}
            )
            server = ResourceServer(state, runtime=_Runtime(), provider=provider)
            server.start()
            pool = provider.authority.pools["run1"]
            monkeypatch.setattr(pool.jobs, "arm", guard)
            with pytest.raises(HostError, match="deferred"):
                client.call("job.open", job_id="first", **queued)
            assert pool.state.get_queue()["queue"] == original
            assert client.call("job.cancel_pending", job_id="second", **queued) == {
                "cancelled": True
            }
            pool.state.unfence_gpu(gpu, "operator")
            for position, job in ((0, "first"), (2, "third")):
                for _ in range(100):
                    try:
                        grant = client.call("job.open", job_id=job, **queued)
                    except HostError as exc:
                        assert exc.code == "deferred"
                        time.sleep(0.05)
                    else:
                        break
                else:
                    pytest.fail("Failed to grant the original queued claim")
                assert grant["lease_id"] == original[position]["lease_id"]
                client.call("job.cancel", session_id=grant["session_id"])
            with pytest.raises(HostError, match="busy"):
                client.call("job.open", job_id="second", **queued)
            assert host.call("status")["physical"]["leases"] == []
        finally:
            server.close()


def test_projection_accepts_only_physical_devices() -> None:
    """Keep explicit identity across Docker request and worker probe."""
    from heming_resource_gpu.plugin import GpuResourceBackendPlugin

    devices = ["GPU-00000000-0000-0000-0000-00000000000" + str(i) for i in range(4)]
    projected = GpuResourceBackendPlugin.device_projection_v1(devices)
    assert projected["args"] == [
        "--gpus",
        'driver=nvidia,"device=' + ",".join(devices) + '"',
    ]
    assert projected["request"]["DeviceIDs"] == devices
    for invalid in ([], ["0"], [devices[0]] * 2, ["all"], [devices[0][:10]]):
        with pytest.raises(ValueError):
            GpuResourceBackendPlugin.device_projection_v1(invalid)


def test_mapped_worker_rejects_wrong_physical_uuid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Refuse to execute the command when CUDA selects another physical device."""
    from heming_resource_gpu import _mapped_command as mapped

    selected = "GPU-00000000-0000-0000-0000-000000000001"
    monkeypatch.setenv("HEMING_MGR_LEASE_ID", "worker-example")
    monkeypatch.setenv("HEMING_MGR_RESOURCE_IDS", selected)
    monkeypatch.setenv("CUDA_VISIBLE_DEVICES", selected)
    monkeypatch.setattr(mapped, "_mapped", lambda: selected[:-1] + "2")
    with pytest.raises(RuntimeError, match="grant mismatch"):
        mapped._main(["unreachable"])
