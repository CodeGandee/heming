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
            "devices": [{"Driver": "nvidia", "DeviceIDs": [self.device]}]
            if hasattr(self, "device")
            else [],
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


@pytest.mark.parametrize("independent", [False, True])
def test_reserved_job_claim_and_retry(
    monkeypatch: pytest.MonkeyPatch, independent: bool
) -> None:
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
            from heming_resource_gpu.host.contracts import Allocation, fingerprint

            selected = {
                "version": "v1",
                "uuids": [gpu],
                "pins": {} if independent else {gpu: {"role": "reserved"}},
            }
            owner: Document = (
                {
                    "service_role": "renderer",
                    "allocation_digest": fingerprint(
                        Allocation.model_validate(selected).model_dump()
                    ),
                }
                if independent
                else {"fleet_id": "fleet", "run_id": "run1", "worker_uid": 20002}
            )
            host.call(
                "register",
                version="v1",
                **owner,
                service_uid=os.getuid() or 20003,
                image="sha256:" + "a" * 64,
                network="fleet-run1",
                exchange=str(exchange),
                mounts={"/run/heming/exchange": [str(exchange), False]},
                profiles={"task": profile.to_dict()},
            )
            receipt = host.call(
                "bind", **BindRequest.select(selected, inventory.call("status"))
            )
            assert receipt["visible"] == ([gpu] if independent else [])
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
            if independent:
                from heming.host_resources import Delegation
                from heming_resource_gpu.host import identity

                monkeypatch.setattr(_Runtime, "device", gpu, raising=False)
                delegation = Delegation(
                    owner="run1",
                    allocation_generation=receipt["allocation_generation"],
                    participation="first",
                    units=[gpu],
                    expires=time.time() + 400,
                    worker_uids={"writer": 20002},
                )
                worker_limit = limit.model_copy(
                    update={
                        "role": "agent",
                        "purpose": "compute",
                        "delegation": delegation,
                    }
                )
                for updates in (
                    {"allocation_generation": 29},
                    {"units": ["GPU-00000000-0000-0000-0000-000000000099"]},
                    {"expires": 1.0},
                ):
                    with pytest.raises(ResourceError):
                        resource_call(
                            server.admin,
                            "register",
                            registration="forged",
                            role="agent",
                            limits=[
                                {
                                    **worker_limit.model_dump(),
                                    "delegation": {
                                        **delegation.model_dump(),
                                        **updates,
                                    },
                                }
                            ],
                        )
                delegates = {}
                for run, cid in (("a", "c"), ("b", "d"), ("c", "e")):
                    params = {"registration": run, "role": "agent"}
                    resource_call(
                        server.admin,
                        "register",
                        limits=[
                            {
                                **worker_limit.model_dump(),
                                "delegation": {
                                    **delegation.model_dump(),
                                    "participation": run,
                                },
                            }
                        ],
                        **params,
                    )
                    resource_call(
                        server.admin,
                        "attach",
                        generation=1,
                        service_uid=os.getuid(),
                        container_id=cid * 64,
                        **params,
                    )
                    delegates[run] = HostClient(
                        socket_dir(server.admin, run, "agent") / "host.sock",
                        run,
                        1,
                        role="agent",
                        purpose="compute",
                    )
                assert delegates["a"].call("resource.status")["gpus"][0]["uuid"] == gpu
                with pytest.raises(HostError):
                    host.call(
                        "unbind",
                        allocation_id=receipt["allocation_id"],
                        allocation_generation=receipt["allocation_generation"],
                    )
                monkeypatch.setattr(
                    identity, "inspect_container", lambda cid: {"Id": cid}
                )
            opened = client.call("job.open", job_id="frame1", **payload)
            assert opened["gpu_uuid"] == gpu
            if independent:
                assert delegates["a"].call("resource.status")["leases"] == []
                monkeypatch.setattr(
                    pool.runtime, "resolve", lambda attachment, uid, peer: peer["pid"]
                )
                anchor = pool.state._resolve_process_anchor
                monkeypatch.setattr(
                    pool.state,
                    "_resolve_process_anchor",
                    lambda req: (
                        (
                            req.peer_host_pid,
                            1,
                            "test",
                            "docker:" + chr(req.peer_host_pid) * 64,
                            (req.peer_host_pid, 1),
                        )
                        if req.peer_host_pid
                        else anchor(req)
                    ),
                )
                monkeypatch.setattr(pool.state, "_worker_exited", lambda lease: False)
                until = time.time() + 50
                for run, cid in (("a", "c"), ("b", "d")):
                    claim: Document = {
                        "gpus": 1,
                        "holder": "writer",
                        "window_id": "work",
                        "control_epoch": 0,
                        "authorized_until": until,
                        "queue_deadline": until,
                        "peer": {
                            "pid": ord(cid),
                            "start_ticks": 1,
                            "boot_id": "test",
                            "namespace": None,
                        },
                    }
                    first = delegates[run].call(
                        "resource.claim", request_id="identical", **claim
                    )
                    assert first["code"] == 202
                    assert len(pool.state.get_queue()["queue"]) == (
                        1 if run == "a" else 2
                    ), first
                    again = delegates[run].call(
                        "resource.claim", request_id="identical", **claim
                    )
                    assert again["data"]["lease_id"] == first["data"]["lease_id"]
                for delegate in (delegates["a"], delegates["b"]):
                    assert len(delegate.call("resource.queue")["queue"]) == 1
                assert len(pool.state.get_queue()["queue"]) == 2
                delegates["b"].call("resource.withdraw", windows=["work"])
                assert not delegates["b"].call("resource.queue")["queue"]
                assert len(pool.state.get_queue()["queue"]) == 1
                with pytest.raises(HostError):
                    delegates["a"].call(
                        "resource.claim",
                        request_id="forged",
                        gpus=1,
                        holder="writer",
                        gpu_ids=["foreign"],
                        authorized_until=time.time() + 10,
                        window_id="work",
                    )
                resource_call(
                    server.admin, "revoke", registration="a", role="agent", generation=1
                )
                assert not resource_call(
                    server.admin, "retire", registration="a", role="agent"
                )["retired"]
                monkeypatch.setattr(identity, "inspect_container", lambda cid: None)
                assert resource_call(
                    server.admin, "retire", registration="a", role="agent"
                )["retired"]
                assert len(host.call("status")["physical"]["leases"]) == 1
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
            if independent:
                worker = delegates["c"]
                params = {"registration": "c", "role": "agent"}
                with pytest.raises(HostError):
                    worker.call(
                        "resource.claim",
                        request_id="expired",
                        **{**claim, "authorized_until": delegation.expires + 1},
                    )
                active = worker.call(
                    "resource.claim",
                    request_id="slot",
                    **{**claim, "peer": {**claim["peer"], "pid": ord("e")}},
                )
                assert active["code"] == 200, active
                assert worker.call(
                    "resource.heartbeat",
                    lease_id=active["data"]["lease_id"],
                    caller_id="writer",
                    from_admin=False,
                )["alive"]
                with monkeypatch.context() as patch:
                    patch.setattr(pool.state, "reconcile_returns", lambda: None)
                    patch.setattr(
                        identity, "inspect_container", lambda cid: {"Id": cid}
                    )
                    resource_call(server.admin, "revoke", generation=1, **params)
                    with pytest.raises(ResourceError):
                        resource_call(
                            server.admin,
                            "attach",
                            generation=2,
                            container_id="f" * 64,
                            service_uid=os.getuid(),
                            **params,
                        )
                    assert not resource_call(server.admin, "retire", **params)[
                        "retired"
                    ]
                    patch.setattr(identity, "inspect_container", lambda cid: None)
                    assert not resource_call(server.admin, "retire", **params)[
                        "retired"
                    ]
                    assert (
                        pool.state.physical_evidence()[gpu]["cleanup"] == "unverified"
                    )
                pool.state.reconcile_returns()
                assert resource_call(server.admin, "retire", **params)["retired"]
                assert not pool.state.get_status()["leases"]
            # An explicit queue deadline opts into durable, nonblocking opens.
            assert provider.durable_job_queue
            pool.state.fence_gpu(gpu, "operator")
            if independent:
                assert (
                    delegates["b"].call(
                        "resource.claim",
                        request_id="compete",
                        **{
                            **claim,
                            "window_id": "again",
                            "peer": {**claim["peer"], "pid": ord("d")},
                        },
                    )["code"]
                    == 202
                )
            queued = {**payload, "queue_deadline": time.time() + 60}
            for job in ("first", "second", "third", "second"):
                with pytest.raises(HostError, match="deferred"):
                    client.call("job.open", job_id=job, **queued)
            if independent:
                assert [r["role"] for r in pool.state.get_queue()["queue"]] == [
                    "reserved"
                ] * 3 + ["agent"]
                delegates["b"].call("resource.withdraw", windows=["again"])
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
            if independent:
                assert delegates["b"].call("resource.queue")["queue"] == []
                resource_call(
                    server.admin, "revoke", registration="b", role="agent", generation=1
                )
                assert resource_call(
                    server.admin, "retire", registration="b", role="agent"
                )["retired"]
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
