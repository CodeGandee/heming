"""Persistent host provider integration on a simulated device inventory."""

from __future__ import annotations

import os
import tempfile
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
