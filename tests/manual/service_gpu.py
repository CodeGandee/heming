"""Verify a disposable service allocation on one explicitly authorized idle UUID."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from heming.host_resources import resource_call
from heming_host_mgr.resource_plans import socket_dir
from heming_host_mgr.resource_server import ResourceServer
from heming_resource_gpu.host.authority import Authority
from heming_resource_gpu.host.client import HostClient, PoolClient
from heming_resource_gpu.host.contracts import Allocation, BindRequest, fingerprint
from heming_resource_gpu.host.gpu_policy import GpuPolicy
from heming_resource_gpu.host.profiles import ExecutionProfile
from heming_resource_gpu.host.provider import GpuHostProvider
from heming_resource_gpu.host.server import HostServer
from heming_resource_gpu.plugin import GpuResourceBackendPlugin

type Row = dict[str, Any]
_OWNER = "svc-demo"
_CLIENT = """
import json,sys
from heming.host_resources import ResourceClient, SOCKET
from heming.mgr.proc import LinuxProcReader
reg,role,purpose,op,body=sys.argv[1:]
payload=json.loads(body)
if op=='resource.claim':
    proc=LinuxProcReader()
    pid=int(open("/tmp/worker.pid").read())
    w=proc.read_process(pid)
    assert w.uid == 20002
    payload.update(peer=dict(pid=pid,start_ticks=w.start_ticks,boot_id=proc.boot_id(),namespace=w.pid_namespace))
req=dict(version='v1',operation=op,payload=payload,registration=reg,generation=1,request_id='trial')
print(json.dumps(ResourceClient(SOCKET,reg,role,1).provider(purpose,req)))
"""


def _command(*cmd: str) -> str:
    return subprocess.check_output(cmd, text=True, timeout=45).strip()


def _idle(uuid: str) -> None:
    data = _command(
        "nvidia-smi",
        "-i",
        uuid,
        "--query-gpu=uuid,memory.used,utilization.gpu",
        "--format=csv,noheader,nounits",
    )
    assert data.split(", ") == [uuid, "0", "0"], data
    assert not _command(
        "nvidia-smi", "-i", uuid, "--query-compute-apps=pid", "--format=csv,noheader"
    )


class _LockedProvider(GpuHostProvider):
    """Verify the operator's cooperative Linux device lock through physical release."""

    def __init__(self, root: Path, uuid: str, stack: ExitStack):
        super().__init__(root, {})
        self.uuid = uuid
        self.key: str | None = None
        devices = []
        for info in Path("/proc/driver/nvidia/gpus").glob("*/information"):
            fields = {
                k.strip(): v.strip()
                for line in info.read_text().splitlines()
                if ":" in line
                for k, v in [line.split(":", 1)]
            }
            if fields["GPU UUID"] == uuid:
                devices.append(Path("/dev/nvidia" + str(int(fields["Device Minor"]))))
        (self.device,) = devices
        _idle(uuid)
        self.fd = os.open(self.device, os.O_RDONLY | os.O_CLOEXEC)
        stack.callback(os.close, self.fd)
        fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _idle(uuid)

    def _reserve(self, action: str, key: str, uuids: list[str]) -> None:
        if uuids != [self.uuid] or not os.path.samestat(
            os.fstat(self.fd), self.device.stat()
        ):
            raise PermissionError
        fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == "acquire" and self.key is None:
            _idle(self.uuid)
            self.key = key
        if key != self.key or action not in ("acquire", "verify", "release"):
            raise PermissionError
        if action == "release":
            _idle(self.uuid)
            self.key = None

    def start(self) -> None:
        policy = GpuPolicy.model_validate(
            {"gpu_reservation": {"vram": {"target_gb": 0.0}}}
        )
        self.server = HostServer(
            Authority(
                self.root,
                reservation=self._reserve,
                reservation_id="manual-device-flock",
                gpu_policy=policy,
            )
        )
        self.server.start()


class _Consumer:
    def __init__(
        self,
        server: ResourceServer,
        image: str,
        receipt: Row,
        uuid: str,
        *,
        worker: bool,
    ):
        self.name = "test-org" if worker else _OWNER
        self.role = "agent" if worker else "renderer"
        self.purpose = "compute" if worker else "render"
        self.server = server
        self.scope = {"registration": self.name, "role": self.role}
        self.python = (
            "/opt/uv-tools/"
            + ("heming-run-mgr" if worker else "heming-task-report")
            + "/bin/python"
        )
        self.uid = "20001" if worker else "20003"
        limit: Row = {
            "pool": receipt["allocation_id"],
            "quantity": 1,
            "role": self.role,
            "purpose": self.purpose,
            "kind": "gpu",
        }
        args = []
        if worker:
            limit["delegation"] = {
                "owner": _OWNER,
                "allocation_generation": receipt["allocation_generation"],
                "participation": "trial",
                "units": [uuid],
                "expires": time.time() + 300,
                "worker_uids": {"writer": 20002},
            }
            args = GpuResourceBackendPlugin.device_projection_v1([uuid])["args"]
        self.admin("register", limits=[limit])
        self.cid = ""
        try:
            directory = socket_dir(server.admin, self.name, self.role)
            self.cid = _command(
                "docker",
                "run",
                "-d",
                "--network",
                "none",
                "--read-only",
                "--security-opt",
                "no-new-privileges",
                "--cap-drop",
                "ALL",
                "--label",
                "heming.role=" + self.role,
                "--label",
                "heming.generation=1",
                "--label",
                "heming.registration=" + self.name,
                "--mount",
                f"type=bind,src={directory},dst=/run/heming/resources,readonly",
                "--user",
                "0:0" if worker else "20003:20003",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,noexec,mode=1777",
                *args,
                "--entrypoint",
                self.python,
                image,
                "-I",
                "-c",
                "import time; time.sleep(300)",
            )
            self.admin(
                "attach", generation=1, container_id=self.cid, service_uid=int(self.uid)
            )
            if worker:
                _command(
                    "docker",
                    "exec",
                    "-d",
                    "--user",
                    "20002:20002",
                    self.cid,
                    self.python,
                    "-I",
                    "-c",
                    "import time,os,pathlib;pathlib.Path('/tmp/worker.pid').write_text(str(os.getpid()));time.sleep(240)",
                )
                assert (
                    _command(
                        "docker",
                        "exec",
                        "--user",
                        "20002:20002",
                        self.cid,
                        "nvidia-smi",
                        "--query-gpu=uuid",
                        "--format=csv,noheader",
                    )
                    == uuid
                )
        except BaseException:
            if self.cid:
                _command("docker", "rm", "-f", self.cid)
            raise

    def admin(self, op: str, **params: Any) -> Row:
        return resource_call(self.server.admin, op, **self.scope, **params)

    def call(self, op: str, **params: Any) -> Row:
        return dict(
            json.loads(
                _command(
                    "docker",
                    "exec",
                    "--user",
                    self.uid + ":" + self.uid,
                    self.cid,
                    self.python,
                    "-I",
                    "-c",
                    _CLIENT,
                    self.name,
                    self.role,
                    self.purpose,
                    op,
                    json.dumps(params),
                )
            )
        )

    def remove(self) -> None:
        if not self.cid:
            return
        try:
            self.admin("revoke", generation=1)
            assert not self.admin("retire")["retired"]
        finally:
            _command("docker", "rm", "-f", self.cid)
            self.cid = ""


def _trial(root: Path, uuid: str, agent: str, report: str) -> None:
    root.mkdir(mode=0o700)
    exchange = root / "exchange"
    exchange.mkdir()
    with ExitStack() as stack:
        provider = _LockedProvider(root / "authority", uuid, stack)
        server = ResourceServer(provider.root, provider=provider)
        server.start()
        stack.callback(server.close)
        admin = provider.authority.sockets / "admin.sock"
        inventory = PoolClient(admin)
        owner = HostClient(admin, _OWNER, 0)
        profile = ExecutionProfile.from_dict(
            {
                "version": 1,
                "image": report,
                "entrypoint": "/bin/false",
                "purposes": ["render"],
                "phases": ["public"],
                "timeout_s": 60,
                "inputs": ["input.json"],
                "outputs": ["output.json"],
            }
        )
        selected = {"version": "v1", "uuids": [uuid], "pins": {}}
        owner.call(
            "register",
            version="v1",
            service_role="renderer",
            allocation_digest=fingerprint(
                Allocation.model_validate(selected).model_dump()
            ),
            service_uid=20003,
            image=report,
            network="demo",
            exchange=str(exchange),
            mounts={"/run/heming/exchange": [str(exchange), False]},
            profiles={"task": profile.to_dict()},
        )
        inventory.call("add", uuids=[uuid])
        receipt = owner.call(
            "bind", **BindRequest.select(selected, inventory.call("status"))
        )
        service = _Consumer(server, report, receipt, uuid, worker=False)
        stack.callback(service.remove)
        agent_role = _Consumer(server, agent, receipt, uuid, worker=True)
        stack.callback(agent_role.remove)
        until = time.time() + 100
        reply = agent_role.call(
            "resource.claim",
            holder="writer",
            gpus=1,
            window_id="wave",
            control_epoch=0,
            authorized_until=until,
            queue_deadline=until,
        )
        claim = reply["result"]["data"]
        lease = {
            "lease_id": claim["lease_id"],
            "caller_id": "writer",
            "from_admin": False,
        }
        for _ in range(30):
            if claim["status"] != "queued":
                break
            time.sleep(0.5)
            claim = agent_role.call("resource.lease", **lease)["result"]
        assert claim["status"] == "granted" and claim["gpu_uuids"] == [uuid], claim
        job = {
            "profile": "task",
            "profile_digest": profile.digest,
            "job_id": "contend",
            "purpose": "render",
            "attempt": 1,
            "timeout_s": 60,
            "wait_s": 0,
            "queue_deadline": time.time() + 55,
        }
        for _ in range(2):
            reply = service.call("job.open", **job)
            assert reply.get("error") == "deferred", reply
        state = provider.authority.pools[_OWNER].state
        assert len(state.get_queue()["queue"]) == len(state.get_status()["leases"]) == 1
        assert service.call("job.cancel_pending", **job)["result"]["cancelled"]
        assert (
            agent_role.call("resource.release", **lease)["result"]["status"]
            == "released"
        )
        agent_role.remove()
        for _ in range(60):
            if agent_role.admin("retire")["retired"]:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("pending mapping or lease cleanup")
        assert not state.get_status()["leases"] and not state.get_queue()["queue"]
        assert not any(
            r["pending_worker_cleanup"] for r in state.physical_evidence().values()
        )
        assert owner.call("status")["allocated"]
        service.remove()
        owner.call(
            "unbind",
            allocation_id=receipt["allocation_id"],
            allocation_generation=receipt["allocation_generation"],
        )
        assert service.admin("retire")["retired"]
        released = inventory.call(
            "release", member_generations=receipt["member_generations"]
        )
        assert released["members"][uuid]["state"] == "released" and provider.key is None
        _idle(uuid)
        print(
            json.dumps(
                {
                    "uuid": uuid,
                    "worker": "granted",
                    "reserved": "deferred",
                    "retries": 1,
                    "queue": "cancelled",
                    "delegate": "retired",
                    "owner": "unbound",
                    "physical": "released",
                }
            )
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--uuid", required=True)
    args = parser.parse_args()
    _trial(args.root, args.uuid, args.agent, args.report)
