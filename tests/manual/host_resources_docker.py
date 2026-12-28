"""Prove role access and interrupted handoff with two real Docker cgroups."""

from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from heming.host_resources import resource_call
from heming.plugins.tasks import ResourceNeed
from heming_host_mgr.host_target import HostTarget
from heming_host_mgr.resource_plans import (
    attach_resource,
    bind_resources,
    prepare_resource,
    retire_resource,
    revoke_resource,
    verify_resource,
)
from heming_host_mgr.resource_server import ResourceServer

_CLIENT = """
import json,sys,time
from heming.host_resources import ResourceClient, ResourceError, SOCKET
registration,role,gen,action,key=sys.argv[1:]
client=ResourceClient(SOCKET,registration,role,int(gen))
try:
    if action=="claim":
        value=client.claim("publish" if role=="report" else "compute","owner",key,1,time.time()+100,eligible=lambda:True)
    elif action=="hold":
        eligibility=iter([True,False])
        value=client.claim("compute","owner",key,1,time.time()+100,eligible=lambda:next(eligibility))
    elif action=="status":
        value=client.status()
    elif action=="release":
        value=client.release("owner",key)
    else:
        value=client.lookup("owner",key)
except ResourceError as exc:
    value={"error":str(exc)}
print(json.dumps(value))
"""


def _docker(*args: str) -> str:
    return subprocess.check_output(["docker", *args], text=True, timeout=45).strip()


def _remove(cid: str) -> None:
    if cid in _docker("ps", "-a", "--no-trunc", "-q").splitlines():
        if cid in _docker("ps", "--no-trunc", "-q").splitlines():
            _docker("kill", cid)
        _docker("rm", cid)


class _Consumer:
    def __init__(self, server: ResourceServer, role: str, image: str) -> None:
        self.name = "test-" + role
        self.role = role
        self.uid = "20001" if role == "agent" else "20003"
        self.python = (
            "/opt/uv-tools/heming-run-mgr/bin/python"
            if role == "agent"
            else "/opt/uv-tools/heming-task-report/bin/python"
        )
        self.image = _docker("image", "inspect", "--format", "{{.Id}}", image)
        need = ResourceNeed(
            role=role,
            kind="slot",
            quantity=1,
            purpose="compute" if role == "agent" else "publish",
        )
        target = HostTarget.model_validate(
            {
                "hostname": "test",
                "host_admin_socket": str(server.admin),
                "host_resources": [{**need.model_dump(), "pool": "cpu"}],
            }
        )
        self.binding = bind_resources(target, self.name, [need])[role]

    def start(self, stack: ExitStack, generation: int = 1) -> None:
        self.generation = generation
        prepare_resource(self.binding)
        self.cid = _docker(
            "run",
            "--detach",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--network",
            "none",
            "--security-opt",
            "no-new-privileges",
            "--user",
            self.uid + ":" + self.uid,
            "--label",
            "heming.role=" + self.role,
            "--label",
            "heming.registration=" + self.name,
            "--label",
            "heming.generation=" + str(generation),
            "--mount",
            f"type=bind,source={self.binding['directory']},target=/run/heming/resources,readonly",
            "--entrypoint",
            self.python,
            self.image,
            "-I",
            "-c",
            "import time; time.sleep(180)",
        )
        stack.callback(_remove, self.cid)
        attach_resource(self.binding, generation, self.cid, int(self.uid))
        assert verify_resource(self.binding, generation)["authorized"]
        assert self.call("status")["authorized"]

    def call(
        self,
        action: str,
        key: str = "",
        *,
        uid: str | None = None,
        name: str | None = None,
        generation: int | None = None,
    ) -> dict[str, Any]:
        return json.loads(
            _docker(
                "exec",
                "--user",
                uid or self.uid,
                self.cid,
                self.python,
                "-I",
                "-c",
                _CLIENT,
                name or self.name,
                self.role,
                str(generation or self.generation),
                action,
                key,
            )
        )


def main() -> None:
    """Run a disposable, network-disabled two-consumer Linux integration test."""
    parser = argparse.ArgumentParser()
    parser.add_argument("agent_image")
    parser.add_argument("report_image")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("run without Python optimization")
    with tempfile.TemporaryDirectory(prefix="hs-") as tmp, ExitStack() as stack:
        server = ResourceServer(Path(tmp))
        server.start()
        stack.callback(server.close)
        resource_call(server.admin, "pool", pool="cpu", capacity=1)
        task = _Consumer(server, "report", args.report_image)
        facade = _Consumer(server, "agent", args.agent_image)
        task.start(stack)
        facade.start(stack)
        assert facade.call("status", uid="20002").get("error")
        assert facade.call("status", name=task.name) == {"error": "denied"}
        assert facade.call("hold", "held") == {"error": "denied"}
        assert facade.call("lookup", "held")["state"] == "released"
        first = task.call("claim", "job")
        assert first["state"] == "granted"
        assert facade.call("claim", "before")["state"] == "busy"
        assert not any(
            r["request_id"] == "job" for r in facade.call("status")["requests"]
        )
        _remove(task.cid)
        until = time.monotonic() + 8
        while time.monotonic() < until:
            records = resource_call(server.admin, "status")["claims"]
            if records[first["lease_id"]]["state"] == "pending_cleanup":
                break
            time.sleep(0.2)
        else:
            raise AssertionError("vanished consumer not quarantined")
        revoke_resource(task.binding, 1)
        task.start(stack, 2)
        assert task.call("status", generation=1) == {"error": "denied"}
        pending = task.call("lookup", "job")
        assert (
            pending["state"] == "pending_cleanup"
            and pending["deadline"] == first["deadline"]
        )
        assert facade.call("claim", "after")["state"] == "busy"
        revoke_resource(task.binding, 2)
        assert task.call("status").get("error")
        assert not retire_resource(task.binding)
        # This test workload cannot create children or launch another job. Docker
        # verified removal of its only process scope before this attestation.
        proof = {
            "lease_id": first["lease_id"],
            "verified": True,
            "evidence": "isolated-sleep-removed",
        }
        resource_call(server.admin, "cleanup", **proof)
        assert facade.call("claim", "handoff")["state"] == "granted"
        resource_call(server.admin, "cleanup", **proof)
        assert facade.call("claim", "duplicate")["state"] == "busy"
        assert retire_resource(task.binding)
        assert facade.call("release", "handoff")["state"] == "released"
        revoke_resource(facade.binding, 1)
        assert retire_resource(facade.binding)
        print(
            json.dumps(
                {
                    "registrations": 2,
                    "handoffs": 1,
                    "worker_denied": True,
                    "quarantined": True,
                    "retired": 2,
                }
            )
        )


if __name__ == "__main__":
    main()
