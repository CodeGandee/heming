"""Live Linux socket tests of host capacity and generation handling."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest
from click.testing import CliRunner

from heming.host_resources import (
    Document,
    ResourceClient,
    ResourceError,
    from_host_binding,
    resource_call,
)
from heming.mgr.proc import LinuxProcReader
from heming.mgr.storage import StorageError
from heming.plugins.tasks import ResourceNeed
from heming_host_mgr.cli import main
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


class _LocalProcesses:
    """Bind real Linux processes by PID and start ticks in place of Docker init."""

    def __init__(self) -> None:
        self.processes: dict[str, int] = {}
        self.proc = LinuxProcReader()

    def observe(self, container_id: str) -> Document:
        info = self.proc.read_process(self.processes[container_id])
        if not info:
            raise PermissionError
        return {"init": info.pid, "init_uid": info.uid, "start": info.start_ticks}

    def member(self, identity: Document, pid: int, uid: int) -> bool:
        peer = self.proc.read_process(pid)
        return bool(
            peer
            and peer.uid == uid
            and peer.pid == identity["init"]
            and peer.start_ticks == identity["start"]
        )


@pytest.fixture
def root() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        yield Path(directory)


@pytest.fixture
def runtime() -> _LocalProcesses:
    return _LocalProcesses()


@pytest.fixture
def server(root: Path, runtime: _LocalProcesses) -> Iterator[ResourceServer]:
    instance = ResourceServer(root, runtime=runtime)
    instance.start()
    try:
        resource_call(instance.admin, "pool", pool="cpu", capacity=1)
        yield instance
    finally:
        instance.close()


def _plan(
    root: Path, registration: str, role: str, *, pool: str = "cpu", quantity: int = 1
) -> Document:
    spec = ResourceNeed(role=role, kind="slot", purpose="work", quantity=quantity)
    target = HostTarget.model_validate(
        {
            "hostname": "test",
            "host_admin_socket": str(root / "admin.sock"),
            "host_resources": [{**spec.model_dump(), "pool": pool}],
        }
    )
    return bind_resources(target, registration, [spec])[role]


def _attach(
    runtime: _LocalProcesses,
    binding: Document,
    ident: str,
    *,
    generation: int = 1,
    pid: int | None = None,
    uid: int | None = None,
) -> ResourceClient:
    prepare_resource(binding)
    runtime.processes[ident * 64] = pid or os.getpid()
    attach_resource(binding, generation, ident * 64, uid or os.geteuid())
    client = from_host_binding(
        {
            **binding,
            "socket": Path(binding["directory"]) / "host.sock",
            "generation": generation,
        }
    )
    assert client is not None
    return client


def _claim(
    client: ResourceClient, key: str, quantity: int = 1, deadline: float | None = None
) -> Document:
    return client.claim(
        "work",
        "member",
        key,
        quantity,
        deadline or time.time() + 60,
        eligible=lambda: True,
    )


def test_resource_cli(root: Path) -> None:
    """Exercise the installed CLI, including independent process shutdown."""
    cmd = ["heming-host-mgr", "resource"]
    process = subprocess.Popen([*cmd, "serve", "--state-dir", str(root)])
    try:
        for _ in range(100):
            if (root / "admin.sock").is_socket():
                break
            assert process.poll() is None
            time.sleep(0.05)
        admin = ["resource", "admin", "--socket", str(root / "admin.sock")]
        result = CliRunner().invoke(
            main, [*admin, "pool", "--input", "-"], input='{"pool":"cpu","capacity":1}'
        )
        assert result.exit_code == 0, result.output
        assert json.loads(result.output)["capacity"] == 1
        status = CliRunner().invoke(main, [*admin, "status"])
        assert json.loads(status.output)["pools"]["cpu"]["capacity"] == 1
    finally:
        process.terminate()
        assert process.wait(10) == 0


def test_private_and_exclusive(root: Path, server: ResourceServer) -> None:
    """Refuse another writer and any world-accessible ledger."""
    with pytest.raises(StorageError):
        ResourceServer(root)
    (root / "other").mkdir(mode=0o755)
    (root / "other").chmod(0o755)
    with pytest.raises(PermissionError):
        ResourceServer(root / "other")
    assert server.admin.stat().st_mode & 0o777 == 0o600


def test_staging_is_offline(root: Path) -> None:
    """Validate exact role, purpose, kind, quantity and disjoint authority."""
    binding = _plan(root, "a", "agent")
    assert not list(root.iterdir())
    assert binding["limits"][0]["quantity"] == 1
    target = HostTarget.model_validate(
        {
            "hostname": "test",
            "host_admin_socket": str(root / "admin.sock"),
            "host_resources": binding["limits"],
        }
    )
    for changed in (
        {"role": "task"},
        {"purpose": "other"},
        {"quantity": 2},
        {"kind": "other"},
    ):
        need = ResourceNeed.model_validate(
            {
                "role": "agent",
                "kind": "slot",
                "purpose": "work",
                "quantity": 1,
                **changed,
            }
        )
        with pytest.raises(ResourceError):
            bind_resources(target, "a", [need])
    assert bind_resources(target, "a", []) == {}
    assert from_host_binding({}) is None


def test_race_for_single_slot(
    root: Path, server: ResourceServer, runtime: _LocalProcesses
) -> None:
    """Two roles contend without leaking their requests or sharing a lease."""
    plans = [_plan(root, "A", "report"), _plan(root, "B", "agent")]
    clients = [_attach(runtime, p, i) for p, i in zip(plans, "ab", strict=True)]
    barrier = threading.Barrier(2)

    def race(client: ResourceClient) -> Document:
        barrier.wait()
        return _claim(client, "job-" + client.registration)

    with ThreadPoolExecutor(2) as executor:
        results = list(executor.map(race, clients))
    winner = next(i for i, r in enumerate(results) if r["state"] == "granted")
    loser = 1 - winner
    assert results[loser]["state"] == "busy" and results[loser]["lease_id"] is None
    assert verify_resource(plans[loser], 1)["busy"]
    assert len(resource_call(server.admin, "status")["claims"]) == 2
    assert clients[loser].status()["requests"] == [results[loser]]
    with pytest.raises(ResourceError, match="not_found"):
        clients[loser].release("member", results[winner]["request_id"])
    clients[winner].release("member", results[winner]["request_id"])
    revoke_resource(plans[winner], 1)
    assert retire_resource(plans[winner])
    assert retire_resource(plans[winner])
    assert (
        not clients[winner].path.exists()
        and clients[winner].path not in server.endpoints
    )
    assert _claim(clients[loser], "second")["state"] == "granted"


def test_access_denials(
    root: Path, server: ResourceServer, runtime: _LocalProcesses
) -> None:
    """The socket, generation, UID and kernel peer must all agree."""
    plan = _plan(root, "a", "agent")
    client = _attach(runtime, plan, "a")
    for bad in (
        replace(client, role="report"),
        replace(client, registration="b"),
        replace(client, generation=2),
    ):
        with pytest.raises(ResourceError, match="denied"):
            bad.status()
    with pytest.raises(ResourceError, match="denied"):
        resource_call(client.path, "pool", pool="foreign", capacity=9)
    with pytest.raises(PermissionError):
        server.dispatch(
            next(iter(server.ledger.store.documents("bindings"))),
            os.getpid(),
            20002,
            "status",
            {"registration": "a", "role": "agent", "generation": 1},
        )
    with pytest.raises(ResourceError, match="denied"):
        _claim(client, "overflow", 2)
    revoke_resource(plan, 1)
    with pytest.raises(ResourceError):
        client.status()
    wrong = _attach(runtime, plan, "b", generation=2, uid=20003)
    with pytest.raises(ResourceError, match="denied"):
        wrong.status()
    with pytest.raises(ResourceError):
        client.status()
    with pytest.raises(ResourceError):
        revoke_resource(plan, 1)


def test_atomic_reservation(
    root: Path, server: ResourceServer, runtime: _LocalProcesses
) -> None:
    """Only eligible consumers may use reserved capacity. Refuse partial claims."""
    resource_call(server.admin, "pool", pool="bulk", capacity=3)
    a = _plan(root, "a", "report", pool="bulk", quantity=2)
    b = _plan(root, "b", "agent", pool="bulk", quantity=2)
    report = _attach(runtime, a, "a")
    facade = _attach(runtime, b, "b")
    resource_call(
        server.admin,
        "reserve",
        pool="bulk",
        registration="a",
        quantity=2,
        roles=["report"],
    )
    with pytest.raises(ResourceError):
        prepare_resource(_plan(root, "a", "agent", pool="bulk"))
    assert _claim(facade, "two", 2)["state"] == "busy"
    assert _claim(facade, "one")["state"] == "granted"
    assert _claim(report, "both", 2)["state"] == "granted"
    with pytest.raises(ResourceError):
        resource_call(
            server.admin, "reserve", pool="bulk", registration="a", quantity=0, roles=[]
        )
    report.release("member", "both")
    revoke_resource(a, 1)
    assert not retire_resource(a)
    resource_call(
        server.admin, "reserve", pool="bulk", registration="a", quantity=0, roles=[]
    )
    assert retire_resource(a)


def test_hold_and_outage(
    root: Path, server: ResourceServer, runtime: _LocalProcesses
) -> None:
    """Eligibility can disappear in transit. No local fallback on an outage."""
    client = _attach(runtime, _plan(root, "a", "report"), "a")
    window = iter((True, False))
    with pytest.raises(ResourceError, match="denied"):
        client.claim(
            "work", "job", "delay", 1, time.time() + 60, eligible=lambda: next(window)
        )
    assert client.lookup("job", "delay")["state"] == "released"
    with pytest.raises(ResourceError, match="unavailable"):
        _claim(replace(client, path=root / "missing.sock"), "next")
    assert not client.status()["busy"]


def test_lost_reply_and_deadline(root: Path, runtime: _LocalProcesses) -> None:
    """Discard the reply, restart, check replay, conflicting reuse and expiration."""
    plan = _plan(root, "run", "agent")
    server = ResourceServer(root, runtime=runtime)
    server.start()
    try:
        resource_call(server.admin, "pool", pool="cpu", capacity=1)
        client = _attach(runtime, plan, "a")
        deadline = time.time() + 60
        lease = _claim(client, "claim", deadline=deadline)
    finally:
        server.close()
    server = ResourceServer(root, runtime=runtime)
    server.start()
    try:
        assert lease == _claim(client, "claim", deadline=deadline)
        with pytest.raises(ResourceError, match="conflict"):
            _claim(client, "claim", deadline=deadline + 1)
        assert client.release("member", "claim")["state"] == "released"
        _claim(client, "short", deadline=time.time() + 0.2)
        time.sleep(0.25)
        assert client.lookup("member", "short")["state"] == "pending_cleanup"
        assert client.release("member", "short")["state"] == "pending_cleanup"
    finally:
        server.close()


def test_interrupted_task_and_facade(
    root: Path, runtime: _LocalProcesses, server: ResourceServer
) -> None:
    """Run the two-registration interruption and verified handoff using real PIDs."""
    task = _plan(root, "first", "report")
    agent = _plan(root, "second", "agent")
    facade = _attach(runtime, agent, "b")
    process = subprocess.Popen(
        [
            sys.executable,
            "-c",
            """
import json,sys,time
from pathlib import Path
from heming.host_resources import ResourceClient
path=Path(input())
client=ResourceClient(path,"first","report",1)
print(json.dumps(client.claim("work","job","task-1",1,time.time()+60,eligible=lambda:True)),flush=True)
time.sleep(60)
""",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert process.stdin and process.stdout
        task_client = _attach(runtime, task, "a", pid=process.pid)
        process.stdin.write(str(task_client.path) + "\n")
        process.stdin.flush()
        accepted = json.loads(process.stdout.readline())
        assert accepted["state"] == "granted"
        assert facade.status()["requests"] == []
        assert _claim(facade, "before")["state"] == "busy"
        with pytest.raises(ResourceError, match="denied"):
            task_client.status()
    finally:
        process.kill()
        process.wait(10)
    revoke_resource(task, 1)
    recovering = _attach(runtime, task, "c", generation=2)
    pending = recovering.lookup("job", "task-1")
    assert (
        pending["state"] == "pending_cleanup"
        and pending["deadline"] == accepted["deadline"]
    )
    assert _claim(facade, "after")["state"] == "busy"
    revoke_resource(task, 2)
    assert not retire_resource(task)
    resource_call(server.admin, "pool", pool="other", capacity=1)
    other = _attach(runtime, _plan(root, "third", "agent", pool="other"), "d")
    assert _claim(other, "healthy")["state"] == "granted"
    receipt = {
        "lease_id": pending["lease_id"],
        "verified": True,
        "evidence": "pid-exit-verified",
    }
    with pytest.raises(ResourceError):
        resource_call(server.admin, "cleanup", **{**receipt, "verified": False})
    resource_call(server.admin, "cleanup", **receipt)
    assert _claim(facade, "handoff")["state"] == "granted"
    resource_call(server.admin, "cleanup", **receipt)
    assert _claim(facade, "extra")["state"] == "busy"
    assert retire_resource(task)
    assert facade.lookup("member", "handoff")["state"] == "granted"


def test_facade_claim_outage_and_managed_allocator(
    root: Path, server: ResourceServer, runtime: _LocalProcesses
) -> None:
    """Exercise durable facade requests on the same pool used by a task."""
    from unittest.mock import Mock

    from heming.mgr.config import ServeConfig
    from heming.mgr.operations import Operations
    from heming.mgr.state import RunState, StateError
    from heming.mgr.storage import ManagerStore

    task = _attach(runtime, _plan(root, "A", "report"), "a")
    agent = _attach(runtime, _plan(root, "B", "agent"), "b")
    schema = {"type": "object", "additionalProperties": False}
    binding = {
        "registration": "B",
        "task_revision": "testing",
        "resource_attachment": {
            "registration": "B",
            "role": "agent",
            "socket": str(agent.path),
            "generation": 1,
        },
        "task_runtime": {
            "resources": [
                {"kind": "slot", "purpose": "work", "role": "agent", "quantity": 1}
            ],
            "operations": [
                {
                    "service": "host",
                    "name": "compute",
                    "action": "work",
                    "mutating": True,
                    "access": "mediated",
                    "targets": {"member": ["team"]},
                    "input_schema": schema,
                    "result_schema": {
                        **schema,
                        "properties": {"deadline": {}, "state": {}, "lease_id": {}},
                    },
                }
            ],
        },
    }
    guidance = Mock()
    guidance.operation_window.return_value = ("open", time.time() + 60)
    config = ServeConfig(run_id="B", host_binding=binding, resource_backend="foreign")
    store = ManagerStore(root / "B", config)
    try:
        with pytest.raises(StateError, match="managed_backend_requires_host"):
            RunState(config, store=store)
        ops = Operations(store, guidance, binding)

        def request(key: str) -> Document:
            return ops.handle(
                "member",
                "request",
                {"target": "team", "name": "compute", "request_key": key, "input": {}},
            )

        assert _claim(task, "job")["state"] == "granted"
        assert request("one")["result"]["state"] == "busy"
        task.release("member", "job")
        assert request("two")["result"]["state"] == "granted"
        with pytest.raises(StateError):
            ops.handle("other", "release", {"request_key": "two"})
        for _ in range(2):
            assert (
                ops.handle("member", "release", {"request_key": "two"})["result"][
                    "state"
                ]
                == "released"
            )
        ops.host = replace(agent, path=root / "missing")
        assert request("three")["state"] == "uncertain"
        assert len(agent.status()["requests"]) == 2
    finally:
        store.close()


def test_reviewed_width_and_optional_role(root: Path) -> None:
    """Expand only explicitly placement-sized needs within the reviewed ceilings."""
    needs = [
        ResourceNeed(
            role=role,
            kind="slot",
            quantity=1,
            purpose=purpose,
            sizing="optional-placement" if role == "agent" else "placement",
        )
        for role, purpose in (("agent", "work"), ("board", "run"), ("board", "check"))
    ]
    target = HostTarget.model_validate(
        {
            "hostname": "local",
            "host_admin_socket": str(root / "admin.sock"),
            "host_resources": [
                {
                    "role": "board",
                    "kind": "slot",
                    "purpose": p,
                    "pool": "cpu",
                    "quantity": 5,
                }
                for p in ("run", "check")
            ],
            "resource_placements": {
                "board": {"version": 1, "kind": "slot", "quantity": 4}
            },
        }
    )
    bindings = bind_resources(target, "test", needs)
    assert set(bindings) == {"board"} and [
        limit["quantity"] for limit in bindings["board"]["limits"]
    ] == [4, 4]
    target.resource_placements["board"].quantity = 6
    with pytest.raises(ResourceError):
        bind_resources(target, "test", needs)
    target.resource_placements.clear()
    with pytest.raises(ResourceError):
        bind_resources(target, "test", needs)


def test_service_only_slot(
    root: Path, server: ResourceServer, runtime: _LocalProcesses
) -> None:
    plan = _plan(root, "svc-demo", "board")
    client = _attach(runtime, plan, "d")
    assert _claim(client, "first")["state"] == "granted"
    assert _claim(client, "next")["state"] == "busy"
    with pytest.raises(ResourceError):
        replace(client, role="agent").status()
    client.release("member", "first")
    revoke_resource(plan, 1)
    second = _attach(runtime, plan, "e", generation=2)
    assert second.status()["authorized"]
    with pytest.raises(ResourceError):
        client.status()
    revoke_resource(plan, 2)
    assert retire_resource(plan)


def test_delegated_projection(root: Path) -> None:
    worker = "unit-a"
    grant = {
        "owner": "service",
        "allocation_generation": 2,
        "participation": "part",
        "units": [worker],
        "expires": time.time() + 300,
        "worker_uids": {"a": 20002},
    }
    need = ResourceNeed(
        role="agent", kind="simulated", quantity=1, sizing="placement", purpose="work"
    )
    target = HostTarget.model_validate(
        {
            "hostname": "local",
            "host_admin_socket": str(root / "admin.sock"),
            "host_resources": [
                {
                    "role": "agent",
                    "kind": "simulated",
                    "purpose": "work",
                    "pool": "bound",
                    "quantity": 1,
                    "delegation": grant,
                }
            ],
            "resource_placements": {
                "agent": {
                    "version": 1,
                    "quantity": 1,
                    "kind": "simulated",
                    "device_ids": [worker],
                }
            },
        }
    )
    assert (
        bind_resources(target, "delegate", [need])["agent"]["limits"][0]["delegation"]
        == grant
    )
    target.resource_placements["agent"].device_ids[0] = "other"
    with pytest.raises(ValueError):
        bind_resources(target, "delegate", [need])
