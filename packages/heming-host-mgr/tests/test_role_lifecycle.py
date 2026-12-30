"""Exercise versioned role deployment with Docker calls isolated to the boundary."""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from heming.mgr.sockets import operator_acl
from heming.providers.session import Blocked, Session
from heming.providers.task_grants import reconcile_task_grants
from heming_host_mgr import containers as c
from heming_host_mgr import support_peers as peers
from heming_host_mgr.host_target import HostTarget
from heming_host_mgr.role_plan import (
    ACCESS,
    STATE_PATH,
    TASK_PATH,
    project_provider_grants,
    project_roles,
    resolve_roles,
    startup_order,
)

IMAGES = ["sha256:" + letter * 64 for letter in "abc"]
REG = "reg-alpha"
type Doc = dict[str, Any]


def _spec(tmp_path: Path, count: int = 1) -> Doc:
    services = [
        {
            "role": "archive",
            "image_key": "archive",
            "protocol": "v1",
            "private_port": 8080,
        },
        {
            "role": "board",
            "image_key": "board",
            "protocol": "v2",
            "private_port": 8081,
            "dependencies": ["archive"],
        },
    ][:count]
    settings: Doc = {
        "hostname": "test",
        "worker_image": IMAGES[0],
        "task_images": {
            s["image_key"]: {"image": IMAGES[i + 1], "protocol": s["protocol"]}
            for i, s in enumerate(services)
        },
    }
    cfg = {
        "registration": REG,
        "task_revision": "1" * 64,
        "task_runtime": {"services": services},
    }
    target = HostTarget.model_validate(settings)
    runtime = {
        **target.model_dump(mode="json"),
        **resolve_roles(target, cfg, {}, {}, {}),
    }
    accounts = {"mode": "shared", "members": {}}
    roles = project_roles(tmp_path, runtime, {}, accounts, 20001, create=True)
    spec = {
        "version": "v2",
        "registration": REG,
        "support_peers": [],
        "config": {
            "version": "v2",
            "network": "heming-" + REG,
            "fleet_id": "fleet",
            "run_id": "run",
            "support_digest": c.fingerprint([]),
            "worker_uid": 20002,
            "service_uid": 20001,
            "exchange": str(tmp_path / "exchange"),
            "worker_accounts": accounts,
            "roles": roles,
            "task_runtime": runtime["task_runtime"],
            "task_revision": cfg["task_revision"],
        },
    }
    return spec


@pytest.mark.parametrize("count", [0, 1, 2])
def test_roles(tmp_path: Path, count: int) -> None:
    """A task-free run and both dependency depths use one agent."""
    spec = _spec(tmp_path, count)
    reg = c.Registration.model_validate(spec["config"])
    expected = ["archive", "board"][:count] + ["agent"]
    assert startup_order(reg.roles) == expected
    assert [reg.roles[name].image for name in expected] == IMAGES[1 : count + 1] + [
        IMAGES[0]
    ]
    for name in expected:
        args = c.create_args(reg, REG, 1, role=name)
        assert args[-1] == reg.roles[name].image and "heming.role=" + name in args
        if name != "agent":
            assert (
                "--cap-add" not in args and "--user" in args and "--pids-limit" in args
            )
        with pytest.raises(ValueError, match="unapproved"):
            c.create_args(reg, REG, 1, role=name, extra_args=["--privileged"])


def test_invalid_plans_fail_before_docker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Invalid versions, cycles, host control paths and overlap fail before live effects."""
    monkeypatch.setattr(c, "docker", lambda *a: pytest.fail("Docker was called"))
    spec = _spec(tmp_path, 2)
    config = spec["config"]
    roles = config["roles"]
    old = config["version"]
    config["version"] = "v1"
    path = tmp_path / "plan.json"
    c.save(path, spec)
    with pytest.raises(ValueError):
        c.operate("create", tmp_path / "receipt.json", 1, plan=path)
    config["version"] = old
    for obj, key, bad in [
        (roles["archive"], "dependencies", ["board"]),
        (roles["agent"], "image", "latest"),
        (roles["archive"]["mounts"], STATE_PATH, roles["board"]["mounts"][STATE_PATH]),
        (roles["archive"]["mounts"], STATE_PATH, ["/var/run/docker.sock", False]),
    ]:
        old = obj[key]
        obj[key] = bad
        with pytest.raises(ValueError):
            c.Registration.model_validate(config)
        obj[key] = old
    target = HostTarget(hostname="test", worker_image=IMAGES[0])
    with pytest.raises(ValueError, match="incompatible task image"):
        resolve_roles(target, config, {}, {}, {})


def test_registry_scoped_task_exports(tmp_path: Path) -> None:
    """Task grants stay off the agent mount and retirement affects one registration."""
    instances = []
    for reg in (REG, "other"):
        root = tmp_path / reg
        root.mkdir()
        path = root / "token.json"
        proof = {
            "registration": reg,
            "role": "archive",
            "service": "git",
            "token": reg + "-token",
        }
        c.save(path, proof)
        cfg = _spec(root)["config"]
        cfg["registration"] = reg
        cfg["task_runtime"]["services"][0]["grants"] = ["git"]
        raw: Doc = {}
        credentials: dict[str, Path] = {}
        target = HostTarget.model_validate(
            {
                "hostname": "test",
                "worker_image": IMAGES[0],
                "task_images": {"archive": {"image": IMAGES[1], "protocol": "v1"}},
                "task_provider_grants": {"archive": {"git": str(path)}},
            }
        )
        resolve_roles(target, cfg, {"git": {}}, credentials, raw)
        request = Mock(
            extensions=raw["extensions"], services={"git": {}}, registration_id=reg
        )
        (root / "env-mgr").mkdir()
        paths = Mock(
            registration_id=reg,
            state=root / "env-mgr",
            data=root,
            service_names={"git"},
        )
        (root / "secrets").mkdir()
        ref = next(iter(credentials))
        from heming_host_mgr.support_inputs import digest

        c.save(root / "registration.json", {"credentials": {ref: digest(path)}})
        path.rename(root / "secrets" / ref)
        session = Session(request, paths, Mock(), "prepare", Mock(scope="run"))
        reconcile_task_grants(session)
        del cfg["registration"]
        roles = c.Registration.model_validate(cfg).roles
        dep = Mock(
            request=request,
            partitions=lambda root=root: [
                SimpleNamespace(registration=root, service_names={"git"})
            ],
        )
        project_provider_grants(dep, roles, create=True)
        path = Path(roles["archive"].mounts[TASK_PATH][0]) / "provider-git.json"
        assert json.loads(path.read_bytes()) == proof
        assert os.getxattr(path, ACCESS) == operator_acl(6, {20003: 4})
        assert not (Path(roles["agent"].mounts[TASK_PATH][0]) / path.name).exists()
        instances.append(
            (session, root / "env-mgr/task-grants/archive/git.json", paths)
        )
    instances[0][0].command = "retire"
    reconcile_task_grants(instances[0][0])
    assert not instances[0][1].exists() and instances[1][1].exists()
    instances[1][2].registration_id = REG
    with pytest.raises(Blocked):
        reconcile_task_grants(instances[1][0])


class _Docker:
    """A deterministic engine boundary for receipt and recovery tests."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, spec: Doc) -> None:
        self.live: dict[str, Doc] = {}
        self.calls: list[tuple[str, ...]] = []
        self.network = False
        self.spec = spec
        self.unknown = False
        self.unauthorized = False
        self.drained = True
        self.lost = False
        self.direct = True
        self.counter = 0
        for mod in (c, peers):
            monkeypatch.setattr(mod, "inspect_container", self.live.get)
        monkeypatch.setattr(c, "docker", self.run)

    def run(self, *args: str) -> str:
        self.calls.append(args)
        config = self.spec["config"]
        network = config["network"]
        if args[0] == "image":
            return json.dumps([{"Id": args[2], "Config": {}}])
        if args[0] == "network":
            if args[1] == "inspect":
                members: Doc = {
                    i: {} for i, obj in self.live.items() if obj["State"]["Running"]
                }
                if self.unknown:
                    members["foreign"] = {}
                return json.dumps(
                    [
                        {
                            "Driver": "bridge",
                            "Name": network,
                            "Id": "bridge-id",
                            "Labels": {
                                "heming.registration": self.spec["registration"],
                                "heming.support": c.fingerprint([]),
                            },
                            "Containers": members,
                        }
                    ]
                )
            if args[1] == "ls":
                return network if self.network else ""
            if args[1] == "create":
                self.network = True
                return "bridge-id"
            if args[1] == "rm":
                self.network = False
                return ""
        if args[0] == "ps":
            return "\n".join(
                i
                for i, obj in self.live.items()
                if all(
                    obj["Config"]["Labels"].get(k) == v
                    for k, v in (
                        a[6:].split("=", 1) for a in args if a.startswith("label=")
                    )
                )
            )
        if args[0] == "create":
            labels = dict(
                args[i + 1].split("=", 1) for i, s in enumerate(args) if s == "--label"
            )
            role = labels["heming.role"]
            from heming_host_mgr.role_plan import ServiceLayout

            layout = (
                ServiceLayout.model_validate(config)
                if "admission" in config
                else c.Registration.model_validate(config)
            )
            plan = layout.roles[role]
            self.counter += 1
            cid = f"{self.counter:064x}"
            self.live[cid] = {
                "Id": cid,
                "Image": args[-1],
                "Config": {
                    "Labels": labels,
                    "Image": args[-1],
                    "User": f"{plan.uid}:{plan.uid}" if role != "agent" else "",
                },
                "State": {"Running": False, "StartedAt": ""},
                "HostConfig": {
                    "ReadonlyRootfs": True,
                    "Privileged": False,
                    "SecurityOpt": ["no-new-privileges"],
                    "CapAdd": sorted(
                        "CAP_" + args[i + 1]
                        for i, flag in enumerate(args)
                        if flag == "--cap-add"
                    )
                    or None,
                    "CapDrop": ["ALL"],
                    "Memory": plan.memory_mb * 1024 * 1024,
                    "NanoCpus": plan.cpus * 10**9,
                    "PidsLimit": plan.pids,
                    "Tmpfs": c.run_tmpfs(layout, role),
                    "NetworkMode": network,
                },
                "Mounts": [
                    {
                        "Source": source,
                        "Destination": dest,
                        "RW": not ro,
                        "Type": "bind",
                    }
                    for dest, (source, ro) in plan.mounts.items()
                ],
                "NetworkSettings": {
                    "Networks": {
                        network: {
                            "Aliases": ["heming-" + role],
                            "EndpointID": cid,
                            "NetworkID": "bridge-id",
                        }
                    }
                },
            }
            if self.lost:
                self.lost = False
                raise TimeoutError
            return cid
        if args[0] == "exec":
            if "-c" in args and not self.direct:
                raise ValueError("invalid public permission")
            if "heming.host_resources" in args:
                return json.dumps(
                    {"authorized": True, "busy": True, "generation": int(args[-1])}
                )
            return json.dumps(
                {
                    "healthy": True,
                    "authorized": not self.unauthorized,
                    "drained": self.drained,
                }
            )
        if args[0] == "start":
            self.live[args[1]]["State"].update(Running=True, StartedAt=args[1])
            return ""
        if args[0] == "stop":
            self.live[args[1]]["State"].update(Running=False)
            return ""
        if args[0] == "rm":
            self.live.pop(args[1])
            return ""
        raise AssertionError(args)


def test_exact_role_capabilities(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Accept Docker's capability spelling while rejecting privilege drift."""
    spec = _spec(tmp_path)
    docker = _Docker(monkeypatch, spec)
    reg = c.Registration.model_validate(spec["config"])
    for role in ("agent", "archive"):
        cid = docker.run(*c.create_args(reg, REG, 1, role=role))
        obj = docker.live[cid]
        host = obj["HostConfig"]
        c.validate_container(obj, reg, REG, 1, role=role)
        expected = (
            ["SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "KILL"]
            if role == "agent"
            else []
        )
        host["CapAdd"] = expected
        c.validate_container(obj, reg, REG, 1, role=role)
        unexpected: object
        for unexpected in ([*expected, "CAP_NET_ADMIN"], [*expected, None], {}):
            host["CapAdd"] = unexpected
            with pytest.raises(ValueError, match="hardening"):
                c.validate_container(obj, reg, REG, 1, role=role)
        if role == "agent":
            for invalid in (expected[1:], ["CAP_CAP_SETUID", *expected[1:]]):
                host["CapAdd"] = invalid
                with pytest.raises(ValueError, match="hardening"):
                    c.validate_container(obj, reg, REG, 1, role=role)
        host.update(CapAdd=expected, CapDrop=[])
        with pytest.raises(ValueError, match="hardening"):
            c.validate_container(obj, reg, REG, 1, role=role)


def test_role_receipt_retry_and_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Resume a lost Docker response, validating each effect before advancing."""
    spec = _spec(tmp_path, 2)
    docker = _Docker(monkeypatch, spec)
    path = tmp_path / "receipt.json"
    plan = tmp_path / "plan.json"
    c.save(plan, spec)
    docker.lost = True
    with pytest.raises(TimeoutError):
        c.operate("create", path, 1, plan=plan)
    assert c.read_object(path.read_bytes())["roles"]["archive"]["intent"] == "create"
    state = c.operate("create", path, 1, plan=plan)
    assert (
        len(docker.live) == 3
        and len([a for a in docker.calls if a[0] == "create"]) == 3
    )
    with pytest.raises(ValueError, match="dependencies"):
        c.operate("start", path, 1, role="agent")
    state = c.operate("start", path, 1)
    assert state["admission"] == "closed" and state["roles"]["agent"]["ready"]
    assert [a[1] for a in docker.calls if a[0] == "start"] == [
        state["roles"][r]["container_id"] for r in ("archive", "board", "agent")
    ]
    docker.unauthorized = True
    state = c.operate("inspect", path, 1)
    assert state["roles"]["archive"]["healthy"] and not state["roles"]["agent"]["ready"]
    docker.unauthorized = False
    docker.unknown = True
    with pytest.raises(ValueError, match="unexpected"):
        c.operate("inspect", path, 1)
    docker.unknown = False
    endpoint = docker.live[state["container_id"]]["NetworkSettings"]["Networks"][
        state["network"]
    ]
    endpoint["Aliases"] = ["heming-board"]
    with pytest.raises(ValueError, match="endpoint"):
        c.operate("inspect", path, 1)
    endpoint["Aliases"] = ["heming-agent"]
    for field, value in (
        ("Memory", 1),
        ("Privileged", True),
        ("CapAdd", ["NET_ADMIN"]),
    ):
        host = docker.live[state["container_id"]]["HostConfig"]
        prior = host[field]
        host[field] = value
        with pytest.raises(ValueError, match="hardening"):
            c.operate("inspect", path, 1)
        host[field] = prior
    with pytest.raises(ValueError, match="explicit"):
        c.operate("stop", path, 1)
    with pytest.raises(ValueError, match="stale"):
        c.operate("stop", path, 2, role="archive")


def test_single_role_shortcut(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A CPU-only deployment still supports direct single-role commands."""
    spec = _spec(tmp_path, 0)
    docker = _Docker(monkeypatch, spec)
    path = tmp_path / "receipt.json"
    plan = tmp_path / "plan.json"
    c.save(plan, spec)
    c.operate("create", path, 1, plan=plan)
    state = c.operate("start", path, 1)
    assert state["container_id"] in docker.live
    c.operate("stop", path, 1)
    state = c.operate("replace", path, 2)
    assert state["generation"] == 2 and len(docker.live) == 1


def test_two_bridges_share_only_selected_support(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A support installation on two networks has independent route markers."""
    from heming.support_installation import installation_alias

    base = tmp_path / "support" / "worker-routes"
    base.mkdir(parents=True)
    cid = "a" * 64
    alias = installation_alias("shared")
    peer = {
        "installation_id": "shared",
        "root": str(tmp_path),
        "alias": alias,
        "project": alias,
        "image_id": IMAGES[0],
        "container_id": cid,
        "allocation_sha256": "0" * 64,
        "support_started_at": "start",
        "services": ["cccc"],
    }
    endpoints: Doc = {}
    for i, name in enumerate(["one", "two"]):
        endpoints[name] = {
            "NetworkID": name,
            "IPAddress": f"172.19.0.{i + 5}",
            "EndpointID": name + "-id",
            "Aliases": [alias],
        }
    monkeypatch.setattr(peers._Peer, "inspect", lambda self: endpoints)

    def docker(*args: str) -> str:
        if args[1] == "inspect":
            network = args[2]
            return json.dumps(
                [
                    {
                        "Containers": {cid: {}} if network in endpoints else {},
                        "Id": network,
                        "Name": network,
                        "Labels": {
                            "heming.registration": network,
                            "heming.support": c.fingerprint([peer]),
                        },
                        "Driver": "bridge",
                    }
                ]
            )
        if args[1] == "ls":
            return "\n".join(endpoints)
        if args[1] == "disconnect":
            endpoints.pop(args[2])
        return ""

    bridges = [
        peers.RunNetwork(
            docker, {"network": name, "registration": name, "support_peers": [peer]}
        )
        for name in endpoints
    ]
    for bridge in bridges:
        bridge.connect()
    bridges[0].disconnect()
    bridges[1].verify()
    assert (
        not (base / "172.19.0.5").exists() and (base / "172.19.0.6" / "cccc").exists()
    )
    endpoints["two"]["Aliases"] = ["other"]
    with pytest.raises(ValueError, match="alias"):
        bridges[1].verify()


def test_replace_task_and_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Credential rotation is independent of durable task and worker storage."""
    spec = _spec(tmp_path)
    docker = _Docker(monkeypatch, spec)
    path = tmp_path / "receipt.json"
    plan = tmp_path / "plan.json"
    c.save(plan, spec)
    c.operate("create", path, 1, plan=plan)
    state = c.operate("start", path, 1)
    home = Path(spec["config"]["roles"]["archive"]["mounts"][STATE_PATH][0])
    client = (
        Path(spec["config"]["roles"]["agent"]["mounts"][TASK_PATH][0]) / "archive.json"
    )
    # Simulate committed remote work when its response was interrupted.
    (home / "requests").write_text('{"original-key":{"deadline": 12, "result": 42}}')
    original = c.read_object(client.read_bytes())
    agent = state["container_id"]
    c.operate("stop", path, 1, role="archive")
    c.operate("replace", path, 2, role="archive")
    task = c.operate("start", path, 2, role="archive")
    second = c.read_object(client.read_bytes())
    assert second["scope"]["service_generation"] == 2
    assert original["token"] != second["token"]
    assert task["container_id"] == agent and docker.live[agent]["State"]["Running"]
    assert c.read_object((home / "requests").read_bytes()) == {
        "original-key": {"deadline": 12, "result": 42}
    }
    archive = task["roles"]["archive"]["container_id"]
    c.operate("stop", path, 1, role="agent")
    c.operate("replace", path, 2, role="agent")
    agent_state = c.operate("start", path, 2, role="agent")
    third = c.read_object(client.read_bytes())
    assert third["scope"]["generation"] == 2 and third["token"] != second["token"]
    assert (
        agent_state["roles"]["archive"]["container_id"] == archive
        and docker.live[archive]["State"]["Running"]
    )
    assert agent_state["admission"] == "held"
    c.operate("stop", path, 2, role="archive")
    home.rename(tmp_path / "saved")
    with pytest.raises(ValueError, match="state ownership"):
        c.operate("replace", path, 3, role="archive")
    assert not home.exists()
    assert c.read_object(path.read_bytes())["roles"]["archive"]["generation"] == 2


def test_retirement_pending_receipts_and_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unresolved task effects block removal and cleanup is idempotent."""
    spec = _spec(tmp_path)
    docker = _Docker(monkeypatch, spec)
    path = tmp_path / "receipt.json"
    plan = tmp_path / "plan.json"
    c.save(plan, spec)
    c.operate("create", path, 1, plan=plan)
    c.operate("start", path, 1)
    docker.drained = False
    with pytest.raises(ValueError, match="drain"):
        c.operate("drain", path, 1)
    with pytest.raises(ValueError, match="drain"):
        c.operate("remove", path, 1, role="agent")
    docker.drained = True
    c.operate("drain", path, 1)
    with pytest.raises(ValueError, match="dependents"):
        c.operate("remove", path, 1, role="archive")
    for role in ("agent", "archive"):
        c.operate("stop", path, 1, role=role)
        first = c.operate("remove", path, 1, role=role)
        second = c.operate("remove", path, 1, role=role)
        assert first == second
        assert first["retired"] is (role == "archive")
        assert docker.network is (role == "agent")
    assert not docker.live


def test_busy_host_and_unauthorized_reader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An authorized but busy pool permits readiness, an invalid direct route blocks it."""
    from heming_host_mgr import resource_plans

    spec = _spec(tmp_path)
    role = spec["config"]["roles"]["agent"]
    path = tmp_path / "receipt.json"
    plan = tmp_path / "plan.json"
    resources = tmp_path / "resources"
    resources.mkdir()
    limits = {"kind": "slot", "purpose": "publish", "quantity": 1, "role": "agent"}
    spec["config"]["task_runtime"]["resources"] = [limits]
    role["resource"] = {
        "registration": REG,
        "role": "agent",
        "directory": str(resources),
        "limits": [limits],
    }
    role["mounts"]["/run/heming/resources"] = [str(resources), True]
    docker = _Docker(monkeypatch, spec)
    seen = []
    monkeypatch.setattr(resource_plans, "prepare_resource", lambda binding: None)
    monkeypatch.setattr(resource_plans, "attach_resource", lambda *a: seen.append(a))
    monkeypatch.setattr(
        resource_plans, "verify_resource", lambda *a: {"authorized": True, "busy": True}
    )
    monkeypatch.setattr(resource_plans, "revoke_resource", lambda *a: seen.append(a))
    monkeypatch.setattr(resource_plans, "retire_resource", lambda *a: False)
    c.save(plan, spec)
    c.operate("create", path, 1, plan=plan)
    assert not seen
    current = c.operate("start", path, 1)
    assert seen == [(role["resource"], 1, current["container_id"], 20001)]
    assert current["roles"]["agent"]["resource"] == {"authorized": True, "busy": True}
    assert current["roles"]["agent"]["ready"] and current["admission"] == "closed"
    docker.direct = False
    assert not c.operate("inspect", path, 1)["roles"]["agent"]["ready"]
    docker.direct = True
    c.operate("drain", path, 1)
    for name in ["agent", "archive"]:
        c.operate("stop", path, 1, role=name)
        final = c.operate("remove", path, 1, role=name)
    assert final["network_removed"] and not final["retired"]
    monkeypatch.setattr(resource_plans, "retire_resource", lambda *a: True)
    assert c.operate("remove", path, 1, role="agent")["retired"]


def test_held_agent_rebind_keeps_authority_and_deadline() -> None:
    """A replacement preserves every hold, budget and admission fact."""
    from heming.lifecycle import DeploymentScope, Startup
    from heming_host_mgr.worker_recovery import _held_scope

    scope = DeploymentScope(
        run_id="run",
        registration_id=REG,
        revision="1",
        generation=1,
        container_id="a",
        container_started_at="start",
    )
    start = Startup(
        version="v1",
        owner="user",
        scope=scope,
        roster=["member"],
        started=1,
        setup_deadline=4,
    )
    wave = {
        "target": {"container_id": "a", "started_at": "start", "labels": {}},
        "generation": 1,
        "scope": scope.model_dump(),
        "held": True,
        "epoch": 3,
        "closed": False,
        "opened": True,
        "deadline": 10,
        "kickoff": {"generation": 1},
        "budget": 7,
    }
    current = scope.model_copy(
        update={"generation": 2, "container_id": "b", "container_started_at": "later"}
    )
    new = start.model_copy(update={"scope": current})
    rebound = _held_scope(wave, start, new)
    assert rebound["generation"] == 2 and rebound["original_scope"] == wave["scope"]
    for key in ("held", "epoch", "deadline", "kickoff", "budget"):
        assert wave[key] == rebound[key]
    for stale in ({**wave, "held": False}, {**wave, "closed": True}):
        with pytest.raises(ValueError):
            _held_scope(stale, start, new)


def test_lost_task_response_after_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reconcile one actual report store through interrupted delivery, rotation and restart."""
    monkeypatch.syspath_prepend(str(Path("plugins/heming-task-report/src").resolve()))
    from heming_task_report.server import Board

    spec = _spec(tmp_path)
    schema = {"type": "object", "additionalProperties": False}
    spec["config"]["task_runtime"]["operations"] = [
        {
            "name": "archive.publish",
            "action": "publish",
            "service": "archive",
            "mutating": True,
            "targets": {"alice": ["team"]},
            "access": "mediated",
            "input_schema": schema,
            "result_schema": schema,
        }
    ]
    docker = _Docker(monkeypatch, spec)
    path = tmp_path / "receipt.json"
    plan = tmp_path / "plan.json"
    c.save(plan, spec)
    c.operate("create", path, 1, plan=plan)
    before = c.operate("start", path, 1)
    directory = tmp_path / "tasks" / "access"
    state = tmp_path / "tasks" / "state" / "archive"
    board = Board(directory / "archive", state)
    client = directory / "agent" / "archive.json"
    prior = c.read_object(client.read_bytes())
    key = "a" * 64
    deadline = 4_000_000_000
    item = {"key": key, "target": "team", "member": "alice"}
    payload = {
        **item,
        "input": {"title": "report", "digest": "b" * 64},
        "deadline": deadline,
    }
    publication = {"action": "publish", "scope": prior["scope"], "payload": payload}

    def lost_response() -> None:
        board.handle("Bearer " + prior["token"], publication)
        raise TimeoutError

    with pytest.raises(TimeoutError):
        lost_response()
    c.operate("stop", path, 1, role="archive")
    c.operate("replace", path, 2, role="archive")
    after = c.operate("start", path, 2, role="archive")
    assert (
        after["container_id"] == before["container_id"]
        and before["container_id"] in docker.live
    )
    board = Board(directory / "archive", state)
    with pytest.raises(ValueError):
        board.handle("Bearer " + prior["token"], publication)
    current = c.read_object(client.read_bytes())
    result = board.handle(
        "Bearer " + current["token"],
        {"scope": current["scope"], "action": "lookup", "payload": item},
    )
    assert result == {"status": "published", "digest": "b" * 64}
    assert (
        board.handle(
            "Bearer " + current["token"], {**publication, "scope": current["scope"]}
        )
        == result
    )
    assert len(board.read()["reports"]) == 1 and payload["deadline"] == deadline


def test_cli_inspects_staged_receipt_and_rejects_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Run documented operator CLI forms and verify old and live plans stay untouched."""
    from click.testing import CliRunner

    spec = _spec(tmp_path)
    docker = _Docker(monkeypatch, spec)
    path = tmp_path / "receipt.json"
    plan = tmp_path / "plan.json"
    c.save(plan, spec)
    runner = CliRunner()

    def invoke(verb: str, gen: int = 1, *args: str) -> Doc:
        result = runner.invoke(
            c.container, [verb, "--receipt", str(path), "--generation", str(gen), *args]
        )
        assert result.exit_code == 0, result.output
        return json.loads(result.output)

    invoke("create", 1, "--plan", str(plan))
    invoke("start")
    state = invoke("inspect")
    assert state["roles"]["archive"]["ready"]
    invoke("stop", 1, "--role", "archive")
    invoke("replace", 2, "--role", "archive", "--plan", str(plan))
    invoke("start", 2, "--role", "archive")
    assert invoke("inspect", 2, "--role", "archive")["roles"]["archive"]["ready"]
    before = path.read_bytes()
    obsolete = {**spec, "version": "v1"}
    c.save(plan, obsolete)
    with pytest.raises(ValueError):
        c.operate("inspect", path, 1)
    assert path.read_bytes() == before and len(docker.live) == 2
    c.save(plan, spec)
    prior = tmp_path / "prior.json"
    c.save(
        prior,
        {"version": "v1", "generation": 1, "registration": REG, "plan": str(plan)},
    )
    old = prior.read_bytes()
    with pytest.raises(ValueError):
        c.operate("create", prior, 1, plan=plan)
    assert prior.read_bytes() == old and path.read_bytes() == before
    assert invoke("inspect")["roles"]["archive"]["generation"] == 2


def test_upgrade_rollback_and_held_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Upgrade and rollback require fresh registrations, even for identical tasks."""
    from heming.accounts import WorkerAccounts
    from heming_host_mgr.account_files import account_files
    from heming_host_mgr.support_inputs import digest

    def provision(
        name: str, release: str, *, isolated: bool
    ) -> tuple[Path, Path, _Docker]:
        root = tmp_path / name
        root.mkdir()
        spec = _spec(root, 1 if isolated else 0)
        spec["registration"] = name
        cfg = spec["config"]
        cfg.update(network="heming-" + name, run_id=name)
        cfg["roles"]["agent"]["image"] = release
        if isolated:
            cfg["worker_accounts"] = WorkerAccounts.model_validate(
                {
                    "mode": "per-agent",
                    "members": {"alex": {"name": "alex", "uid": 30001, "gid": 30001}},
                }
            ).resolve(
                root, {"alex": str(root / "alex")}, operator=os.geteuid(), groups=set()
            )
            inventory = {"root": 0, "heming-worker": 20002, "heming-service": 20001}
            overlays = account_files(
                {
                    "passwd": "".join(
                        f"{k}:x:{v}:{v}::/home/{k}:/bin/sh\n"
                        for k, v in inventory.items()
                    ),
                    "group": "".join(f"{k}:x:{v}:\n" for k, v in inventory.items()),
                },
                cfg["worker_accounts"]["members"],
            )
            for key, body in overlays.items():
                file = root / key
                file.write_text(body)
                cfg["roles"]["agent"]["mounts"]["/etc/" + key] = [str(file), True]
                cfg["roles"]["agent"]["account_files"]["/etc/" + key] = digest(file)
        docker = _Docker(monkeypatch, spec)
        path = root / "receipt.json"
        plan = root / "plan.json"
        c.save(plan, spec)
        c.operate("create", path, 1, plan=plan)
        c.operate("start", path, 1)
        return path, plan, docker

    old, _, original = provision("old", IMAGES[0], isolated=False)
    old_receipt = old.read_bytes()
    current, plan, upgraded = provision("next", IMAGES[2], isolated=True)
    c.operate("stop", current, 1, role="agent")
    before = current.read_bytes()
    request = current.parent / "requests.json"
    proof = current.parent / "checkpoint.json"
    c.save(request, {"key": "publish", "outcome": "uncertain", "expires": 1700})
    c.save(proof, {"held": True, "epoch": 1, "cleanup": "pending"})
    retained = {path: path.read_bytes() for path in (request, proof, old)}
    selected = c.read_object(plan.read_bytes())
    weakened = json.loads(plan.read_bytes())
    weakened["config"]["worker_accounts"] = {"mode": "shared", "members": {}}
    agent = weakened["config"]["roles"]["agent"]
    agent["account_files"] = {}
    agent["image"] = IMAGES[0]
    del agent["mounts"]["/etc/passwd"], agent["mounts"]["/etc/group"]
    for change in [weakened, {**selected, "version": "v1"}]:
        c.save(plan, change)
        with pytest.raises(ValueError):
            c.operate("replace", current, 2, role="agent", plan=plan)
        assert current.read_bytes() == before
    c.save(plan, selected)
    with monkeypatch.context() as missing:

        def unavailable(*args: str) -> str:
            if args[0] == "image":
                raise ValueError("missing pinned image")
            return upgraded.run(*args)

        missing.setattr(c, "docker", unavailable)
        with pytest.raises(ValueError, match="missing pinned image"):
            c.operate("replace", current, 2, role="agent")
    (current.parent / "group").write_text("changed")
    with pytest.raises(ValueError, match="changed account"):
        c.operate("replace", current, 2, role="agent")
    assert (
        current.read_bytes() == before and c.read_object(before)["admission"] == "held"
    )
    rollback, _, fresh = provision("rollback", IMAGES[0], isolated=False)
    assert old.read_bytes() == old_receipt
    assert c.read_object(rollback.read_bytes())["roles"]["agent"]["image"] == IMAGES[0]
    assert c.read_object(before)["worker_accounts"]["mode"] == "per-agent"
    assert c.read_object(before)["roles"]["agent"]["image"] == IMAGES[2]
    assert (
        current.read_bytes() == before
        and original.live
        and fresh.live
        and upgraded.live
    )
    for path, data in retained.items():
        assert path.read_bytes() == data


def test_worker_projection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Require exact worker-only device requests at creation and reattachment."""
    from heming_host_mgr.role_plan import RESOURCE_PATH

    spec = _spec(tmp_path)
    cfg = spec["config"]
    agent = cfg["roles"]["agent"]
    units = ["unit-a", "unit-b"]
    directory = tmp_path / "devices"
    directory.mkdir()
    cfg["task_runtime"]["resources"] = [
        {
            "kind": "device",
            "purpose": "work",
            "role": "agent",
            "quantity": 1,
            "sizing": "placement",
        }
    ]
    cfg["task_runtime"]["extensions"] = [
        {
            "group": "heming.resources",
            "name": "device",
            "distribution": "device",
            "version": "1",
        }
    ]
    agent["resource"] = {
        "role": "agent",
        "directory": str(directory),
        "limits": [
            {"role": "agent", "kind": "device", "purpose": "work", "quantity": 2}
        ],
        "placement": {
            "version": 1,
            "kind": "device",
            "quantity": 2,
            "device_ids": units,
        },
    }
    agent["mounts"][RESOURCE_PATH] = [str(directory), True]
    view = {
        "request": {"DeviceIDs": units},
        "args": ["--example", "unit-a,unit-b"],
        "probe": ["device-list"],
    }
    backend = SimpleNamespace(device_projection_v1=lambda ids: view)
    monkeypatch.setattr(
        "heming.plugins.managed_registry",
        lambda *args, **kwargs: SimpleNamespace(
            get_resource_backend=lambda name: backend
        ),
    )
    docker = _Docker(monkeypatch, spec)
    reg = c.Registration.model_validate(cfg)
    args = c.create_args(reg, REG, 1)
    assert "--example" in args and "--example" not in c.create_args(
        reg, REG, 1, role="archive"
    )
    cid = docker.run(*args)
    obj = docker.live[cid]
    with pytest.raises(ValueError, match="device request"):
        c.validate_container(obj, reg, REG, 1)
    obj["HostConfig"]["DeviceRequests"] = [view["request"]]
    c.validate_container(obj, reg, REG, 1)
    monkeypatch.setattr(
        c, "docker", lambda *args: "unit-b\nunit-a" if "20002:20002" in args else ""
    )
    c.verify_visible(reg, "agent", cid)
    monkeypatch.setattr(c, "docker", lambda *args: "unit-a\nunit-c")
    with pytest.raises(ValueError, match="identity drift"):
        c.verify_visible(reg, "agent", cid)


def test_role_graph_owner() -> None:
    from heming_host_mgr.role_plan import RolePlan

    role = RolePlan(image=IMAGES[0], uid=20003, mounts={})
    assert startup_order({"board": role}, service=True) == ["board"]
    with pytest.raises(ValueError):
        startup_order({"board": role})
    with pytest.raises(ValueError):
        startup_order({"agent": role}, service=True)
