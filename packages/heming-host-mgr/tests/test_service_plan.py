"""Protected staging with zero organization inputs."""

import json
import os
import time
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from heming.plugins import (
    BaseTaskPlugin,
    ExtensionRef,
    PluginRegistry,
    ServiceContract,
    ServiceDefinition,
    ServiceOperation,
    TaskServiceSpec,
)
from heming.providers.task_grants import ServiceGrant, service_receipt
from heming.service_protocol import Enrollment, call, client_file, listen
from heming.service_state import ServiceState
from heming_host_mgr import service_plan as s
from heming_host_mgr.cli import main
from heming_host_mgr.service_access import control, enroll, provision
from heming_host_mgr.support_inputs import Object


@pytest.fixture
def deployment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, Path, Path]:
    plugin = ExtensionRef(
        group="heming.tasks", name="demo", distribution="demo", version="1.0"
    )

    class Demo(BaseTaskPlugin):
        def declare_service(self, d: ServiceDefinition) -> ServiceContract:
            return ServiceContract(
                admission="board",
                services=[
                    TaskServiceSpec(
                        role="board",
                        image_key="test",
                        protocol="v1",
                        grants=list(d.providers),
                    )
                ],
                operations=[
                    ServiceOperation.model_validate(
                        {
                            "name": "post",
                            "service": "board",
                            "action": "post",
                            "access": "mediated",
                            "mutating": True,
                            "input_schema": {
                                "type": "object",
                                "additionalProperties": False,
                            },
                            "result_schema": {
                                "type": "object",
                                "additionalProperties": False,
                            },
                        }
                    )
                ],
                extensions=[plugin],
            )

    registry = PluginRegistry()
    registry.register_task(Demo("demo"))
    monkeypatch.setattr(s, "managed_registry", lambda pins: registry)
    target: Object = {
        "instance": "demo",
        "approved_extensions": [plugin.model_dump()],
        "images": {"test": {"image": "sha256:" + "a" * 64, "protocol": "v1"}},
        "uids": {"board": 20003},
        "policy": {"window_seconds": 60, "execution_seconds": 30},
    }
    definition = tmp_path / "definition"
    definition.write_text('{"kind":"demo","spec":{}}')
    path = tmp_path / "target"
    path.write_text(json.dumps(target))
    return tmp_path / "s", definition, path


def test_plan(deployment: tuple[Path, Path, Path]) -> None:
    root, definition, path = deployment
    before = s.stage(root, definition, path, dry=True)
    assert not root.exists() and "images" not in before
    assert s.stage(root, definition, path, dry=False) == before
    assert s.load(root).layout.roles["board"].resource is None
    original = json.loads(path.read_text())
    update: Object
    for update in (
        {"instance": "changed"},
        {"images": {}},
        {"policy": {**original["policy"], "window_seconds": -1}},
        {"policy": {**original["policy"], "multiple_organizations": "yes"}},
    ):
        path.write_text(json.dumps({**original, **update}))
        with pytest.raises(ValueError):
            s.stage(root, definition, path, dry=False)
    path.write_text(json.dumps(original))
    alias = root.parent / "link"
    alias.symlink_to(root)
    with pytest.raises(ValueError):
        s.stage(alias, definition, path, dry=False)


def test_grant_ownership(deployment: tuple[Path, Path, Path]) -> None:
    root, definition, path = deployment
    providers = {"repo": "git", "data": "postgresql"}
    definition.write_text(
        json.dumps({"kind": "demo", "spec": {}, "providers": providers})
    )
    grants = {}
    for key, kind in providers.items():
        source = root.parent / key
        grants[key] = str(source)
        grant = ServiceGrant(
            registration="svc-demo",
            role="board",
            service=key,
            kind=kind,
            endpoint="https://provider.invalid",
            token="private",
        )
        source.write_text(grant.model_dump_json())
        source.chmod(0o600)
    path.write_text(
        json.dumps({**json.loads(path.read_text()), "grants": {"board": grants}})
    )
    source.write_text(
        grant.model_copy(update={"registration": "wrong"}).model_dump_json()
    )
    with pytest.raises(ValueError):
        s.stage(root, definition, path, dry=False)
    source.write_text(grant.model_dump_json())
    s.stage(root, definition, path, dry=False)
    export = root / "config/board/provider-data.json"
    export.unlink()
    s.stage(root, definition, path, dry=False)
    assert export.read_bytes() == source.read_bytes()
    with pytest.raises(FileNotFoundError):
        s.withdraw_providers(s.load(root), root)
    proofs = root / "revocations/board"
    proofs.mkdir(parents=True)
    for key, file in grants.items():
        item = ServiceGrant.model_validate_json(Path(file).read_bytes())
        (proofs / f"{key}.json").write_text(
            json.dumps(service_receipt(Path(file), item, revoked=True))
        )
    s.withdraw_providers(s.load(root), root)
    assert not export.exists()


class Fake:
    def __init__(self) -> None:
        self.effect: set[str] = set()
        self.before = lambda: None
        self.lose = False

    def prepare(
        self,
        operation: str,
        participant: Enrollment,
        actor: str,
        target: str,
        data: Object,
    ) -> Object:
        assert target in participant.grants[operation][actor]
        self.before()
        return data

    def settle(self, job: Object, *, recover: bool) -> Object:
        if job["handle"] in self.effect:
            assert recover
        self.effect.add(job["handle"])
        if self.lose:
            self.lose = False
            raise ConnectionError
        return {}


def test_lifecycle(
    deployment: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from test_role_lifecycle import _Docker

    from heming_host_mgr import service_lifecycle as lifecycle

    root, definition, target = deployment
    s.stage(root, definition, target, dry=False)
    plan = s.load(root)
    engine = _Docker(
        monkeypatch, {"config": plan.layout.model_dump(), "registration": plan.name}
    )
    engine.lost = True
    monkeypatch.setattr(
        lifecycle, "control", lambda *a, **kw: {"ready": True, "phase": "ready"}
    )
    with pytest.raises(TimeoutError):
        lifecycle.operate(root, "start")
    assert lifecycle.operate(root, "start")["ready"]
    assert len(engine.live) == 1
    engine.unknown = True
    with pytest.raises(ValueError):
        lifecycle.operate(root, "status")
    engine.unknown = False
    result = CliRunner().invoke(
        main, ["task-service", "status", "--state-dir", str(root)]
    )
    assert json.loads(result.output)["roles"]["board"] == {
        "generation": 1,
        "healthy": True,
        "authorized": True,
        "busy": None,
        "pending": False,
        "removed": False,
    }
    assert (
        lifecycle.operate(root, "replace", role="board", generation=2)["roles"][
            "board"
        ]["generation"]
        == 2
    )
    assert len(engine.live) == 1
    with pytest.raises(ValueError):
        lifecycle.operate(root, "retire")


def test_participant_protocol(deployment: tuple[Path, Path, Path]) -> None:
    root, definition, target = deployment
    s.stage(root, definition, target, dry=False)
    plan = s.load(root)
    driver = Fake()
    folder = root / "config/board"
    now = [time.time()]
    grant = Enrollment(
        id="one",
        subject="manual",
        uid=os.geteuid(),
        kind="human",
        expires=now[0] + 1000,
        grants={"post": {"manual": ["read"]}},
    )
    output = root.parent / "client"
    descriptor = root.parent / "grant"
    descriptor.write_text(grant.model_dump_json())
    data = root.parent / "input"
    data.write_text("{}")
    cli = CliRunner()

    def command(*args: str) -> Object:
        result = cli.invoke(main, [*args])
        assert result.exit_code == 0, result.exception
        return dict(json.loads(result.output))

    spec = {"operation": "post", "key": "same", "input": {}, "target": "read"}
    for gen in (1, 2):
        provision(plan, "board", gen)
        cfg = json.loads((folder / "deployment.json").read_bytes())
        state = ServiceState(cfg, root / "stores/board", driver, clock=lambda: now[0])
        with listen(
            folder, root / "control/c.sock", root / "entry/p.sock", state.dispatch
        ):
            if gen == 2:
                with pytest.raises(OSError):
                    call(client_file(output), "authorize")
            command(
                "task-service",
                "enroll",
                "--state-dir",
                str(root),
                "--grant",
                str(descriptor),
                "--client-out",
                str(output),
            )
            client = client_file(output)
            assert enroll(plan, grant) == client
            for action in ("close", "drain", "participants", "retire"):
                with pytest.raises(PermissionError):
                    call(client, action)
            if gen == 1:
                alias = data.parent / "alias"
                alias.symlink_to(client["socket"])
                with pytest.raises(ConnectionError):
                    call({**client, "socket": str(alias)}, "authorize")
                with pytest.raises(PermissionError):
                    call(
                        {
                            **client,
                            "scope": {**client["scope"], "registration": "other"},
                        },
                        "authorize",
                    )
                with pytest.raises(PermissionError):
                    call(client, "request", **spec)
                initial = control(root, "open")
                assert initial == control(root, "open")

                def hold() -> None:
                    control(root, "hold")

                driver.before = hold
                with pytest.raises(PermissionError):
                    call(client, "request", **spec)
                driver.before = lambda: None
                control(root, "resume")
                receipt = command(
                    "participant",
                    "request",
                    "--client",
                    str(output),
                    "--key",
                    "same",
                    "--operation",
                    "post",
                    "--target",
                    "read",
                    "--input",
                    str(data),
                )
                assert receipt["state"] == "pending"
                with pytest.raises(PermissionError):
                    call(client, "request", **{**spec, "input": {"foreign": True}})
                driver.lose = True
                with pytest.raises(ConnectionError):
                    state.step()
                now[0] += 61
            else:
                assert control(root, "status")["phase"] == "closed"
                assert control(root, "drain")["pending"] == 1
                assert state.step()
                done = call(client, "request", **spec)
                assert done["state"] == "done" and len(driver.effect) == 1
                assert (
                    command(
                        "participant",
                        "result",
                        "--client",
                        str(output),
                        "--handle",
                        done["handle"],
                    )["result"]
                    == {}
                )
                assert call(client, "status", key="same")["state"] == "done"
                assert control(root, "participants")["participants"][0]["spent"] == 1
                assert control(root, "drain")["phase"] == "drained"
                control(root, "revoke", id="one")
                with pytest.raises(PermissionError):
                    call(client, "status", key="same")
                assert control(root, "export")["handle"] == done["handle"]
                with pytest.raises(PermissionError):
                    control(root, "open")
    with pytest.raises(PermissionError):
        ServiceState(cfg, root / "stores", driver)


@pytest.mark.parametrize("shared", [True, False])
def test_organization_authority(
    shared: bool, deployment: tuple[Path, Path, Path]
) -> None:
    root, definition, target = deployment
    raw = json.loads(target.read_text())
    raw["policy"]["multiple_organizations"] = shared
    target.write_text(json.dumps(raw))
    s.stage(root, definition, target, dry=False)
    plan = s.load(root)
    provision(plan, "board", 1)
    cfg = json.loads((root / "config/board/deployment.json").read_bytes())
    now = [time.time()]
    driver = Fake()
    state = ServiceState(cfg, root / "stores/board", driver, clock=lambda: now[0])
    grant = Enrollment(
        id="first",
        kind="organization",
        subject="run1",
        uid=os.geteuid(),
        expires=now[0] + 500,
        roster="members",
        revision="rev",
        grants={"post": {"member": ["team"]}},
    )
    with listen(
        root / "config/board",
        root / "control/c.sock",
        root / "entry/p.sock",
        state.dispatch,
    ):
        first = enroll(plan, grant)
        assert call(first, "authorize") == {"authorized": True}
        other = grant.model_copy(update={"id": "second", "subject": "run2"})
        control(root, "open")
        if not shared:
            with pytest.raises(PermissionError):
                enroll(plan, other)
            return
        second = enroll(plan, other)
        payload = {
            "actor": "member",
            "key": "same",
            "target": "team",
            "operation": "post",
            "input": {},
        }
        window = {
            "until": now[0] + 20,
            "cutoff": now[0] + 40,
            "wave": "w",
            "generation": 1,
            "epoch": 1,
            "roster": "members",
            "revision": "rev",
        }
        with pytest.raises(PermissionError):
            call(first, "request", **payload)
        for gid in ("first", "second"):
            control(root, "window", id=gid, **window)
        one = call(first, "request", **payload)
        two = call(second, "request", **payload)
        assert one["handle"] != two["handle"]
        with pytest.raises(PermissionError):
            call(first, "status", actor="member", handle=two["handle"])

        def revoke() -> None:
            control(root, "revoke", id="first")

        driver.before = revoke
        with pytest.raises(PermissionError):
            call(first, "request", **{**payload, "key": "new"})
        driver.before = lambda: None
        control(root, "suspend", id="second", **window)
        replacement = enroll(
            plan, other.model_copy(update={"generation": 2}), rotate=True
        )
        with pytest.raises(PermissionError):
            call(second, "status", actor="member", key="same")
        second = replacement
        with pytest.raises(PermissionError):
            control(root, "window", id="second", **{**window, "generation": 2})
        control(root, "window", id="second", **{**window, "generation": 2, "epoch": 2})
        assert call(second, "request", **payload) == two
        now[0] += 21
        with pytest.raises(PermissionError):
            call(second, "request", **{**payload, "key": "expired"})
        assert call(second, "status", actor="member", key="same")["state"] == "pending"
        control(root, "revoke", id="second")
        assert state.step() and state.step()
        assert control(root, "status")["phase"] == "open"
        assert len(driver.effect) == 2


def test_enrollment_and_holds(
    deployment: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from heming.plugins import ExternalService, OperationSpec, TaskRuntimeSpec
    from heming_host_mgr.host_target import ServiceSelection
    from heming_host_mgr.service_enrollment import detach, pin, project, window

    root, definition, target = deployment
    summary = s.stage(root, definition, target, dry=False)
    config = s.load(root)
    declared = config.declaration
    task = TaskRuntimeSpec(
        external=ExternalService(reference="board", declaration=declared),
        operations=[
            OperationSpec(
                **declared.contract.operations[0].model_dump(),
                targets={"writer": ["home"]},
            )
        ],
    )
    selection = ServiceSelection(
        reference="board",
        registration=config.name,
        plan_digest=summary["plan"],
        state_dir=str(root),
        expires=time.time() + 120,
    )
    data = pin(selection, task, "org", "rev", ["writer"])
    with pytest.raises(ValueError):
        pin(
            selection.model_copy(update={"plan_digest": "b" * 64}),
            task,
            "org",
            "rev",
            ["writer"],
        )
    from test_role_lifecycle import _Docker, _spec

    from heming_host_mgr.host_target import HostTarget
    from heming_host_mgr.role_plan import project_roles, resolve_roles

    run = root.parent / "run"
    run.mkdir()
    spec = _spec(run, 0)
    spec["registration"] = "org"
    config_row = spec["config"]
    config_row["task_revision"] = "rev"
    config_row["task_runtime"] = task.model_dump(mode="json")
    target_host = HostTarget(
        hostname="local",
        worker_image=config_row["roles"]["agent"]["image"],
        operation_grants={"post": {"writer": ["home"]}},
        participation=selection,
    )
    runtime = {
        **target_host.model_dump(mode="json"),
        **resolve_roles(
            target_host,
            {**config_row, "registration": "org"},
            {},
            {},
            {"agents": [{"agent_id": "writer"}]},
        ),
    }
    config_row["participation"] = runtime["participation"]
    config_row["roles"] = project_roles(
        run, runtime, {}, config_row["worker_accounts"], 20001, create=True
    )
    plan = run / "plan.json"
    receipt = run / "receipt.json"
    s.c.save(plan, spec)
    docker = _Docker(monkeypatch, spec)
    folder = run / "tasks/access/agent"
    with pytest.raises(OSError):
        project(data, task, "org", 20001, 1, folder)
    provision(config, "board", 1)
    cfg = json.loads((root / "config/board/deployment.json").read_bytes())
    now = [time.time()]
    driver = Fake()
    state = ServiceState(cfg, root / "stores/board", driver, clock=lambda: now[0])
    s.c.save(root / "receipt.json", summary)
    with listen(
        root / "config/board",
        root / "control/c.sock",
        root / "entry/p.sock",
        state.dispatch,
    ):
        s.c.operate("create", receipt, 1, plan=plan)
        assert s.c.operate("start", receipt, 1)["roles"]["agent"]["ready"]
        assert len(docker.live) == 1
        auth = json.loads((folder / "participant.json").read_bytes())

        def request(key: str) -> Object:
            return state.dispatch(
                False,
                20001,
                {
                    "version": 1,
                    "action": "request",
                    "scope": auth["scope"],
                    "token": auth["token"],
                    "payload": {
                        "operation": "post",
                        "actor": "writer",
                        "target": "home",
                        "key": key,
                        "input": {},
                    },
                },
            )

        control(root, "open")
        deadline = now[0] + 90
        wave = {
            "scope": {"registration_id": "org"},
            "epoch": 0,
            "generation": 1,
            "deadline": deadline,
            "held": False,
            "closed": False,
            "prompts": {"writer": {}},
            "job_id": "trial",
            "opened": True,
        }
        dispatch = {"pending": {}, "accepted": 1, "requested": 1, "deadline": deadline}
        watch = {
            "healthy": True,
            "authoring": True,
            "armed": True,
            "cohort": "trial",
            "cutoff": deadline,
            "generation": 1,
            "registration": "org",
        }
        with pytest.raises(PermissionError):
            request("early")
        with pytest.raises(ValueError):
            window(data, 1, wave, {**dispatch, "accepted": 0}, watch)
        now[0] = time.time() + 0.1
        window(data, 1, wave, dispatch, watch)
        handle = request("accepted")["handle"]
        window(data, 1, {**wave, "epoch": 1, "held": True}, {}, {})
        with pytest.raises(PermissionError):
            request("held")
        window(data, 1, {**wave, "epoch": 2}, dispatch, watch)
        assert request("accepted")["handle"] == handle
        now[0] += 61
        with pytest.raises(PermissionError):
            request("past-service-cutoff")
        import shutil

        from heming_host_mgr import service_enrollment

        def lose_ack(*a: Any, **kw: Any) -> Object:
            control(*a, **kw)
            raise ConnectionError

        with monkeypatch.context() as patch:
            patch.setattr(service_enrollment, "control", lose_ack)
            with pytest.raises(ConnectionError):
                s.c.operate("drain", receipt, 1)
        record = json.loads(receipt.read_bytes())
        assert record["admission"] == "draining" and not record["detachment"]["revoked"]
        proof = s.c.operate("drain", receipt, 1)["detachment"]
        assert proof["revoked"] and proof["pending_at_revocation"] == 1
        s.c.operate("stop", receipt, 1)
        s.c.operate("remove", receipt, 1)
        assert not docker.live
        shutil.rmtree(run)
        assert proof == detach(data)
        assert state.step() and control(root, "status")["phase"] == "closed"
    with pytest.raises(ConnectionError):
        detach(data)


def test_distinct_human_account(deployment: tuple[Path, Path, Path]) -> None:
    """Keep the operator root private while projecting a separate local endpoint."""
    from heming.mgr.sockets import operator_acl

    root, definition, target = deployment
    entry = root.parent / "entry"
    target.write_text(
        json.dumps(
            {
                **json.loads(target.read_bytes()),
                "participant_dir": str(entry),
                "human_uids": [42001],
            }
        )
    )
    s.stage(root, definition, target, dry=False)
    plan = s.load(root)
    assert plan.entry == entry and root.stat().st_mode & 0o077 == 0
    assert os.getxattr(entry, "system.posix_acl_access") == operator_acl(
        7, {20001: 5, 20003: 7, 42001: 1}
    )
    provision(plan, "board", 1)
    config = root / "config/board"
    state = ServiceState(
        json.loads((config / "deployment.json").read_bytes()),
        root / "stores/board",
        Fake(),
    )
    grant = Enrollment(
        id="one",
        kind="human",
        subject="alice",
        uid=42001,
        expires=time.time() + 600,
        grants={"post": {"alice": ["read"]}},
    )
    client = root.parent / "client"
    descriptor = root.parent / "grant"
    descriptor.write_text(grant.model_dump_json())
    with listen(config, root / "control/c.sock", entry / "p.sock", state.dispatch):
        args = [
            "task-service",
            "enroll",
            "--state-dir",
            str(root),
            "--grant",
            str(descriptor),
            "--client-out",
            str(client),
        ]
        for _ in range(2):
            result = CliRunner().invoke(main, args)
            assert result.exit_code == 0, result.output
        with pytest.raises(PermissionError):
            client_file(client)
        issued = client_file(client, reader=42001)
        with pytest.raises(PermissionError):
            call(issued, "authorize")
        assert state.dispatch(
            False,
            42001,
            {
                "version": 1,
                "scope": issued["scope"],
                "token": issued["token"],
                "action": "authorize",
                "payload": {},
            },
        )["authorized"]
        with pytest.raises(ValueError):
            enroll(plan, grant.model_copy(update={"uid": 20002}))
