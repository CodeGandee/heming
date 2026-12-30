"""Exercise both portable debate variants and the independently served board."""

import http.client
import json
import shutil
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from heming.fleet import binding, deployment, materials
from heming.fleet.common import read_yaml, write_yaml
from heming.plugins import PluginRegistry, TaskRuntimeSpec, reset_registry, set_registry
from heming.task_client import TaskClient, observe, provision_clients


@pytest.fixture()
def report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[TaskRuntimeSpec]:
    monkeypatch.syspath_prepend(str(Path("plugins/heming-task-report/src").resolve()))
    from heming_task_report.plugin import ReportTask

    registry = PluginRegistry()
    registry.register_task(ReportTask())
    set_registry(registry)
    try:
        for mode in ("competitive", "cooperative"):
            root = tmp_path / mode
            source = shutil.copytree("examples/research-debate-fleet", root / "source")
            fleet = read_yaml(source / "fleet-spec.yaml")
            fleet["task"] = read_yaml(Path("examples/report-debate") / f"{mode}.yaml")
            write_yaml(source / "fleet-spec.yaml", fleet)
            materials.validate_specialization(source)
            materials.freeze(source, root / "inputs")
            binding.bind(
                root / "inputs",
                root / "instantiation",
                read_yaml(source / "bindings.yaml"),
            )
            plan = deployment.resolve_deployment(root / "instantiation")
            runtime = TaskRuntimeSpec.model_validate(plan.resources["task_runtime"])
            read, publish = runtime.operations
            assert len(read.targets) == 5
            assert "critique-001-skeptic-001" not in publish.targets
            if mode == "competitive":
                assert publish.targets == {
                    "investigation-001-proponent-001": ["investigation-001"],
                    "critique-001-synthesizer-001": ["critique-001"],
                }
            else:
                assert publish.targets == {
                    "critique-001-synthesizer-001": ["organization"]
                }
        yield runtime
    finally:
        reset_registry()


def _ports() -> tuple[int, int]:
    with socket.socket() as a, socket.socket() as b:
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        return a.getsockname()[1], b.getsockname()[1]


@contextmanager
def _serve(root: Path) -> Iterator[Any]:
    from heming_task_report.server import Board, listeners

    board = Board(root / "report", root)
    public, private = listeners(board, "127.0.0.1")
    for listener in (public, private):
        threading.Thread(
            target=listener.serve_forever, daemon=True, kwargs={"poll_interval": 0.02}
        ).start()
    try:
        yield board
    finally:
        for listener in (public, private):
            listener.shutdown()
            listener.server_close()


def test_report_binding_and_tls_authority(
    tmp_path: Path, report: TaskRuntimeSpec
) -> None:
    public, private = _ports()
    runtime = report.model_copy(
        update={
            "services": [
                report.services[0].model_copy(
                    update={"private_port": private, "public_port": public}
                )
            ]
        }
    )

    def issue(agent: int, service: int) -> None:
        provision_clients(
            tmp_path,
            runtime,
            "reg",
            {"agent": agent, "report": service},
            {"report": "localhost"},
            {"agent": 20001, "report": 20003},
        )

    issue(1, 1)
    path = tmp_path / "agent/report.json"
    old = tmp_path / "old.json"
    shutil.copyfile(path, old)
    client = TaskClient(path, "reg", "report")
    data = {
        "member": "critique-001-synthesizer-001",
        "target": "organization",
        "key": "b" * 64,
    }
    content = {"title": "Published result", "digest": "a" * 64}
    with _serve(tmp_path):
        assert observe(path) == {"healthy": True, "authorized": True, "drained": False}
        with pytest.raises(ConnectionError):
            client.call(
                "publish", **{**data, "target": "other"}, deadline=4e9, input=content
            )
        with pytest.raises(ConnectionError):
            client.call(
                "publish",
                **{**data, "member": "critique-001-skeptic-001"},
                deadline=4e9,
                input=content,
            )
        with pytest.raises(ConnectionError):
            TaskClient(path, "another", "report").call("authorize")
        assert (
            client.call("publish", **data, deadline=4e9, input=content)["status"]
            == "published"
        )
        assert client.call(
            "publish", **data, deadline=4e9, input={**content, "title": "different"}
        ) == {"status": "conflict"}
        issue(2, 1)
        assert observe(old) == {"healthy": False, "authorized": False, "drained": False}
        assert observe(path)["authorized"]
        with pytest.raises(ValueError):
            issue(1, 1)
    issue(2, 2)
    with _serve(tmp_path):
        assert client.call("lookup", **data) == {
            "status": "published",
            "digest": "a" * 64,
        }
        assert (
            client.call("publish", **data, deadline=4e9, input=content)["status"]
            == "published"
        )
        conn = http.client.HTTPConnection("localhost", public, timeout=3)
        conn.request("GET", "/v1/reports")
        assert len(json.loads(conn.getresponse().read())["reports"]) == 1
        conn.request("POST", "/v1/task", b"{}")
        assert conn.getresponse().status >= 400
        conn.close()
        assert observe(path, drain=True)["drained"]
        assert (
            client.call(
                "publish", **{**data, "key": "c" * 64}, deadline=4e9, input=content
            )["status"]
            == "rejected"
        )

    from heming_task_report.server import Board

    with pytest.raises(ValueError, match="missing report store"):
        Board(tmp_path / "report", tmp_path / "lost")


def test_public_native_preparation_needs_no_task_plugin(
    tmp_path: Path, report: TaskRuntimeSpec, monkeypatch: pytest.MonkeyPatch
) -> None:
    from heming.plugins import managed_registry, selection, using_registry

    root = tmp_path / "cooperative/instantiation"
    pin = binding.native_revision(root)
    monkeypatch.setattr(selection, "native_pin", lambda: pin)
    with using_registry(managed_registry([])):
        result = binding.validate_bindings(root, public_only=True)
        assert result["config"]["task_runtime"] == report.model_dump(mode="json")
        config = root / "run-service/config.yaml"
        config.write_text(config.read_text() + "\n")
        with pytest.raises(ValueError, match="native preparation"):
            binding.validate_bindings(root, public_only=True)


def test_busy_outcome_survives_service_replacement(
    tmp_path: Path, report: TaskRuntimeSpec, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from heming_task_report import server

    from heming.plugins import ResourceNeed

    config = tmp_path / "report"
    report = report.model_copy(
        update={
            "resources": [
                ResourceNeed(role="report", kind="slot", purpose="publish", quantity=1)
            ]
        }
    )
    calls = []

    def claim(*args, **kwargs):
        calls.append(args)
        return {"state": "busy"}

    for generation in (1, 2):
        provision_clients(
            tmp_path,
            report,
            "one",
            {"agent": 1, "report": generation},
            {"report": "localhost"},
            {"agent": 20001, "report": 20003},
        )
        board = server.Board(config, tmp_path)
        settings = json.loads((tmp_path / "agent/report.json").read_text())
        auth = "Bearer " + settings["token"]
        payload = {
            "key": "d" * 64,
            "member": "critique-001-synthesizer-001",
            "target": "organization",
            "input": {"title": "test", "digest": "b" * 64},
            "deadline": 4e9,
        }
        request = {
            "scope": settings["scope"],
            "payload": payload,
            "action": "publish" if generation == 1 else "lookup",
        }
        if generation == 1:
            with pytest.raises(server.ResourceError):
                board.handle(auth, request)
            (config / "resource.json").write_text("{}")
            resource = SimpleNamespace(
                role="report", registration="one", generation=1, claim=claim
            )
            monkeypatch.setattr(
                server, "from_host_binding", lambda _, resource=resource: resource
            )
        assert board.handle(auth, request) == {"status": "busy"}
        assert board.read() == {"reports": []}
    assert len(calls) == 1


def test_human_publication_survives_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from heming.plugins import ServiceDefinition, service_declaration
    from heming.service_state import ServiceState

    monkeypatch.syspath_prepend(str(Path("plugins/heming-task-report/src").resolve()))
    from heming_task_report.independent import ReportDriver
    from heming_task_report.plugin import ReportTask

    decl = service_declaration(
        ReportTask(), ServiceDefinition(kind="report", spec={"mode": "competitive"})
    )
    handles = set()
    for gen in (1, 2):
        scope = {
            "role": "report",
            "registration": "svc-test",
            "revision": decl.revision,
            "generation": gen,
        }
        cfg = {
            "scope": scope,
            "operator": os.geteuid(),
            "token": "test-control",
            "policy": {"window_seconds": 180, "execution_seconds": 30},
            "declaration": decl.model_dump(),
            "resource": False,
        }
        (tmp_path / "deployment.json").write_text(json.dumps(cfg))
        service = ServiceState(cfg, tmp_path, ReportDriver(tmp_path, tmp_path))

        def invoke(
            admin: bool,
            action: str,
            service: ServiceState = service,
            scope: dict[str, Any] = scope,
            **payload: Any,
        ) -> dict[str, Any]:
            return service.dispatch(
                admin,
                os.geteuid(),
                {
                    "version": 1,
                    "scope": scope
                    if admin
                    else {**scope, "participant": "test", "consumer_generation": 1},
                    "token": "test-control" if admin else "test-human",
                    "action": action,
                    "payload": payload,
                },
            )

        invoke(
            True,
            "enroll",
            grant={
                "id": "test",
                "subject": "human",
                "kind": "human",
                "uid": os.geteuid(),
                "expires": 4000000000,
                "grants": {
                    "report.publish": {"human": ["review"]},
                    "report.read": {"human": ["board"]},
                },
            },
            token="test-human",
        )
        invoke(True, "open")
        response = invoke(
            False,
            "request",
            key="once",
            operation="report.publish",
            target="review",
            input={"title": "test", "digest": "a" * 64},
        )
        handles.add(response["handle"])
        if gen == 1:
            assert service.step()
        else:
            assert response["result"]["digest"] == "a" * 64
            invoke(
                False,
                "request",
                key="board",
                operation="report.read",
                target="board",
                input={},
            )
            assert service.step()
            assert len(invoke(False, "result", key="board")["result"]["reports"]) == 1
    assert len(handles) == 1
