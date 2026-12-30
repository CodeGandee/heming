"""Service contracts are checked before enrollment or deployment."""

import shutil
from pathlib import Path

import pytest

from heming.fleet import binding, deployment, materials
from heming.fleet.common import read_yaml, write_yaml
from heming.plugins import (
    BaseTaskPlugin,
    ExtensionRef,
    ExternalService,
    OperationSpec,
    PluginError,
    PluginRegistry,
    ServiceContract,
    ServiceDefinition,
    ServiceOperation,
    TaskBindingContext,
    TaskMember,
    TaskRuntimeSpec,
    TaskServiceSpec,
    managed_registry,
    service_declaration,
    task_runtime,
    using_registry,
)

CLOSED = {"type": "object", "additionalProperties": False}


class Task(BaseTaskPlugin):
    def __init__(self) -> None:
        super().__init__("trial")

    def declare_runtime(self, context: TaskBindingContext) -> TaskRuntimeSpec:
        ext = ExternalService.resolve(self, context.task)
        op = ext.declaration.contract.operations[0]
        return TaskRuntimeSpec(
            external=ext,
            operations=[
                OperationSpec(
                    **op.model_dump(),
                    targets={k: [m.team] for k, m in context.members.items()},
                )
            ],
        )

    def declare_service(self, definition: ServiceDefinition) -> ServiceContract:
        return ServiceContract(
            admission="board",
            services=[TaskServiceSpec(role="board", image_key="board", protocol="v1")],
            operations=[
                ServiceOperation(
                    name="publish",
                    service="board",
                    action="publish",
                    access="mediated",
                    mutating=True,
                    input_schema=CLOSED,
                    result_schema=CLOSED,
                )
            ],
        )


def test_service_revision() -> None:
    definition = ServiceDefinition(kind="trial", spec={})
    assert (
        service_declaration(Task(), definition).revision
        == service_declaration(Task(), definition).revision
    )
    with pytest.raises(ValueError, match="unsupported"):
        service_declaration(BaseTaskPlugin("trial"), definition)
    with pytest.raises(ValueError, match="reserved"):
        TaskServiceSpec(role="agent", image_key="board", protocol="v1")
    raw = service_declaration(Task(), definition).contract.model_dump()
    raw["services"][0]["dependencies"] = ["board"]
    with pytest.raises(ValueError, match="cyclic"):
        ServiceContract.model_validate(raw)
    raw["services"][0]["dependencies"] = []
    raw["operations"][0]["input_schema"] = {"type": "string"}
    with pytest.raises(ValueError, match="closed"):
        ServiceContract.model_validate(raw)


def test_bound_external(tmp_path: Path) -> None:
    registry = PluginRegistry()
    registry.register_task(Task())
    revisions = set()
    services = set()
    with using_registry(registry):
        for count in (1, 2):
            root = tmp_path / str(count)
            source = shutil.copytree("examples/research-debate-fleet", root / "source")
            fleet = read_yaml(source / "fleet-spec.yaml")
            fleet["teams"]["critique"]["count"] = count
            fleet["task"].update(
                kind="trial", spec={}, external={"reference": "summer"}
            )
            write_yaml(source / "fleet-spec.yaml", fleet)
            materials.freeze(source, root / "inputs")
            dest = root / "instantiation"
            binding.bind(root / "inputs", dest, read_yaml(source / "bindings.yaml"))
            plan = deployment.resolve_deployment(dest)
            revisions.add(plan.resources["task_revision"])
            runtime = TaskRuntimeSpec.model_validate(plan.resources["task_runtime"])
            assert runtime.external and not runtime.services and not runtime.resources
            services.add(runtime.external.declaration.revision)
            assert len(runtime.operations[0].targets) == 3 + count * 2
    assert len(revisions) == 2 and len(services) == 1


def test_approval() -> None:
    class Changed(Task):
        def declare_runtime(self, context: TaskBindingContext) -> TaskRuntimeSpec:
            runtime = super().declare_runtime(context)
            runtime.operations[0].targets["A"] = ["foreign"]
            return runtime

    context = TaskBindingContext(
        task={"external": {"reference": "summer"}},
        registration="r",
        policy={},
        services={},
        members={"A": TaskMember(team="home", role="writer", class_id="author")},
    )
    with pytest.raises(ValueError, match="owner"):
        task_runtime(Changed(), context)
    raw = task_runtime(Task(), context).model_dump()
    raw["services"] = raw["external"]["declaration"]["contract"]["services"]
    with pytest.raises(ValueError, match="ambiguous"):
        TaskRuntimeSpec.model_validate(raw)
    raw["services"] = []
    raw["external"]["declaration"]["contract"]["clients"] = {"operations": "v2"}
    with pytest.raises(ValueError, match="incompatible"):
        TaskRuntimeSpec.model_validate(raw)
    with pytest.raises(PluginError):
        managed_registry(
            [
                ExtensionRef(
                    group="heming.tasks",
                    name="missing",
                    version="1",
                    distribution="missing",
                )
            ],
            groups=("heming.tasks",),
        )
