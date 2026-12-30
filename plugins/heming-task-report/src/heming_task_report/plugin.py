"""Define the portable cooperative and competitive debate variants."""

from collections.abc import Mapping
from typing import Any

from heming.plugins import (
    BaseTaskPlugin,
    ExtensionRef,
    ExternalService,
    OperationSpec,
    ResourceNeed,
    ServiceContract,
    ServiceDefinition,
    ServiceOperation,
    TaskBindingContext,
    TaskRuntimeSpec,
    TaskServiceSpec,
)

SCHEMA = {"type": "object", "additionalProperties": False}
REPORT = {
    **SCHEMA,
    "required": ["title", "digest"],
    "properties": {
        "title": {"type": "string", "minLength": 1, "maxLength": 120},
        "digest": {"type": "string", "pattern": "^[a-f0-9]{64}$", "maxLength": 64},
    },
}
RESULT = {
    **SCHEMA,
    "required": ["status"],
    "properties": {
        "status": {"enum": ["published", "rejected", "conflict", "busy"]},
        "digest": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
    },
}


class ReportTask(BaseTaskPlugin):
    """Give designated representatives permission to publish bounded reports."""

    def __init__(self) -> None:
        super().__init__("report")

    def validate_task(
        self, task_spec: Mapping[str, Any], *, services: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        """Validate public mode and optional execution slot demand."""
        if (
            set(task_spec) - {"mode", "slot"}
            or task_spec.get("mode") not in ("cooperative", "competitive")
            or type(task_spec.get("slot", False)) is not bool
        ):
            raise ValueError("invalid report mode or slot")
        return dict(task_spec)

    def declare_service(self, definition: ServiceDefinition) -> ServiceContract:
        """Describe the independent board without inventing a publishing member."""
        return ServiceContract(
            admission="report",
            extensions=[
                ExtensionRef(
                    group="heming.tasks",
                    name="report",
                    distribution="heming-task-report",
                    version="0.1.0",
                )
            ],
            clients={"operations": "v1"},
            services=[
                TaskServiceSpec(
                    role="report",
                    image_key="report",
                    protocol="v2",
                    volumes=["reports"],
                )
            ],
            resources=[
                ResourceNeed(role="report", kind="slot", purpose="publish", quantity=1)
            ]
            if definition.spec.get("slot")
            else [],
            operations=[
                ServiceOperation(
                    name="report.read",
                    service="report",
                    action="read",
                    access="mediated",
                    target_type="shared",
                    mutating=False,
                    input_schema=SCHEMA,
                    result_schema={
                        **SCHEMA,
                        "properties": {"reports": {"type": "array"}},
                    },
                ),
                ServiceOperation(
                    name="report.publish",
                    service="report",
                    action="publish",
                    access="mediated",
                    target_type="shared"
                    if definition.spec["mode"] == "cooperative"
                    else "team",
                    mutating=True,
                    input_schema=REPORT,
                    result_schema=RESULT,
                ),
            ],
        )

    def declare_runtime(self, context: TaskBindingContext) -> TaskRuntimeSpec:
        """Resolve representatives from the selected organization."""
        shared = context.task["spec"]["mode"] == "cooperative"
        representatives = {"synthesizer"} if shared else {"synthesizer", "proponent"}
        grants = {
            mid: ["organization" if shared else member.team]
            for mid, member in context.members.items()
            if member.role in representatives
        }
        if not grants or (
            not shared
            and {m.team for m in context.members.values()}
            != {ts[0] for ts in grants.values()}
        ):
            raise ValueError("missing publishing representative")
        if context.task.get("external"):
            ext = ExternalService.resolve(self, context.task)
            contract = ext.declaration.contract
            return TaskRuntimeSpec(
                external=ext,
                extensions=contract.extensions,
                clients=contract.clients,
                operations=[
                    OperationSpec(
                        **op.model_dump(),
                        targets=grants
                        if op.mutating
                        else {m: ["board"] for m in context.members},
                    )
                    for op in contract.operations
                ],
            )
        return TaskRuntimeSpec(
            extensions=[
                ExtensionRef(
                    group="heming.tasks",
                    name="report",
                    distribution="heming-task-report",
                    version="0.1.0",
                )
            ],
            clients={"operations": "v1"},
            services=[
                TaskServiceSpec(
                    role="report",
                    image_key="report",
                    protocol="v1",
                    public_port=8080,
                    public_probe="/v1/reports",
                    private_port=8443,
                    volumes=["reports"],
                )
            ],
            resources=[
                ResourceNeed(role="report", kind="slot", quantity=1, purpose="publish")
            ]
            if context.task["spec"].get("slot")
            else [],
            operations=[
                OperationSpec(
                    name="report.read",
                    service="report",
                    action="read",
                    access="direct",
                    target_type="shared",
                    targets={m: ["board"] for m in context.members},
                    mutating=False,
                    input_schema=SCHEMA,
                    result_schema={
                        **SCHEMA,
                        "properties": {"reports": {"type": "array"}},
                    },
                ),
                OperationSpec(
                    name="report.publish",
                    service="report",
                    action="publish",
                    access="mediated",
                    target_type="shared" if shared else "team",
                    targets=grants,
                    mutating=True,
                    input_schema=REPORT,
                    result_schema=RESULT,
                ),
            ],
        )
