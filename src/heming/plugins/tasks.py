"""Task kind plugin SPI (``heming.tasks``) and built-in ``general`` task plugin."""

from __future__ import annotations

from collections.abc import Mapping
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Annotated, Any, Literal, Protocol, Self, runtime_checkable

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from packaging.version import Version
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .base import ALL_ENTRY_POINT_GROUPS


@runtime_checkable
class TaskPlugin(Protocol):
    """SPI for domain-specific task kinds and run-policy extensions.

    Attributes
    ----------
    kind
        Stable task kind identifier referenced in ``FleetSpec.task.kind``.
    policy_section
        Optional key owned by this plugin under ``RunPolicy.extensions``.
        When ``None``, the plugin declares no run-policy extension section.
    """

    @property
    def kind(self) -> str:
        """Return the unique task kind identifier."""
        ...

    @property
    def policy_section(self) -> str | None:
        """Return the optional ``RunPolicy.extensions`` key owned by this plugin."""
        ...

    def validate_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        services: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate editable task-kind-specific fields.

        Parameters
        ----------
        task_spec
            Task-kind-specific ``spec`` mapping from ``FleetSpec.task``.
        services
            Optional declared fleet service map for cross-field validation.

        Returns
        -------
        dict of str to Any
            Normalized task specification payload.
        """
        ...

    def freeze_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        source_root: Path | None = None,
        files: Mapping[str, bytes] | None = None,
    ) -> dict[str, Any]:
        """Transform an editable task specification into a frozen specification.

        Parameters
        ----------
        task_spec
            Validated editable ``spec`` payload.
        source_root
            Optional authoring directory root for resolving local references.
        files
            Optional frozen file inventory keyed by relative POSIX path.

        Returns
        -------
        dict of str to Any
            Immutable frozen task specification payload.
        """
        ...

    def bind_task(
        self,
        frozen_spec: Mapping[str, Any],
        *,
        bindings: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate and derive bound task configuration for a target run.

        Parameters
        ----------
        frozen_spec
            Frozen task ``spec`` mapping from ``FrozenFleetSpec.task``.
        bindings
            Optional resolved host binding document.

        Returns
        -------
        dict of str to Any
            Bound task metadata embedded in generated run configuration.
        """
        ...

    def validate_policy(self, policy: Mapping[str, Any]) -> dict[str, Any]:
        """Validate this plugin's ``RunPolicy.extensions`` section.

        Parameters
        ----------
        policy
            Raw extension mapping supplied under ``policy_section``.

        Returns
        -------
        dict of str to Any
            Normalized policy extension payload.
        """
        ...

    def policy_schema(self) -> dict[str, Any] | None:
        """Return an optional JSON Schema describing ``policy_section``."""
        ...


class BaseTaskPlugin:
    """Convenience base class implementing default ``TaskPlugin`` hooks.

    Parameters
    ----------
    kind
        Stable task kind identifier.
    policy_section
        Optional ``RunPolicy.extensions`` section name.
    """

    def __init__(self, kind: str, *, policy_section: str | None = None) -> None:
        self._kind = kind
        self._policy_section = policy_section

    @property
    def kind(self) -> str:
        """Return the unique task kind identifier."""
        return self._kind

    @property
    def policy_section(self) -> str | None:
        """Return the optional ``RunPolicy.extensions`` key owned by this plugin."""
        return self._policy_section

    def validate_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        services: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate and shallow-copy the task specification mapping."""
        del services
        if not isinstance(task_spec, Mapping):
            raise TypeError("task.spec must be a mapping")
        return dict(task_spec)

    def freeze_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        source_root: Path | None = None,
        files: Mapping[str, bytes] | None = None,
    ) -> dict[str, Any]:
        """Freeze the task specification without domain-specific rewrites."""
        del source_root, files
        return self.validate_task(task_spec)

    def bind_task(
        self,
        frozen_spec: Mapping[str, Any],
        *,
        bindings: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Bind the frozen task specification without domain-specific rewrites."""
        del bindings
        return self.validate_task(frozen_spec)

    def validate_policy(self, policy: Mapping[str, Any]) -> dict[str, Any]:
        """Validate the optional policy extension mapping."""
        if not isinstance(policy, Mapping):
            raise TypeError("policy extension must be a mapping")
        return dict(policy)

    def policy_schema(self) -> dict[str, Any] | None:
        """Return ``None`` when no custom policy schema is defined."""
        return None


class GeneralTaskPlugin(BaseTaskPlugin):
    """Built-in general-purpose task plugin registered under kind ``"general"``."""

    def __init__(self) -> None:
        super().__init__(kind="general", policy_section=None)


class _Contract(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
        revalidate_instances="always",
        hide_input_in_errors=True,
    )


Name = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,126}$")]
Port = Annotated[int, Field(ge=1, le=65535)]


class TaskMember(_Contract):
    """Expanded organization membership without private persona inputs."""

    team: Name
    role: Name
    class_id: Name


class TaskBindingContext(_Contract):
    """Public facts available when deriving the task's logical role grants."""

    registration: Name
    task: dict[str, Any]
    members: dict[Name, TaskMember]
    services: dict[Name, dict[str, Any]]
    policy: dict[str, Any]


class ResourceNeed(_Contract):
    """Declare demand independently of any host pool, device or credential."""

    kind: Name
    quantity: int = Field(gt=0)
    sizing: Literal["fixed", "placement", "optional-placement"] = Field(
        default="fixed", exclude_if=lambda v: v == "fixed"
    )
    purpose: Name
    role: Name


class ExtensionRef(_Contract):
    """An entry point pinned to one installed distribution release."""

    group: Name
    name: Name
    members: list[Name] = Field(default_factory=list)
    distribution: Name
    version: Name

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.group not in ALL_ENTRY_POINT_GROUPS:
            raise ValueError("unknown extension group")
        if len(self.members) != len(set(self.members)):
            raise ValueError("duplicate extension member")
        Version(self.version)
        return self


class TaskServiceSpec(_Contract):
    """Logical service role and its network, state and dependency requirements."""

    role: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,47}$")]
    image_key: Name
    protocol: Name
    dependencies: list[Name] = Field(default_factory=list)
    public_probe: Annotated[str, Field(pattern=r"^/[a-zA-Z0-9/_-]{0,191}$")] = "/"
    public_port: Port | None = None
    private_port: Port | None = None
    health: Name = "health"
    drain: Name = "drain"
    volumes: list[Name] = Field(default_factory=list)
    grants: list[Name] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.role in {"agent", "host", "admin", "support"}:
            raise ValueError("reserved task role")
        for names in (self.dependencies, self.volumes, self.grants):
            if len(set(names)) != len(names):
                raise ValueError("duplicate service reference")
        if self.public_port is not None and self.private_port == self.public_port:
            raise ValueError("overlapping endpoints")
        return self


def _bounded_schema(schema: dict[str, Any]) -> None:
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError:
        raise ValueError("invalid operation schema") from None
    if (
        schema.get("type") != "object"
        or schema.get("additionalProperties") is not False
    ):
        raise ValueError("operation schemas must be closed objects")

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if any(key in node for key in ("$ref", "$dynamicRef", "$schema", "$id")):
                raise ValueError("operation schemas must be self-contained")
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(schema)


class OperationSpec(_Contract):
    """One constrained operation with explicit member-to-target assignments."""

    name: Name
    service: Name
    action: Name
    access: Literal["direct", "mediated", "administrator"]
    target_type: Literal["team", "member", "shared"] = "team"
    targets: dict[Name, list[Name]] = Field(default_factory=dict)
    mutating: bool
    input_schema: dict[str, Any]
    result_schema: dict[str, Any]

    @model_validator(mode="after")
    def _check(self) -> Self:
        for schema in (self.input_schema, self.result_schema):
            _bounded_schema(schema)
        if (self.access == "administrator") != (not self.targets):
            raise ValueError("worker grants inconsistent with access mode")
        if any(
            not names or len(set(names)) != len(names)
            for names in self.targets.values()
        ):
            raise ValueError("invalid operation targets")
        if self.access == "direct" and self.mutating:
            raise ValueError("mutations require mediated or administrator access")
        return self


class TaskRuntimeSpec(_Contract):
    """Canonical portable declaration with resolved logical grants."""

    schema_version: Literal[1] = 1
    services: list[TaskServiceSpec] = Field(default_factory=list)
    operations: list[OperationSpec] = Field(default_factory=list)
    resources: list[ResourceNeed] = Field(default_factory=list)
    clients: dict[Name, Name] = Field(default_factory=dict)
    extensions: list[ExtensionRef] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check(self) -> Self:
        roles = {s.role: s for s in self.services}
        for label, keys in (
            ("role", [s.role for s in self.services]),
            ("operation", [op.name for op in self.operations]),
            ("action", [(op.service, op.action) for op in self.operations]),
            ("resource", [(r.role, r.purpose) for r in self.resources]),
            ("extension", [(e.group, e.name) for e in self.extensions]),
        ):
            if len(keys) != len(set(keys)):
                raise ValueError(f"duplicate task {label}")
        if any(set(s.dependencies) - roles.keys() for s in self.services):
            raise ValueError("unknown task dependency")
        try:
            tuple(
                TopologicalSorter(
                    {s.role: s.dependencies for s in self.services}
                ).static_order()
            )
        except CycleError:
            raise ValueError("cyclic task dependencies") from None
        if any(r.role != "agent" and r.role not in roles for r in self.resources):
            raise ValueError("unknown resource role")
        for op in self.operations:
            if op.service == "host":
                if (
                    op.access != "mediated"
                    or not op.mutating
                    or not any(
                        r.role == "agent" and r.purpose == op.action
                        for r in self.resources
                    )
                ):
                    raise ValueError("invalid host demand")
            else:
                service = roles.get(op.service)
                if (
                    service is None
                    or (
                        service.public_port
                        if op.access == "direct"
                        else service.private_port
                    )
                    is None
                ):
                    raise ValueError("unknown operation service or endpoint")
                if op.action in (service.health, service.drain, "lookup", "authorize"):
                    raise ValueError("reserved service action")
        return self


def task_runtime(plugin: TaskPlugin, context: TaskBindingContext) -> TaskRuntimeSpec:
    """Resolve the optional hook against a copy and check ownership independently."""
    hook = getattr(plugin, "declare_runtime", None)
    runtime = TaskRuntimeSpec.model_validate(
        hook(context.model_copy(deep=True)) if hook else {}
    )
    for service in runtime.services:
        if set(service.grants) - context.services.keys():
            raise ValueError(f"unknown provider grant for {service.role}")
    for op in runtime.operations:
        for member, targets in op.targets.items():
            row = context.members.get(member)
            if (
                row is None
                or (op.target_type == "team" and targets != [row.team])
                or (op.target_type == "member" and targets != [member])
            ):
                raise ValueError(f"invalid owner for operation {op.name}")
    return runtime
