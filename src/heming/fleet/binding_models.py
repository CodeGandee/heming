"""Fleet binding arguments and public pre-launch documents."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema

from heming.mgr.web_policy import WebPolicy
from heming.python_env import Identifier, PythonPair, PythonProject
from heming.service_bindings import (
    ServiceAssignment,
    ServiceBindings,
    ServiceProvider,
)

from .material_models import CommunicationTopology


def _public_url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"http", "https", "ssh"}
        or not parsed.hostname
        or parsed.password is not None
        or (parsed.username is not None and parsed.scheme != "ssh")
        or parsed.query
        or parsed.fragment
        or any(char.isspace() for char in value)
    ):
        raise ValueError("expected a public endpoint without credentials or query")
    if parsed.port == 0:
        raise ValueError("expected a usable endpoint port")
    return value


def _absolute(value: str) -> str:
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        raise ValueError("expected an absolute target path")
    return value


PublicURL = Annotated[str, AfterValidator(_public_url)]
TargetPath = Annotated[str, AfterValidator(_absolute)]
Text = Annotated[str, Field(pattern=r"\S")]
Port = Annotated[int, Field(gt=0, le=65535)]
Positive = Annotated[int, Field(gt=0)]
Domain = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9.-]*$")]


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class _Resource(_Record):
    extra: dict[str, Any] = Field(default_factory=dict)


class _Project(PythonProject):
    extra: dict[str, Any] = Field(default_factory=dict)


class _Template(_Resource):
    scope: Literal["per-run"] = "per-run"
    template: Identifier


class _FleetProject(_Resource):
    scope: Literal["per-fleet"]
    manifest: TargetPath
    fleet_id: Identifier


class _CrossFleetProject(_Resource):
    scope: Literal["cross-fleet"]
    manifest: TargetPath
    fleet_id: None = None


class _Environment(PythonPair):
    extra: dict[str, Any] = Field(default_factory=dict)


class _Provider(_Resource):
    protocol: Identifier
    base_url: PublicURL
    credential_ref: Identifier


class _Model(_Resource):
    provider: Identifier
    model_id: Text
    context_window: Positive


class _Execution(_Resource):
    tool: Identifier
    mode: Identifier
    model: Identifier
    reasoning_effort: Identifier
    max_output_tokens: Positive
    capabilities: list[Identifier] = Field(default_factory=list)


class _Catalog[Project](_Resource):
    model_providers: dict[Identifier, _Provider]
    models: dict[Identifier, _Model]
    execution_profiles: dict[Identifier, _Execution]
    python_projects: dict[Identifier, Project]
    python_environments: dict[Identifier, _Environment]
    service_providers: dict[Identifier, ServiceProvider] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_links(self) -> Self:
        for name, item in self.models.items():
            if item.provider not in self.model_providers:
                raise ValueError(f"models.{name}.provider is unknown")
        for name, profile in self.execution_profiles.items():
            model = self.models.get(profile.model)
            if model is None:
                raise ValueError(f"execution_profiles.{name}.model is unknown")
            if profile.max_output_tokens > model.context_window:
                raise ValueError(
                    f"execution_profiles.{name}.max_output_tokens exceeds context_window"
                )
        for name, pair in self.python_environments.items():
            if pair.project not in self.python_projects:
                raise ValueError(f"python_environments.{name}.project is unknown")
        return self


class Resources(_Catalog[_Project]):
    """Describe the selected resources of a resolved run without secrets.

    Attributes
    ----------
    model_providers, models, execution_profiles
        Provider endpoints, model limits and named harness settings.
    python_projects, python_environments
        Resolved project identities and aliases for project/environment pairs.
    service_providers
        Named protocol endpoints or explicitly selected socket directories.
    """


class _Choice(_Record):
    execution: Identifier | None = None
    python_environment: Identifier | None = None
    persona: Text | SkipJsonSchema[None] = Field(default_factory=lambda: None)
    agent_guidance: Identifier | SkipJsonSchema[None] = Field(
        default_factory=lambda: None
    )

    @field_validator("agent_guidance", mode="before")
    @classmethod
    def _guidance_selection(cls, value: object) -> object:
        if value is None:
            raise ValueError("omit agent_guidance to inherit or use 'none' to opt out")
        return value

    @field_validator("persona", mode="before")
    @classmethod
    def _persona_selection(cls, value: object) -> object:
        if value is None:
            raise ValueError("omit persona to inherit or use 'none' to opt out")
        return value


class _Defaults(_Choice):
    execution: Identifier
    python_environment: Identifier


class _Assignments(_Record):
    defaults: _Defaults
    by_class: dict[Text, _Choice] = Field(default_factory=dict)
    by_instance: dict[Identifier, _Choice] = Field(default_factory=dict)


class _Postgres(_Record):
    backend: Literal["postgresql"]
    database: Identifier
    credential_ref: Identifier


class _SQLite(_Record):
    backend: Literal["sqlite"]
    path: TargetPath


def _search_policy(value: dict[str, Any]) -> dict[str, Any]:
    if value.keys() & {"proxy", "startup_file", "providers"}:
        raise ValueError("private websearch settings belong to trusted deployment")
    WebPolicy.parse(value)
    return value


SearchPolicy = Annotated[dict[str, Any], AfterValidator(_search_policy)]


class RunPolicy(_Record):
    """Select optional plugin-validated run policies for one run.

    Attributes
    ----------
    extensions : dict of str to Any
        Plugin-owned policy extension sections validated during binding via
        registered ``TaskPlugin`` or domain policy handlers.
    """

    extensions: dict[str, Any] = Field(default_factory=dict)


class Bindings(_Record):
    """Validate fully composed arguments to offline host binding.

    Attributes
    ----------
    space, run_id
        Target Heming space and logical run name.
    assignments, resources
        Named selections (execution, Python environment, persona, guidance)
        and their resource catalog.
    instances
        Optional team-name and role-slot overrides grouped by team type.
    persona_overrides
        Optional private per-instance persona field overrides or inline
        persona documents kept out of public provenance.
    """

    space: TargetPath
    run_id: Identifier
    registration: Identifier | None = None
    resources: _Catalog[_Template | _FleetProject | _CrossFleetProject]
    assignments: _Assignments
    instances: dict[
        Identifier, list[dict[Identifier, Identifier | list[Identifier]]]
    ] = Field(default_factory=dict)
    services: dict[Identifier, ServiceAssignment] = Field(min_length=1)
    git_url: PublicURL | None = None
    git_accounts: dict[Identifier, Identifier] | None = None
    email_domain: Domain | None = None
    websearch: SearchPolicy | None = None
    extra_services: dict[Identifier, dict[str, Any]] = Field(default_factory=dict)
    run_policy: RunPolicy = Field(default_factory=RunPolicy)
    state_store: _Postgres | _SQLite | None = None
    first_port: Port = 27000
    prompt_overlays: dict[Identifier, Text] = Field(default_factory=dict)
    persona_overrides: dict[Identifier, dict[str, Any]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_services(self) -> Self:
        self.service_bindings()
        return self

    def service_bindings(self) -> ServiceBindings:
        """Resolve named services and validate their protocol and access references."""
        return ServiceBindings(
            services=self.services, service_providers=self.resources.service_providers
        )


class _Agent(_Resource):
    team: Identifier
    role: Identifier
    class_name: Text = Field(alias="class")
    execution: Identifier
    houmao_profile: Identifier
    git_branch: Text
    workdir: Text
    python_environment: Identifier | None = None
    persona: Text | None = None
    persona_card: dict[str, Any] | None = None


class Agents(_Record):
    """Describe worker assignments including execution, persona, and workspace.

    Attributes
    ----------
    agents
        Planned instance names mapped to team, role, class, execution,
        persona discovery metadata, and named profiles.
    """

    agents: dict[Identifier, _Agent] = Field(min_length=1)


class _Team(_Resource):
    definition: Identifier
    roles: dict[Identifier, list[Identifier]] = Field(min_length=1)
    charter: dict[str, Any] | Text | None = None


class _Handoff(_Record):
    event: Text
    sender: Identifier = Field(alias="from")
    to: Identifier
    channel: Literal["chat", "email"]
    when: Text | None = None
    message_schema: Text | None = None


class BoundChannelGroup(_Record):
    """Resolved explicit communication group with concrete member IDs."""

    members: list[Identifier]
    channels: list[Literal["chat", "email"]]
    description: Text | None = None


class BoundCommunication(_Record):
    """Resolved fleet communication topology and peer visibility map.

    Attributes
    ----------
    topology
        Active communication topology mode.
    cross_team
        Effective cross-team discovery and messaging settings.
    channel_groups
        Concrete channel group memberships, if declared.
    reachable_peers
        Per-agent sorted list of peer instance IDs visible for self-organization.
    """

    topology: CommunicationTopology
    cross_team: dict[str, Any] = Field(default_factory=dict)
    channel_groups: dict[Identifier, BoundChannelGroup] = Field(default_factory=dict)
    reachable_peers: dict[Identifier, list[Identifier]] = Field(default_factory=dict)


class Teams(_Record):
    """Describe the bound collaboration plan and peer visibility.

    Attributes
    ----------
    teams
        Concrete team membership and optional team charters.
    handoffs
        Optional advisory intra-team and cross-team handoff conventions.
    communication
        Resolved communication topology and reachable peer sets.
    """

    teams: dict[Identifier, _Team] = Field(min_length=1)
    handoffs: list[_Handoff] = Field(default_factory=list)
    communication: BoundCommunication | None = None


class _Operator(_Record):
    name: Literal["admin-operator"]
    replies_by_default: bool
    acknowledgement_by_default: bool


class _Git(_Record):
    provider: Identifier
    repository: Identifier
    seed: dict[Identifier, Text] | None = None
    url: PublicURL | None = None
    protected_branches: list[Text]
    accounts: dict[Identifier, Text]


class _Group(_Record):
    namespace: Text
    members: list[Identifier]
    operator: Literal["admin-operator"]


class _Chat(_Record):
    provider: Identifier
    groups: dict[Identifier, _Group]


class _Email(_Record):
    provider: Identifier
    addresses: dict[Identifier, Text]
    jmap_url: PublicURL


class _Observer(_Record):
    scope: Identifier
    members: list[Identifier]
    record: Literal["request-metadata"]


class ServiceConfig(_Resource):
    """Describe public service inputs without issuing live registrations.

    Attributes
    ----------
    fleet_id, run_id, python_environment
        Worker Python binding fields shared with the host staging reader.
    workspace_root, registration, task_ref, task_binding
        Target paths, logical registration, frozen task reference, and plugin
        task-binding metadata.
    extra_services
        Plugin-provided service configurations bound for this run.
    """

    fleet_id: Identifier
    run_id: Identifier
    python_environment: Identifier
    service_bindings_version: Literal[1] = 1
    services: dict[Identifier, ServiceAssignment] = Field(min_length=1)
    registration: Identifier | None = None
    workspace_root: TargetPath | None = None
    task_ref: Literal["inputs/fleet-spec.yaml#/task"] | None = None
    task_runtime: dict[str, Any] = Field(default_factory=dict)
    task_revision: str | None = None
    task_binding: dict[str, Any] = Field(default_factory=dict)
    operator: _Operator | None = None
    state_store: _Postgres | _SQLite | None = None
    git: _Git | None = None
    chat: _Chat | None = None
    email: _Email | None = None
    model_observer: _Observer | None = None
    websearch: SearchPolicy | None = None
    extra_services: dict[Identifier, dict[str, Any]] = Field(default_factory=dict)
    run_policy: RunPolicy = Field(default_factory=RunPolicy)
    reminder_interval_seconds: Positive | None = None


class _Profile(_Record):
    plugins_config: TargetPath | None = None
    gateway_port: Port
    web_port: Port
    prompt_overlay: Text | None = None


class Launch(_Record):
    """Select native settings before starting any sessions.

    Attributes
    ----------
    project, registry
        Absolute paths in the target container.
    launch_order, profiles
        Planned worker order and individual profile options.
    """

    project: TargetPath
    registry: TargetPath
    launch_order: list[Identifier]
    profiles: dict[Identifier, _Profile]


BINDING_SCHEMAS: dict[str, type[BaseModel]] = {
    "bindings": Bindings,
    "resources": Resources,
    "config": ServiceConfig,
    "agents": Agents,
    "teams": Teams,
    "launch": Launch,
}


def starter_bindings() -> dict[str, Any]:
    """Return editable example arguments for a worker run without mail.

    Returns
    -------
    dict of str to Any
        Public example values, including a credential reference only.
    """
    return {
        "space": "/srv/heming",
        "run_id": "example",
        "services": {
            "git": {
                "provider": "project",
                "provisioning": "existing",
                "grants_ref": "project-access",
            },
            "chat": {"provider": "discussion", "provisioning": "managed"},
        },
        "resources": {
            "service_providers": {
                "project": {
                    "kind": "git",
                    "endpoint": "https://git.example.invalid/project.git",
                },
                "discussion": {
                    "kind": "cccc",
                    "endpoint": "https://chat.example.invalid",
                },
            },
            "python_projects": {"worker": {"template": "default"}},
            "python_environments": {
                "default": {"project": "worker", "environment": "default"}
            },
            "model_providers": {
                "primary": {
                    "protocol": "openai-compatible",
                    "base_url": "https://inference.example.invalid/v1",
                    "credential_ref": "primary-pool",
                }
            },
            "models": {
                "default-model": {
                    "provider": "primary",
                    "model_id": "openai/gpt-4o",
                    "context_window": 128000,
                }
            },
            "execution_profiles": {
                "balanced": {
                    "tool": "dsh",
                    "mode": "web",
                    "model": "default-model",
                    "reasoning_effort": "high",
                    "max_output_tokens": 16384,
                }
            },
        },
        "assignments": {
            "defaults": {
                "execution": "balanced",
                "python_environment": "default",
            }
        },
    }
