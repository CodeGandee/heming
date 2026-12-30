"""Heming fleet document schemas for authoring, personas, teams, and frozen inputs."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Annotated, Any, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PositiveInt,
    field_validator,
    model_validator,
)
from pydantic.json_schema import SkipJsonSchema

from heming.plugins.tasks import ServiceReference
from heming.python_env import Identifier

from .guidance_composition import AgentGuide, GuidancePath
from .system_skills import HARNESS

_Name = Annotated[
    str, Field(min_length=1, pattern=r"^[^./\\\s\x00-\x1f][^/\\\x00-\x1f]*$")
]
_Text = Annotated[str, Field(pattern=r"\S")]
CommunicationTopology = Literal[
    "team-only", "cross-team", "open-fleet", "channel-groups"
]
_BUILTIN_SERVICES = frozenset({"git", "chat", "email", "websearch", "model_observer"})


def _present_prompt(value: object) -> object:
    if value is None:
        raise ValueError("omit system_prompt to use the runtime default")
    return value


_Prompt = Annotated[_Text | SkipJsonSchema[None], BeforeValidator(_present_prompt)]
_Digest = Annotated[str, Field(pattern="^[a-f0-9]{64}$")]
_Revision = Annotated[str, Field(pattern="^([a-f0-9]{40}|[a-f0-9]{64})$")]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class _Extensible(_Strict):
    extra: dict[str, Any] = Field(default_factory=dict)


class AgentTemplate(_Extensible):
    """Reusable agent template with intrinsic skills, optional persona, and prompt.

    Attributes
    ----------
    kind : str
        Role category, independent of the template filename.
    inherent_skills : list of str
        Skill paths relative to this document.
    persona : str or None
        Optional relative reference to a reusable persona document under ``personas/``.
    system_prompt : str or None
        Optional Jinja2 text rendered once during specialization.
    """

    kind: _Text
    inherent_skills: list[_Text] = Field(default_factory=list)
    persona: _Text | None = None
    system_prompt: _Prompt = None


class _Git(_Strict):
    repository: _Name
    branch: None


class _Workspace(_Strict):
    root: None
    project_dir: _Text = "project/"
    notes_dir: _Text = "notes/"
    scratch_dir: _Text = "scratch/"

    @model_validator(mode="after")
    def _check_paths(self) -> Self:
        for name in ("project_dir", "notes_dir", "scratch_dir"):
            path = PurePosixPath(getattr(self, name))
            if path.is_absolute() or not path.parts or ".." in path.parts:
                raise ValueError(f"workspace.{name} must stay below the worker root")
        return self


class _Communication(_Strict):
    chat: bool
    email: bool


class AgentClass(_Extensible):
    """Complete static definition of a worker class.

    Attributes
    ----------
    execution, git, workspace
        Explicitly unbound fields receive values independently per instance.
    persona
        Optional relative reference to a reusable persona document under ``personas/``.
    system_prompt, skills
        Optional static prompt and fixed set of relative skill references.
    """

    execution: None
    persona: _Text | None = None
    system_prompt: _Prompt = None
    skills: list[_Text]
    system_skills: list[_Name] = Field(default_factory=list)
    mcp_servers: list[_Name] = Field(default_factory=list)
    required_capabilities: list[_Name] = Field(default_factory=list)
    git: _Git
    workspace: _Workspace
    communication: _Communication


class _TemplateRole(_Strict):
    agent: _Text
    count: PositiveInt
    persona: _Text | None = None
    additional_skills: list[_Text] = Field(default_factory=list)


class _Role(_Strict):
    agent_class: _Name = Field(alias="class")
    count: PositiveInt
    persona: _Text | None = None


class _Exchange(_Strict):
    event: _Text
    channel: Literal["chat", "email"]
    message_schema: _Text | None = None
    when: _Text | None = None


class _Handoff(_Exchange):
    sender: _Name = Field(alias="from")
    to: _Name


class _Endpoint(_Strict):
    team: _Name
    role: _Name


class _CrossTeam(_Exchange):
    sender: _Endpoint = Field(alias="from")
    to: _Endpoint


class TeamCharter(_Strict):
    """Describe a team's shared mission and self-organization norms.

    Attributes
    ----------
    mission : str
        Shared team objective and scope.
    norms : list of str
        Advisory collaboration norms and peer-interaction expectations.
    decision_making : str or None
        Optional convention for how teammates converge on decisions.
    """

    mission: _Text
    norms: list[_Text] = Field(default_factory=list)
    decision_making: _Text | None = None


class _Team[R: (_TemplateRole, _Role)](_Extensible):
    roles: dict[_Name, R] = Field(min_length=1)
    charter: TeamCharter | _Text | None = None
    handoffs: list[_Handoff] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_roles(self) -> Self:
        # Handoffs are optional advisory conventions; multi-agent teams may
        # self-organize freely without declaring static handoff graphs.
        for rule in self.handoffs:
            for name in (rule.sender, rule.to):
                if name not in self.roles:
                    raise ValueError(
                        f"handoff {rule.event} references unknown role {name}"
                    )
        return self


class TeamTemplate(_Team[_TemplateRole]):
    """Reusable roles linked to agent templates, optional charter, and advisory handoffs.

    Attributes
    ----------
    roles
        Named roles with a default multiplicity, optional persona, and additional skills.
    charter
        Optional shared mission and collaboration norms for the team.
    handoffs
        Optional advisory handoff conventions between roles.
    """


class Team(_Team[_Role]):
    """Specialized role assignments, optional charter, and advisory handoffs.

    Attributes
    ----------
    roles
        Named roles with a fixed class, positive count, and optional role persona.
    charter
        Optional shared mission and collaboration norms for the team.
    handoffs
        Optional advisory handoff conventions between roles.
    """


class _TeamReference(_Strict):
    definition: _Text
    count: PositiveInt


class _Seed(_Strict):
    commit: _Revision
    artifact_sha256: _Digest | None = None


class _Repository(_Strict):
    default_branch: _Text
    protected_branches: list[_Text]
    branch_policy: Literal["per-instance"]
    seed: _Seed | None = None


class _GitService(_Strict):
    provider: Literal["git"]
    repositories: dict[_Name, _Repository] = Field(min_length=1)


class _Members(_Strict):
    classes: list[_Name]


class _Group(_Strict):
    members: Literal["all"] | _Members


class _Chat(_Strict):
    provider: Literal["cccc"]
    groups: dict[_Name, _Group] = Field(min_length=1)


class _Email(_Strict):
    enabled: bool
    provider: Literal["jmap"] | None = None
    members: Literal["all"] | _Members = "all"

    @model_validator(mode="after")
    def _require_provider(self) -> Self:
        if self.enabled and not self.provider:
            raise ValueError("email.provider is required when enabled")
        return self


class _WebSearch(_Strict):
    enabled: bool


class _Observer(_Group):
    record: Literal["request-metadata"]


class _Services(_Strict):
    git: _GitService
    chat: _Chat | None = None
    email: _Email | None = None
    websearch: _WebSearch | None = None
    model_observer: _Observer | None = None
    extra_services: dict[_Name, dict[str, Any]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_extra_services(self) -> Self:
        collisions = _BUILTIN_SERVICES.intersection(self.extra_services)
        if collisions:
            raise ValueError(
                f"extra_services cannot redefine built-in services: {', '.join(sorted(collisions))}"
            )
        return self


class ChannelGroupMembers(_Strict):
    """Select concrete members for an explicit communication channel group.

    Attributes
    ----------
    teams, classes, roles
        Optional union of team definitions, agent classes, or specific team roles.
    """

    teams: list[_Name] = Field(default_factory=list)
    classes: list[_Name] = Field(default_factory=list)
    roles: list[_Endpoint] = Field(default_factory=list)

    @model_validator(mode="after")
    def _nonempty(self) -> Self:
        if not (self.teams or self.classes or self.roles):
            raise ValueError(
                "channel group member selector requires at least one team, class, or role"
            )
        return self


def _default_channels() -> list[Literal["chat", "email"]]:
    return ["chat"]


class ChannelGroupSpec(_Strict):
    """Describe one explicit named communication group.

    Attributes
    ----------
    members
        Either ``"all"`` or a :class:`ChannelGroupMembers` selector.
    channels
        Communication channels enabled within this group.
    description
        Optional human-readable purpose shown to agents.
    """

    members: Literal["all"] | ChannelGroupMembers
    channels: list[Literal["chat", "email"]] = Field(default_factory=_default_channels)
    description: _Text | None = None

    @model_validator(mode="after")
    def _check_channels(self) -> Self:
        if not self.channels or len(set(self.channels)) != len(self.channels):
            raise ValueError("channel group requires distinct communication channels")
        return self


_TeamPair = Annotated[list[_Name], Field(min_length=2, max_length=2)]


class CrossTeamPolicy(_Strict):
    """Control how agents in different teams discover and communicate with each other.

    Attributes
    ----------
    enabled : bool
        Whether cross-team peer discovery and messaging are permitted.
    discovery : {"none", "summary", "full"}
        Level of cross-team peer persona metadata exposed to agents.
    channels : list of {"chat", "email"}
        Channels permitted for cross-team exchanges.
    allowed_pairs : list of list of str
        Optional 2-element unordered pairs of team definition names permitted
        to interact. Empty means all teams may interact when ``enabled`` is ``True``.
    liaison_roles : list of _Endpoint
        Optional team/role endpoints acting as cross-team liaisons.
        Empty means all members of permitted teams may interact directly.
    """

    enabled: bool = False
    discovery: Literal["none", "summary", "full"] = "none"
    channels: list[Literal["chat", "email"]] = Field(default_factory=list)
    allowed_pairs: list[_TeamPair] = Field(default_factory=list)
    liaison_roles: list[_Endpoint] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        if len(set(self.channels)) != len(self.channels):
            raise ValueError("cross_team.channels cannot contain duplicates")
        if not self.enabled and (
            self.discovery != "none" or self.allowed_pairs or self.liaison_roles
        ):
            raise ValueError(
                "cross_team discovery, allowed_pairs, and liaison_roles require enabled=True"
            )
        for left, right in self.allowed_pairs:
            if left == right:
                raise ValueError(
                    f"cross_team.allowed_pairs entry ({left}, {right}) must pair distinct teams"
                )
        return self


class FleetCommunication(_Strict):
    """Fleet-level communication topology and cross-team self-organization policy.

    Attributes
    ----------
    topology : CommunicationTopology
        One of ``"team-only"``, ``"cross-team"``, ``"open-fleet"``, or
        ``"channel-groups"``.
    cross_team : CrossTeamPolicy or None
        Cross-team discovery and messaging rules. Automatically defaulted
        consistently with ``topology`` when omitted.
    channel_groups : dict of str to ChannelGroupSpec
        Explicit named communication groups (required when
        ``topology == "channel-groups"``, optional supplementary groups otherwise).
    """

    topology: CommunicationTopology = "open-fleet"
    cross_team: CrossTeamPolicy | None = None
    channel_groups: dict[_Name, ChannelGroupSpec] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_topology(self) -> Self:
        if self.topology == "team-only":
            if self.cross_team is not None and self.cross_team.enabled:
                raise ValueError("team-only topology cannot enable cross_team")
            if self.cross_team is None:
                self.cross_team = CrossTeamPolicy(enabled=False, discovery="none")
        elif self.topology == "cross-team":
            if self.cross_team is None:
                self.cross_team = CrossTeamPolicy(
                    enabled=True, discovery="summary", channels=["chat"]
                )
            elif not self.cross_team.enabled:
                raise ValueError("cross-team topology requires cross_team.enabled=True")
        elif self.topology == "open-fleet":
            if self.cross_team is None:
                self.cross_team = CrossTeamPolicy(
                    enabled=True, discovery="full", channels=["chat"]
                )
            elif not self.cross_team.enabled:
                raise ValueError("open-fleet topology cannot disable cross_team")
        elif self.topology == "channel-groups":
            if not self.channel_groups:
                raise ValueError(
                    "channel-groups topology requires at least one entry in channel_groups"
                )
            if self.cross_team is None:
                self.cross_team = CrossTeamPolicy(
                    enabled=True, discovery="summary", channels=["chat"]
                )
        return self


class _Operator(_Strict):
    name: Literal["admin-operator"]
    replies_by_default: bool
    acknowledgement_by_default: bool


class _Instructions(_Strict):
    workspace_guide: _Text
    reminder_interval_seconds: PositiveInt


def _guide_name(name: str) -> str:
    if name == "none":
        raise ValueError("none is reserved for opting out of agent guidance")
    return name


_AgentGuides = Annotated[
    dict[Annotated[Identifier, AfterValidator(_guide_name)], AgentGuide],
    Field(
        json_schema_extra={
            "propertyNames": {"not": {"const": "none"}},
            "additionalProperties": False,
        }
    ),
]


class GuidanceCatalogIndex(_Strict):
    """Describe the protected source files for one frozen assignment.

    Attributes
    ----------
    base, base_sha256
        Original relative task reference and digest pinned in the public selector.
    agent_guides
        Ordered layer selections for each available guide.
    sources
        Digests of the referenced overlay files, keyed by their relative paths.
    """

    base: GuidancePath
    base_sha256: _Digest
    agent_guides: _AgentGuides
    sources: dict[GuidancePath, _Digest]

    @model_validator(mode="after")
    def _check_references(self) -> Self:
        paths = {p for guide in self.agent_guides.values() for p in guide.paths}
        if self.base in paths or paths != self.sources.keys():
            raise ValueError("protected catalog references do not match its sources")
        return self


class TaskAssignment(_Strict):
    """Editable task assignment delegated by kind to a registered ``TaskPlugin``.

    Attributes
    ----------
    kind : str
        Task kind identifier (defaults to built-in ``"general"``).
    task_id : str
        Logical task identifier.
    guidance : GuidancePath
        Relative reference to the private guidance document.
    spec : dict of str to Any
        Optional kind-specific task payload validated by ``TaskPlugin``.
    """

    kind: _Name = "general"
    task_id: _Name
    external: ServiceReference | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    guidance: GuidancePath
    spec: dict[str, Any] = Field(default_factory=dict)


class FrozenTaskAssignment(_Strict):
    """Immutable frozen task assignment with content-addressed guidance.

    Attributes
    ----------
    kind : str
        Task kind identifier.
    task_id : str
        Logical task identifier.
    guidance_sha256 : str
        SHA-256 hex digest of the protected UTF-8 guidance document.
    spec : dict of str to Any
        Frozen kind-specific task payload produced by ``TaskPlugin.freeze_task``.
    """

    kind: _Name = "general"
    task_id: _Name
    external: ServiceReference | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    guidance_sha256: _Digest
    spec: dict[str, Any] = Field(default_factory=dict)


class _Fleet(_Extensible):
    fleet_id: _Name
    services: _Services
    operator: _Operator
    instructions: _Instructions
    communication: FleetCommunication = Field(default_factory=FleetCommunication)
    cross_team_handoffs: list[_CrossTeam] = Field(default_factory=list)


class _Editable(_Fleet):
    task: TaskAssignment
    agent_guides: _AgentGuides = Field(default_factory=dict)


class _Versioned(_Fleet):
    """Portable task, policies, communication topology, and team multiplicities.

    Attributes
    ----------
    teams
        Team identifiers mapped to a relative definition and team count.
    """

    kind: Literal["FleetSpec"]
    version: Literal[1] = 1
    infrastructure_version: _Text
    system_skills: list[_Name] = Field(
        min_length=1, json_schema_extra={"contains": {"const": HARNESS}}
    )

    @model_validator(mode="after")
    def _harness(self) -> Self:
        if HARNESS not in self.system_skills:
            raise ValueError(f"system_skills requires {HARNESS}. Run migrate")
        return self

    teams: dict[_Name, _TeamReference] = Field(min_length=1)


class _Variant(_Extensible):
    system_skills: list[_Name] = Field(default_factory=list)
    template: _Name
    persona: _Text | None = None
    persona_arguments: dict[str, Any] = Field(default_factory=dict)
    arguments: dict[str, Any] = Field(default_factory=dict)
    additional_skills: list[_Text] = Field(default_factory=list)
    mcp_servers: list[_Name] = Field(default_factory=list)
    required_capabilities: list[_Name] = Field(default_factory=list)
    repository: _Name | None = None
    workspace: _Workspace | None = None
    communication: _Communication | None = None


class _TeamSelection(_Extensible):
    template: _Name
    count: PositiveInt
    roles: dict[_Name, _Name] = Field(min_length=1)
    role_counts: dict[_Name, PositiveInt] = Field(default_factory=dict)
    role_personas: dict[_Name, _Text] = Field(default_factory=dict)
    charter: TeamCharter | _Text | None = None


class FleetSpec(_Versioned, _Editable):
    """Describe an editable Heming fleet specialization with a relative task reference."""


class FrozenFleetSpec(_Versioned):
    """Pin the original guidance, frozen task spec, and optional private catalog."""

    task: FrozenTaskAssignment
    guidance_catalog_sha256: _Digest | SkipJsonSchema[None] = Field(
        default_factory=lambda: None
    )

    @field_validator("guidance_catalog_sha256", mode="before")
    @classmethod
    def _catalog_reference(cls, value: object) -> object:
        if value is None:
            raise ValueError("omit an unused guidance catalog reference")
        return value


class SpecializationArgs(_Editable):
    """Complete resolved generation arguments, independent of their composition.

    Attributes
    ----------
    agents, teams
        Explicit class variants and team selections keyed by their output IDs.
    arguments
        Common prompt variables, overridden by class-level arguments.
    """

    system_skills: list[_Name] = Field(default_factory=list)
    arguments: dict[str, Any] = Field(default_factory=dict)
    agents: dict[_Name, _Variant] = Field(min_length=1)
    teams: dict[_Name, _TeamSelection] = Field(min_length=1)
