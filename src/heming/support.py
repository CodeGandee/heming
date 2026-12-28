"""Versioned host, administrator, and worker handoff contracts."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Collection, Mapping
from pathlib import PurePosixPath
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from heming.plugins import PluginRegistry, ServiceProviderPlugin, get_registry
from heming.service_bindings import (
    GatewayAdminEndpoint,
    Relay,
    ServiceProvider,
    checked_endpoint,
)

type Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")]
type Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
type Outcome = Literal["ok", "partial", "failed", "blocked"]

CORE_PORTS: dict[str, int] = {
    "forgejo": 13000,
    "stalwart": 10080,
    "cccc": 18849,
    "observer": 18002,
}
CORE_CLIENT_PORTS: dict[str, int] = {
    "forgejo": 3000,
    "cccc": 8849,
    "stalwart": 8080,
    "observer": 8002,
}
CORE_CONFIGURED: tuple[str, ...] = ("observer",)
BUILTIN_SUPPORT_SERVICES: frozenset[str] = frozenset(
    {"git", "forgejo", "cccc", "stalwart", "observer", "postgres"}
)
PORTS = CORE_PORTS
CLIENT_PORTS = CORE_CLIENT_PORTS
CONFIGURED = CORE_CONFIGURED
TEST_ACCOUNT = "heming-test"
OPERATOR = "admin-operator"
REFERENCE_BRANCH = "heming-tests/reference"
TEST_BRANCH_PREFIX = "heming-tests"
SECRETS_ROOT = PurePosixPath("/etc/heming/secrets")
CONFIG_ROOT = PurePosixPath("/etc/heming/config")
_TRANSPORT_CHANNELS: frozenset[str] = frozenset(
    {"cccc", "stalwart", "filesystem", "mail"}
)


def support_ports(registry: PluginRegistry | None = None) -> dict[str, int]:
    """Return internal support ports across built-ins and registered provider plugins.

    Parameters
    ----------
    registry
        Optional plugin registry override; defaults to the global registry.

    Returns
    -------
    dict of str to int
        Mapping of support service names to internal loopback ports.
    """
    active = registry or get_registry()
    merged = dict(CORE_PORTS)
    merged.update(active.support_ports())
    return merged


def support_client_ports(registry: PluginRegistry | None = None) -> dict[str, int]:
    """Return worker-facing proxy ports across built-ins and registered plugins.

    Parameters
    ----------
    registry
        Optional plugin registry override; defaults to the global registry.

    Returns
    -------
    dict of str to int
        Mapping of support service names to worker-facing ports.
    """
    active = registry or get_registry()
    merged = dict(CORE_CLIENT_PORTS)
    merged.update(active.support_client_ports())
    return merged


def configured_services(registry: PluginRegistry | None = None) -> tuple[str, ...]:
    """Return support services requiring live configuration activation.

    Parameters
    ----------
    registry
        Optional plugin registry override; defaults to the global registry.

    Returns
    -------
    tuple of str
        Sorted support service names with live activation hooks.
    """
    active = registry or get_registry()
    return tuple(sorted(set(CORE_CONFIGURED) | set(active.configured_services())))


def postgres_dependent_services(
    registry: PluginRegistry | None = None,
) -> frozenset[str]:
    """Return support services that require the bundled PostgreSQL instance.

    Parameters
    ----------
    registry
        Optional plugin registry override; defaults to the global registry.

    Returns
    -------
    frozenset of str
        Service names depending on bundled PostgreSQL when provisioned.
    """
    active = registry or get_registry()
    return frozenset({"forgejo", "stalwart"}) | active.postgres_dependent_services()


def resolve_service_plugin(
    name: str,
    kind: str | None = None,
    *,
    registry: PluginRegistry | None = None,
) -> ServiceProviderPlugin | None:
    """Resolve the registered ``ServiceProviderPlugin`` for a logical service.

    Parameters
    ----------
    name
        Logical service name in ``Request.services``.
    kind
        Optional explicit service protocol kind declared on ``Service.kind``.
    registry
        Optional plugin registry override.

    Returns
    -------
    ServiceProviderPlugin or None
        Matching plugin if registered, otherwise ``None``.
    """
    active = registry or get_registry()
    if kind is not None:
        return active.get_service_provider(kind)
    return active.service_provider_for_name(name)


def bundled_origin(name: str, *, registry: PluginRegistry | None = None) -> str:
    """Return the worker origin for a bundled provider.

    Parameters
    ----------
    name
        Provisioned provider service name.
    registry
        Optional plugin registry override.

    Returns
    -------
    str
        The dedicated worker loopback relay for relayed services (such as CCCC)
        or a support proxy origin.
    """
    client_ports = support_client_ports(registry)
    plugin = resolve_service_plugin(name, registry=registry)
    uses_loopback = name == "cccc" or (plugin is not None and plugin.spec.supports_relay)
    host = "127.0.0.1" if uses_loopback else "support"
    return f"http://{host}:{client_ports[name]}"


def revision_for(data: Mapping[str, object]) -> str:
    """Compute a deterministic request digest.

    Parameters
    ----------
    data
        The submitted JSON object. The ``revision`` field is excluded.

    Returns
    -------
    str
        Lowercase hex SHA-256 digest of canonical JSON.
    """
    payload = {k: v for k, v in data.items() if k != "revision"}
    return hashlib.sha256(
        json.dumps(
            payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


def _absolute(path: str) -> str:
    value = PurePosixPath(path)
    if (
        not value.is_absolute()
        or path.startswith("//")
        or len(value.parts) < 2
        or ".." in value.parts
        or str(value) != path
        or any(ord(c) < 32 for c in path)
    ):
        raise ValueError("invalid_absolute_path")
    return path


def _origin(url: str, kind: str = "observer") -> str:
    return checked_endpoint(url, kind)


class _Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Service(_Contract):
    """Selected provider ownership, dependencies, routes, and extensions."""

    mode: Literal["provision", "attach"]
    owner: Identifier
    endpoint: str
    kind: Identifier | None = None
    provisioning: Literal["managed", "existing"] = "managed"
    anonymous_read: bool = False
    trust_ref: Identifier | None = None
    relay_upstream: str | None = None
    database: Identifier | None = None
    socket_dir: str | None = None
    repository: Identifier | None = None
    reference_endpoint: str | None = None
    clone_url: str | None = None
    seed_commit: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")] | None = None
    default_branch: str = "main"
    protected_branches: list[str] = Field(default_factory=lambda: ["main"])
    groups: dict[Identifier, Identifier] = Field(default_factory=dict)
    installation_id: Identifier | None = None
    native_id: Identifier | None = None
    admin_endpoint: str | None = None
    service_id: str | None = None
    service_public_key: str | None = None
    gateway_admin_endpoint: GatewayAdminEndpoint | None = None
    gateway_admin_ref: str | None = None
    upstream_url: str | None = None
    request_limit: int | None = Field(default=None, gt=0)
    credential_ref: str | None = None
    dependencies: list[Identifier] = Field(default_factory=list)
    extensions: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _routes(self) -> Self:
        if self.socket_dir:
            ServiceProvider(
                kind=self.kind or "postgresql", socket_dir=self.socket_dir
            )
            if self.endpoint != self.socket_dir:
                raise ValueError("conflicting database socket")
        else:
            scheme = urlsplit(self.endpoint).scheme
            inferred = (
                self.kind
                if self.kind is not None
                else {"ssh": "git", "postgresql": "postgresql"}.get(scheme, "observer")
            )
            _origin(self.endpoint, inferred)
        if self.clone_url is not None and (
            self.provisioning != "managed"
            or not _origin(self.clone_url, "git").startswith(
                self.endpoint.rstrip("/") + "/"
            )
        ):
            raise ValueError("managed_clone_url")
        if self.seed_commit is not None and self.provisioning != "existing":
            raise ValueError("unexpected_seed_commit")
        if self.reference_endpoint:
            _origin(self.reference_endpoint, "git")
            ref, repo = urlsplit(self.reference_endpoint), urlsplit(self.endpoint)
            if (
                ref.scheme != repo.scheme
                or not ref.path.strip("/")
                or ref.path.rstrip("/").removesuffix(".git").casefold()
                == repo.path.rstrip("/").removesuffix(".git").casefold()
            ):
                raise ValueError("reference_repository_conflict")
        if self.relay_upstream:
            self.chat_relay()
        if self.gateway_admin_ref and PurePosixPath(
            _absolute(self.gateway_admin_ref)
        ).parent != SECRETS_ROOT:
            raise ValueError("invalid gateway admin reference")
        if self.provisioning == "existing" and (
            self.admin_endpoint or self.gateway_admin_endpoint or self.gateway_admin_ref
        ):
            raise ValueError("unexpected management endpoint")
        if self.upstream_url:
            upstream = urlsplit(self.upstream_url)
            _origin(upstream._replace(path="").geturl())
        if self.admin_endpoint:
            _origin(self.admin_endpoint, "postgresql" if self.database else "observer")
        if self.mode == "provision":
            if (
                self.owner != "run"
                or self.admin_endpoint is not None
                or self.native_id is not None
            ):
                raise ValueError("invalid_provision_owner")
        elif not self.native_id or self.owner == "run":
            raise ValueError("missing_external_reference")
        if self.credential_ref is not None and PurePosixPath(
            _absolute(self.credential_ref)
        ).parent != SECRETS_ROOT:
            raise ValueError("invalid_credential_ref")
        return self

    def client_url(self, protocol: Literal["jmap", "observer"]) -> str:
        """Return the selected discovery URL or model API base for worker access.

        Parameters
        ----------
        protocol
            Bundled service path to append to a local listener. An attached
            provider declares the complete consumer URL.

        Returns
        -------
        str
            Effective worker URL for the requested protocol.
        """
        if self.mode == "attach":
            return self.endpoint
        suffix = "/.well-known/jmap" if protocol == "jmap" else "/v1"
        return self.endpoint.rstrip("/") + suffix

    def chat_relay(self) -> dict[str, str] | None:
        """Return the exact listener and private CCCC upstream, if requested.

        Returns
        -------
        dict of str to str or None
            Relay route descriptor when ``relay_upstream`` is set, else ``None``.
        """
        if not self.relay_upstream:
            return None
        target = urlsplit(self.relay_upstream)
        client = urlsplit(_origin(self.endpoint, "cccc"))
        if (
            client.scheme != "http"
            or not client.port
            or not client.hostname
            or client.path != target.path
            or client.query
            or client.fragment
        ):
            raise ValueError("invalid CCCC relay route")
        ServiceProvider(
            kind="cccc",
            endpoint=self.relay_upstream,
            trust_ref=self.trust_ref,
            relay=Relay(listen=client.hostname, port=client.port),
        )
        return {
            "endpoint": self.endpoint,
            "upstream": self.relay_upstream,
            **({"trust_ref": self.trust_ref} if self.trust_ref else {}),
        }


class PeerDescriptor(_Contract):
    """Public peer discovery metadata exposed to autonomous teammates.

    Attributes
    ----------
    agent_id
        Logical peer agent identifier.
    persona_name
        Optional persona display name.
    persona_summary
        Concise public summary of the peer's persona and expertise.
    role
        Optional logical role within the peer's team.
    team
        Optional logical team identifier.
    skills
        Public areas of expertise.
    communication_norms
        Preferred collaboration and communication habits.
    channels
        Reachable transports or cross-team channels shared with this peer.
    shared_groups
        Shared CCCC group namespaces reachable with this peer.
    mail_address
        Reachable email address when mail transport is shared.
    same_team
        Whether both agents belong to the same declared team, or ``None`` if
        team metadata is absent.
    """

    agent_id: Identifier
    persona_name: str | None = None
    persona_summary: str | None = None
    role: Identifier | None = None
    team: Identifier | None = None
    skills: list[str] = Field(default_factory=list)
    communication_norms: list[str] = Field(default_factory=list)
    channels: list[str] = Field(default_factory=list)
    shared_groups: list[Identifier] = Field(default_factory=list)
    mail_address: str | None = None
    same_team: bool | None = None


class Agent(_Contract):
    """Logical member identity independent of a native process generation."""

    agent_id: Identifier
    git_account: Identifier | None = None
    mail_address: str | None = None
    observer: bool = False
    worker_dir: str
    branch: str | None = None
    peers: list[Identifier] | None = None
    mail: Literal["disabled", "filesystem", "stalwart"] = "disabled"
    chat_group: Identifier | None = None
    offline_address: str | None = None
    persona_name: str | None = None
    persona_summary: str | None = None
    role: Identifier | None = None
    team: Identifier | None = None
    skills: list[str] = Field(default_factory=list)
    communication_norms: list[str] = Field(default_factory=list)
    allowed_cross_team_channels: list[Identifier] = Field(default_factory=list)
    extensions: dict[str, Any] = Field(default_factory=dict)

    _directory = field_validator("worker_dir")(_absolute)

    @property
    def ref(self) -> str:
        """Return the selected branch name."""
        return self.branch or f"agents/{self.agent_id}"

    @property
    def test_ref(self) -> str:
        """Return the account's isolated test branch."""
        if self.agent_id == TEST_ACCOUNT:
            return REFERENCE_BRANCH
        return f"{TEST_BRANCH_PREFIX}/participants/{self.agent_id}"

    @field_validator("branch")
    @classmethod
    def _branch(cls, value: str | None) -> str | None:
        if value is not None and (
            value == "HEAD"
            or ".." in value
            or len(value) > 200
            or any(
                not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", s)
                or s.endswith((".", ".lock"))
                for s in value.split("/")
            )
        ):
            raise ValueError("invalid_branch")
        return value

    @field_validator("allowed_cross_team_channels")
    @classmethod
    def _unique_cross_team_channels(cls, value: list[Identifier]) -> list[Identifier]:
        if len(set(value)) != len(value):
            raise ValueError("duplicate_cross_team_channel")
        return value


class Seed(_Contract):
    """Read-only Git bundle and immutable seed reference."""

    path: str
    commit: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
    sha256: Digest

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        if not PurePosixPath(_absolute(value)).is_relative_to(CONFIG_ROOT):
            raise ValueError("invalid_seed_path")
        return value


class OperatorRoute(_Contract):
    """One logical member and provider namespace selected for announcements."""

    agent_id: Identifier
    channel: Literal["cccc", "stalwart", "filesystem"]
    namespace: str = Field(min_length=1)


class Request(_Contract):
    """Resolved support run supplied by the host."""

    schema_version: Literal[2]
    fleet_id: Identifier
    run_id: Identifier
    revision: Digest
    registration_id: Identifier
    operator_mail_address: str | None = None
    services: dict[Identifier, Service]
    agents: list[Agent] = Field(default_factory=list)
    operator_route_version: Literal[1] = 1
    operator_replies: bool = False
    offline_namespace: Identifier | None = None
    seed: Seed | None = None
    mail_domain: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$")] = (
        "fleet.test"
    )
    extensions: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _revision(cls, data: object) -> object:
        if isinstance(data, dict):
            if (
                type(data.get("schema_version")) is not int
                or data["schema_version"] != 2
            ):
                raise ValueError("schema_version")
            if data.get("revision") != revision_for(data):
                raise ValueError("revision")
        return data

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        registry = get_registry()
        ports = support_ports(registry)
        client_ports = support_client_ports(registry)
        services = self.services
        if "git" in services and "forgejo" in services:
            raise ValueError("duplicate_git_service")
        pending = set(services)
        for name, provider in services.items():
            plugin = resolve_service_plugin(name, provider.kind, registry=registry)
            if name not in {"git", "forgejo"} and any(
                value is not None
                for value in (
                    provider.clone_url,
                    provider.seed_commit,
                    provider.reference_endpoint,
                )
            ):
                raise ValueError("unexpected_git_binding")
            if provider.provisioning == "existing" and not provider.credential_ref:
                raise ValueError("missing_existing_grants")
            if provider.anonymous_read and (
                name not in {"git", "forgejo"} or provider.provisioning != "existing"
            ):
                raise ValueError("invalid anonymous Git grant")
            if provider.socket_dir and not (
                name == "postgres"
                or (plugin is not None and plugin.spec.allows_socket_dir)
            ):
                raise ValueError("invalid socket service")
            if provider.relay_upstream and not (
                name == "cccc" or (plugin is not None and plugin.spec.supports_relay)
            ):
                raise ValueError("invalid relay service")
            if not provider.socket_dir:
                endpoint_kind = (
                    plugin.kind
                    if plugin is not None
                    else {
                        "git": "git",
                        "forgejo": "git",
                        "postgres": "postgresql",
                        "cccc": "cccc",
                        "stalwart": "jmap",
                    }.get(name, "observer")
                )
                _origin(provider.endpoint, endpoint_kind)
            if name in {"search", "mcp", "websearch"}:
                raise ValueError("websearch_belongs_to_run_manager")
            if (
                provider.mode == "provision"
                and name == "observer"
                and not provider.credential_ref
            ):
                raise ValueError("missing_upstream_credential")
            if (
                provider.mode == "provision"
                and name not in ports
                and not (
                    plugin is not None and plugin.spec.support_service_name == name
                )
            ):
                raise ValueError("unknown_provider")
            if (
                name == "cccc"
                and provider.mode == "attach"
                and not provider.relay_upstream
                and urlsplit(provider.endpoint).scheme != "https"
            ):
                raise ValueError("cccc_requires_https")
            if name == "cccc":
                if bool(provider.service_id) != bool(provider.service_public_key) or (
                    not provider.installation_id
                    and provider.mode == "attach"
                    and not (provider.service_id and provider.service_public_key)
                ):
                    raise ValueError("missing CCCC gateway pin")
                if provider.mode == "attach" and provider.provisioning == "managed":
                    if not (
                        provider.admin_endpoint
                        and provider.admin_endpoint.startswith("https://")
                        and provider.credential_ref
                        and provider.gateway_admin_endpoint
                        and provider.gateway_admin_ref
                        and provider.gateway_admin_ref != provider.credential_ref
                    ):
                        raise ValueError("missing separate CCCC management authority")
                elif provider.gateway_admin_endpoint or provider.gateway_admin_ref:
                    raise ValueError("unexpected CCCC gateway administration")
            elif any(
                (
                    provider.service_id,
                    provider.service_public_key,
                    provider.gateway_admin_endpoint,
                    provider.gateway_admin_ref,
                )
            ):
                raise ValueError("unexpected CCCC settings")
            if name not in BUILTIN_SUPPORT_SERVICES and plugin is not None:
                plugin.validate_provider_config(
                    {
                        "kind": plugin.kind,
                        "endpoint": None if provider.socket_dir else provider.endpoint,
                        "socket_dir": provider.socket_dir,
                        "trust_ref": provider.trust_ref,
                        "relay": None,
                        "extra": provider.extensions,
                    }
                )
            if provider.mode == "provision" and name in client_ports:
                expected = bundled_origin(name, registry=registry)
                if provider.installation_id:
                    from heming.support_installation import installation_alias

                    alias = installation_alias(provider.installation_id)
                    scheme = (
                        "https"
                        if (
                            name == "cccc"
                            or (plugin is not None and plugin.spec.requires_https)
                        )
                        else "http"
                    )
                    expected = f"{scheme}://{alias}:{client_ports[name]}"
                if (provider.relay_upstream or provider.endpoint) != expected:
                    raise ValueError("bundled_origin")
            if not set(provider.dependencies) <= services.keys():
                raise ValueError("disabled_prerequisite")
        while pending:
            removable = {
                name
                for name in pending
                if not pending.intersection(services[name].dependencies)
            }
            if not removable:
                raise ValueError("dependency_cycle")
            pending -= removable
        members = {a.agent_id: a for a in self.agents}
        if len({k.casefold() for k in members}) != len(self.agents):
            raise ValueError("duplicate_id")
        git = services.get("git") or services.get("forgejo")
        if (
            git
            and members
            and (not git.repository or git.repository.casefold() == TEST_ACCOUNT)
        ):
            raise ValueError("conflicting_repository")
        chat = services.get("cccc")
        if chat:
            assigned_groups = {a.chat_group for a in self.agents if a.chat_group}
            cross_groups = {
                ch
                for a in self.agents
                for ch in a.allowed_cross_team_channels
                if ch in chat.groups
            }
            if (
                len(set(chat.groups.values())) != len(chat.groups)
                or not assigned_groups <= set(chat.groups)
                or (assigned_groups | cross_groups) != set(chat.groups)
            ):
                raise ValueError("chat_group_selection")
        accounts: set[str] = set()
        branches: set[str] = set()
        if git:
            if git.clone_url is not None and not git.clone_url.endswith(
                f"/{self.registration_id}-{git.repository}.git"
            ):
                raise ValueError("managed_clone_identity")
            if git.seed_commit and self.seed and git.seed_commit != self.seed.commit:
                raise ValueError("conflicting_git_seed")
            if git.default_branch not in git.protected_branches:
                raise ValueError("unprotected_default_branch")
            for ref in git.protected_branches:
                Agent._branch(ref)
                if ref.split("/")[0].lower() == TEST_BRANCH_PREFIX or any(
                    ref == other
                    or ref.startswith(other + "/")
                    or other.startswith(ref + "/")
                    for other in branches
                ):
                    raise ValueError("conflicting_protected_branch")
                branches.add(ref)
            if git.reference_endpoint and git.provisioning != "existing":
                raise ValueError("reference_endpoint")
        dirs: list[PurePosixPath] = []
        addresses: set[str] = set()
        if any(a.mail == "stalwart" for a in self.agents):
            if not self.operator_mail_address:
                raise ValueError("missing_operator_mail_address")
            addresses.add(self._address(self.operator_mail_address))
        elif self.operator_mail_address:
            raise ValueError("unexpected_operator_mail_address")
        for agent in self.agents:
            if agent.agent_id.casefold() == TEST_ACCOUNT:
                raise ValueError("reserved_test_scope")
            if agent.agent_id.casefold() == OPERATOR:
                raise ValueError("reserved_operator")
            if agent.chat_group and not chat:
                raise ValueError("missing_cccc")
            if agent.observer and "observer" not in services:
                raise ValueError("missing_observer")
            if agent.offline_address and agent.mail != "filesystem":
                raise ValueError("unselected_offline_address")
            if agent.mail_address and agent.mail != "stalwart":
                raise ValueError("unselected_mail_address")
            if agent.mail == "filesystem":
                address = (
                    agent.offline_address or f"{agent.agent_id}@{self.mail_domain}"
                ).casefold()
                if not re.fullmatch(r"[^@\s]+@[^@\s]+", address):
                    raise ValueError("invalid_offline_address")
            elif agent.mail == "stalwart":
                if "stalwart" not in services or not agent.mail_address:
                    raise ValueError("missing_stalwart")
                address = self._address(agent.mail_address)
            if agent.mail != "disabled":
                if address in addresses or address.partition("@")[0] in {
                    OPERATOR,
                    "houmao-operator",
                }:
                    raise ValueError("reserved_or_duplicate_address")
                addresses.add(address)
            if git:
                if not agent.git_account or not agent.branch:
                    raise ValueError("missing_git_assignment")
                if agent.git_account.casefold() in accounts | {OPERATOR, TEST_ACCOUNT}:
                    raise ValueError("duplicate_git_account")
                accounts.add(agent.git_account.casefold())
                if agent.ref.split("/")[0].lower() == TEST_BRANCH_PREFIX:
                    raise ValueError("reserved_test_scope")
                if any(
                    ref == agent.ref
                    or ref.startswith(agent.ref + "/")
                    or agent.ref.startswith(ref + "/")
                    for ref in branches
                ):
                    raise ValueError("duplicate_branch")
                branches.add(agent.ref)
            directory = PurePosixPath(agent.worker_dir)
            if any(
                p.is_relative_to(directory) or directory.is_relative_to(p) for p in dirs
            ):
                raise ValueError("worker_dir_overlap")
            dirs.append(directory)
            peers = agent.peers or []
            if len(set(peers)) != len(peers) or any(
                peer == agent.agent_id or peer not in members for peer in peers
            ):
                raise ValueError("invalid_peer")
        if (
            any(
                services[name].provisioning == "managed"
                for name in ("git", "forgejo")
                if name in services
            )
            and members
            and not self.seed
        ):
            raise ValueError("missing_seed")
        return self

    def _address(self, value: str) -> str:
        local, _, domain = value.partition("@")
        if domain != self.mail_domain or not re.fullmatch(r"[A-Za-z0-9_.+-]+", local):
            raise ValueError("invalid_mail_address")
        return value.casefold()

    def bound_clone(self, *, reference: bool = False) -> str | None:
        """Resolve a selected Git consumer route before native provisioning.

        Parameters
        ----------
        reference
            Select the private reference repository beside the participant repository.

        Returns
        -------
        str or None
            Exact bound route or ``None`` when Forgejo must derive the URL.
        """
        spec = self.services.get("git") or self.services.get("forgejo")
        if not spec:
            return None
        if spec.provisioning == "existing":
            return spec.reference_endpoint if reference else spec.endpoint
        if reference and spec.clone_url:
            base, _, _ = spec.clone_url.rpartition("/")
            return f"{base}/{self.registration_id}-{TEST_ACCOUNT}.git"
        return spec.clone_url

    def chat_enabled(self, agent: Agent) -> bool:
        """Return whether the worker has an explicitly selected CCCC group."""
        return "cccc" in self.services and agent.chat_group is not None

    def _agent_chat_groups(self, agent: Agent) -> tuple[str, ...]:
        groups: list[str] = []
        if agent.chat_group is not None:
            groups.append(agent.chat_group)
        chat = self.services.get("cccc")
        if chat is not None:
            for ch in agent.allowed_cross_team_channels:
                if ch in chat.groups and ch not in groups:
                    groups.append(ch)
        return tuple(groups)

    def _shared_channels(
        self, agent: Agent, other: Agent
    ) -> tuple[list[str], list[str]]:
        """Return ``(channels, shared_cccc_groups)`` linking ``agent`` and ``other``."""
        channels: list[str] = []
        a_groups = self._agent_chat_groups(agent)
        b_groups = set(self._agent_chat_groups(other))
        shared_groups = [g for g in a_groups if g in b_groups]
        cross_cccc = (
            agent.chat_group is not None
            and other.chat_group is not None
            and "cccc" in agent.allowed_cross_team_channels
            and "cccc" in other.allowed_cross_team_channels
        )
        if shared_groups or cross_cccc:
            channels.append("cccc")
        if agent.mail != "disabled" and other.mail == agent.mail:
            channels.append(agent.mail)
        other_cross = set(other.allowed_cross_team_channels)
        for ch in agent.allowed_cross_team_channels:
            if ch in other_cross and ch not in _TRANSPORT_CHANNELS and ch not in channels:
                channels.append(ch)
        return channels, shared_groups

    @property
    def operator_routes(self) -> list[OperatorRoute]:
        """Derive routes from revision-bound fields without adding worker peers."""
        routes: list[OperatorRoute] = []
        for agent in self.agents:
            if agent.chat_group:
                routes.append(
                    OperatorRoute(
                        agent_id=agent.agent_id,
                        channel="cccc",
                        namespace=agent.chat_group,
                    )
                )
            if agent.mail != "disabled":
                namespace = (
                    self.mail_domain
                    if agent.mail == "stalwart"
                    else (self.offline_namespace or self.run_id)
                )
                routes.append(
                    OperatorRoute(
                        agent_id=agent.agent_id, channel=agent.mail, namespace=namespace
                    )
                )
        return routes

    def peers_for(self, agent: Agent, channel: str | None = None) -> list[str]:
        """Resolve permitted recipients using shared service grants and cross-team channels.

        Parameters
        ----------
        agent
            Logical member of this registration.
        channel
            One transport, named cross-team channel, or ``None`` for the union
            of all reachable contacts.

        Returns
        -------
        list of str
            Distinct eligible recipients in request order.
        """
        result: list[str] = []
        for other in self.agents:
            if other.agent_id == agent.agent_id:
                continue
            if agent.peers is not None and other.agent_id not in agent.peers:
                continue
            channels, shared_groups = self._shared_channels(agent, other)
            if not channels:
                continue
            if channel is None:
                result.append(other.agent_id)
            elif channel == "mail":
                if agent.mail != "disabled" and agent.mail in channels:
                    result.append(other.agent_id)
            elif channel in channels or channel in shared_groups:
                result.append(other.agent_id)
        return result

    def peer_directory_for(
        self,
        agent: Agent,
        channel: str | None = None,
        *,
        exclude: Collection[str] = (),
    ) -> list[PeerDescriptor]:
        """Build rich peer discovery cards for every reachable teammate.

        Parameters
        ----------
        agent
            Requesting member of this registration.
        channel
            Optional transport or named cross-team channel filter.
        exclude
            Agent IDs to exclude (for example, withdrawn members).

        Returns
        -------
        list of PeerDescriptor
            Ordered peer discovery entries including persona, role, team, and
            shared communication channel metadata.
        """
        excluded = set(exclude)
        by_id = {member.agent_id: member for member in self.agents}
        cards: list[PeerDescriptor] = []
        for peer_id in self.peers_for(agent, channel):
            if peer_id in excluded:
                continue
            other = by_id[peer_id]
            channels, shared_groups = self._shared_channels(agent, other)
            shares_mail = agent.mail != "disabled" and other.mail == agent.mail
            mail_addr: str | None = None
            if shares_mail:
                mail_addr = (
                    other.mail_address
                    if other.mail == "stalwart"
                    else (other.offline_address or f"{other.agent_id}@{self.mail_domain}")
                )
            same_team: bool | None = (
                agent.team == other.team
                if agent.team is not None and other.team is not None
                else None
            )
            cards.append(
                PeerDescriptor(
                    agent_id=other.agent_id,
                    persona_name=other.persona_name,
                    persona_summary=other.persona_summary,
                    role=other.role,
                    team=other.team,
                    skills=list(other.skills),
                    communication_norms=list(other.communication_norms),
                    channels=channels,
                    shared_groups=shared_groups,
                    mail_address=mail_addr,
                    same_team=same_team,
                )
            )
        return cards


class Resource(_Contract):
    """Redacted observation of a linked service resource."""

    service: Identifier
    key: str
    native_id: str | None
    owner: Identifier
    endpoint: str | None
    parent: str | None = None
    credential_ref: str | None = None
    state: Literal["ready", "missing", "pending", "retired", "failed"] = "ready"

    @model_validator(mode="after")
    def _check_endpoint(self) -> Self:
        plugin = resolve_service_plugin(self.service)
        allows_socket = self.service == "postgres" or (
            plugin is not None and plugin.spec.allows_socket_dir
        )
        if allows_socket and self.endpoint is None:
            return self
        if self.endpoint is None:
            raise ValueError("missing_endpoint")
        if allows_socket and self.endpoint.startswith("/"):
            _absolute(self.endpoint)
        else:
            kind = (
                plugin.kind
                if plugin is not None
                else {
                    "git": "git",
                    "forgejo": "git",
                    "postgres": "postgresql",
                    "cccc": "cccc",
                    "stalwart": "jmap",
                }.get(self.service, "observer")
            )
            _origin(self.endpoint, kind)
        return self


class Failure(_Contract):
    """Stable error code and safe retry instructions."""

    code: Identifier
    service: Identifier | None
    step: str
    retryable: bool
    action: str
    job_id: Identifier | None = None
    owner: Identifier | None = None


class ExportFile(_Contract):
    """Digest and worker-visible location of one member input."""

    agent_id: Identifier
    path: str
    target: str
    sha256: Digest

    _absolute_target = field_validator("target")(_absolute)

    @model_validator(mode="after")
    def _safe_path(self) -> Self:
        name = PurePosixPath(self.path).name
        if (
            not re.fullmatch(r"[a-z][a-z0-9.-]*", name)
            or self.path != f"agents/{self.agent_id}/{name}"
            or not self.target.endswith(f"/.heming/{name}")
        ):
            raise ValueError("invalid_export_path")
        return self


class ExportIndex(_Contract):
    """Non-secret index of exactly one verified selection."""

    schema_version: Literal[2] = 2
    registration_id: Identifier
    fleet_id: Identifier
    run_id: Identifier
    revision: Digest
    scope: str
    agents: list[Identifier]
    files: list[ExportFile]

    @model_validator(mode="after")
    def _coverage(self) -> Self:
        if (
            len(set(self.agents)) != len(self.agents)
            or set(self.agents) != {f.agent_id for f in self.files}
            or len({f.path for f in self.files}) != len(self.files)
            or len({f.target for f in self.files}) != len(self.files)
        ):
            raise ValueError("invalid_export_coverage")
        return self


class ExportRef(_Contract):
    """Reference relative to the selected run's exports directory."""

    path: Annotated[str, Field(pattern=r"^[a-f0-9]{64}(-[a-f0-9]{16})?/index\.json$")]
    sha256: Digest


class Receipt(_Contract):
    """One JSON reply for each invocation, including validation failures."""

    schema_version: Literal[2] = 2
    registration_id: Identifier | None = None
    fleet_id: Identifier | None = None
    run_id: Identifier | None = None
    revision: Digest | None = None
    scope: str = "run"
    outcome: Outcome = "ok"
    agents: list[Identifier] = Field(default_factory=list)
    resources: list[Resource] = Field(default_factory=list)
    pending: list[str] = Field(default_factory=list)
    errors: list[Failure] = Field(default_factory=list)
    export: ExportRef | None = None
    prior_exports: list[str] = Field(default_factory=list)
