"""Service provider plugin SPI (``heming.providers``) and built-in providers."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Protocol, runtime_checkable
from urllib.parse import unquote, urlsplit

_LABEL = re.compile(r"[a-zA-Z0-9](?:[A-Za-z0-9-]{0,61}[a-zA-Z0-9])?")


def _host_valid(host: str) -> bool:
    if not host or len(host) > 253 or "%" in host:
        return False
    if ":" in host or re.fullmatch(r"[.0-9]+", host):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return False
        return True
    return all(_LABEL.fullmatch(part) for part in host.rstrip(".").split("."))


def validate_basic_endpoint(
    url: str,
    allowed_schemes: Collection[str],
    *,
    require_canonical_authority: bool = False,
    require_explicit_port: bool = False,
    forbid_path: bool = False,
    allow_ssh_username: bool = False,
) -> str:
    """Validate a credential-free service endpoint without resolving the host.

    Parameters
    ----------
    url
        Exact consumer URL to validate.
    allowed_schemes
        Permitted lowercase URL schemes.
    require_canonical_authority
        When ``True``, require lowercase scheme/host, canonical port formatting,
        no percent escapes in path, and no trailing slash.
    require_explicit_port
        When ``True``, require an explicit TCP port number.
    forbid_path
        When ``True``, reject any non-empty URL path.
    allow_ssh_username
        When ``True``, allow a safe ``ssh`` username without password.

    Returns
    -------
    str
        The validated URL unchanged.

    Raises
    ------
    ValueError
        If the URL violates scheme, authority, credential, or path constraints.
    """
    try:
        parts = urlsplit(url)
        port = parts.port
        host = parts.hostname or ""
    except ValueError:
        raise ValueError("endpoint has an invalid host or port") from None
    if (
        parts.scheme not in allowed_schemes
        or not _host_valid(host)
        or parts.netloc.endswith(":")
        or port == 0
        or parts.password is not None
        or (
            parts.username is not None
            and (
                not allow_ssh_username
                or parts.scheme != "ssh"
                or not re.fullmatch(r"[A-Za-z0-9_.-]+", parts.username)
            )
        )
        or re.search(r"[\\?#\s\x00-\x1f\x7f]", url)
    ):
        raise ValueError(
            "endpoint needs a valid protocol, host and port without credentials or query"
        )
    path = parts.path
    if (
        re.search(r"%(?![A-Fa-f0-9]{2})|%(?:2[fF]|5[cC]|25)", path)
        or "//" in path
        or re.search(r"[\\\x00-\x1f\x7f]", unquote(path))
        or any(part in (".", "..") for part in unquote(path).split("/"))
    ):
        raise ValueError("endpoint contains an unsafe base path")
    if require_canonical_authority:
        authority = f"[{host}]" if ":" in host else host
        if port is not None:
            authority += f":{port}"
        if "%" in path or url != f"{parts.scheme}://{authority}{path.rstrip('/')}":
            raise ValueError(
                "endpoint requires lowercase scheme and host, a canonical port "
                "and a path without percent escapes or a trailing slash"
            )
    if require_explicit_port and port is None:
        raise ValueError("endpoint requires an explicit port")
    if forbid_path and path:
        raise ValueError("endpoint must omit a URL path")
    return url


@dataclass(frozen=True)
class ServiceKindSpec:
    """Static protocol and support-container metadata for one service kind.

    Attributes
    ----------
    kind
        Unique protocol kind identifier (for example ``"git"`` or ``"cccc"``).
    service_names
        Canonical logical service names that map to this kind.
    allowed_schemes
        URL schemes accepted for network endpoints of this kind.
    allows_socket_dir
        Whether providers of this kind may declare ``socket_dir`` instead of
        a network URL.
    requires_https
        Whether direct endpoints require ``https``.
    supports_relay
        Whether providers of this kind may declare a local loopback relay.
    supports_repository
        Whether assignments may set ``repository`` or ``anonymous_read``.
    supports_groups
        Whether assignments may map named native ``groups``.
    supports_database
        Whether assignments set ``database`` and ``credential_ref``.
    support_service_name
        Optional service name inside a bundled support installation.
    internal_port
        Optional internal listen port inside a bundled support installation.
    client_port
        Optional worker-facing proxy port for a bundled support installation.
    configured
        Whether this service requires a live configuration activation step.
    requires_postgres
        Whether provisioned mode depends on the bundled PostgreSQL instance.
    worker_route_names
        Proxy route names exposed to workers when provisioned locally.
    """

    kind: str
    service_names: tuple[str, ...] = ()
    allowed_schemes: frozenset[str] = frozenset({"http", "https"})
    allows_socket_dir: bool = False
    requires_https: bool = False
    supports_relay: bool = False
    supports_repository: bool = False
    supports_groups: bool = False
    supports_database: bool = False
    support_service_name: str | None = None
    internal_port: int | None = None
    client_port: int | None = None
    configured: bool = False
    requires_postgres: bool = False
    worker_route_names: tuple[str, ...] = ()


@runtime_checkable
class ServiceProviderPlugin(Protocol):
    """SPI for service kind validation and provider lifecycle operations."""

    @property
    def kind(self) -> str:
        """Return the unique service protocol kind identifier."""
        ...

    @property
    def spec(self) -> ServiceKindSpec:
        """Return static schema and support metadata for this service kind."""
        ...

    def validate_endpoint(self, url: str) -> str:
        """Validate and return a canonical credential-free endpoint URL."""
        ...

    def validate_provider_config(self, provider: Mapping[str, Any]) -> None:
        """Validate a ``ServiceProvider`` declaration against this kind's rules."""
        ...

    def validate_assignment(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        provider: Mapping[str, Any],
    ) -> None:
        """Validate a ``ServiceAssignment`` targeting a provider of this kind."""
        ...

    def validate_consumer_view(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        view: Mapping[str, Any],
        *,
        effective_endpoint: str | None,
    ) -> None:
        """Validate a derived consumer view in ``run-service/config.yaml``."""
        ...

    def preflight(self, session: Any, agents: Sequence[Any]) -> None:
        """Verify access preconditions before mutating provider state."""
        ...

    def reconcile(
        self,
        session: Any,
        agents: Sequence[Any],
        files: MutableMapping[str, dict[str, Any]],
    ) -> None:
        """Reconcile managed or existing resources for the selected agents."""
        ...

    def verify(
        self,
        session: Any,
        agents: Sequence[Any],
        files: Mapping[str, dict[str, Any]],
    ) -> None:
        """Verify live readiness without mutating external provider state."""
        ...

    def export(
        self,
        session: Any,
        agents: Sequence[Any],
        files: MutableMapping[str, dict[str, Any]],
    ) -> dict[str, Any]:
        """Produce optional non-secret export metadata for the provider."""
        ...

    def retire(self, session: Any, agent: Any | None = None) -> None:
        """Revoke credentials or grants for one agent or the whole run."""
        ...


class BaseServiceProviderPlugin:
    """Convenience base class implementing ``ServiceProviderPlugin`` defaults.

    Parameters
    ----------
    spec
        Static metadata describing this service kind.
    """

    def __init__(self, spec: ServiceKindSpec) -> None:
        self._spec = spec

    @property
    def kind(self) -> str:
        """Return the unique service protocol kind identifier."""
        return self._spec.kind

    @property
    def spec(self) -> ServiceKindSpec:
        """Return static schema and support metadata for this service kind."""
        return self._spec

    def validate_endpoint(self, url: str) -> str:
        """Validate a credential-free endpoint URL using ``spec`` rules."""
        return validate_basic_endpoint(
            url,
            self._spec.allowed_schemes,
            require_canonical_authority=self._spec.supports_relay,
            allow_ssh_username="ssh" in self._spec.allowed_schemes,
        )

    def validate_provider_config(self, provider: Mapping[str, Any]) -> None:
        """Validate generic endpoint, socket_dir, trust_ref, and relay fields."""
        socket_dir = provider.get("socket_dir")
        endpoint = provider.get("endpoint")
        trust_ref = provider.get("trust_ref")
        relay = provider.get("relay")

        if socket_dir is not None:
            if not self._spec.allows_socket_dir:
                raise ValueError(f"socket_dir is not supported for {self.kind}")
            path = PurePosixPath(socket_dir)
            if (
                endpoint is not None
                or trust_ref is not None
                or relay is not None
                or not path.is_absolute()
                or path.anchor != "/"
                or len(path.parts) < 2
                or ".." in path.parts
                or str(path) != socket_dir
                or "\x00" in socket_dir
            ):
                raise ValueError(
                    f"socket_dir must be an exclusive absolute {self.kind} socket directory"
                )
            return

        if endpoint is None:
            raise ValueError("missing service endpoint")
        try:
            parts = urlsplit(self.validate_endpoint(str(endpoint)))
        except ValueError as exc:
            raise ValueError(f"endpoint for {self.kind} is invalid ({exc})") from None

        if parts.scheme == "ssh" and not trust_ref:
            raise ValueError("SSH requires trust_ref for host verification")
        if relay is not None:
            if not self._spec.supports_relay or parts.scheme != "https":
                raise ValueError(
                    f"relay requires a verified {self.kind} HTTPS upstream"
                )
            listen = relay["listen"] if isinstance(relay, Mapping) else relay.listen
            port = relay["port"] if isinstance(relay, Mapping) else relay.port
            if parts.hostname in (listen, "localhost") and (parts.port or 443) == port:
                raise ValueError("invalid relay upstream")
        elif self._spec.requires_https and parts.scheme != "https":
            raise ValueError(f"direct {self.kind} requires HTTPS")

    def validate_assignment(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        provider: Mapping[str, Any],
    ) -> None:
        """Validate generic assignment options against ``spec`` capabilities."""
        del provider
        field = f"services.{service_name}"
        if not self._spec.supports_repository and (
            assignment.get("repository") is not None or assignment.get("anonymous_read")
        ):
            raise ValueError(f"{field} cannot set repository options")
        groups = assignment.get("groups") or {}
        if not self._spec.supports_groups and groups:
            raise ValueError(f"{field}.groups is not supported for {self.kind}")
        if not self._spec.supports_database and (
            assignment.get("database") or assignment.get("credential_ref")
        ):
            raise ValueError(f"{field} cannot set database options")
        if (
            assignment.get("provisioning") == "existing"
            and not self._spec.supports_database
            and not assignment.get("grants_ref")
        ):
            raise ValueError(f"{field}.grants_ref is required")

    def validate_consumer_view(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        view: Mapping[str, Any],
        *,
        effective_endpoint: str | None,
    ) -> None:
        """Validate a derived consumer view (no-op by default)."""
        del service_name, assignment, view, effective_endpoint

    def preflight(self, session: Any, agents: Sequence[Any]) -> None:
        """Verify access preconditions (no-op by default)."""
        del session, agents

    def reconcile(
        self,
        session: Any,
        agents: Sequence[Any],
        files: MutableMapping[str, dict[str, Any]],
    ) -> None:
        """Reconcile provider resources (no-op by default)."""
        del session, agents, files

    def verify(
        self,
        session: Any,
        agents: Sequence[Any],
        files: Mapping[str, dict[str, Any]],
    ) -> None:
        """Verify live provider readiness (no-op by default)."""
        del session, agents, files

    def export(
        self,
        session: Any,
        agents: Sequence[Any],
        files: MutableMapping[str, dict[str, Any]],
    ) -> dict[str, Any]:
        """Produce provider export metadata (empty dict by default)."""
        del session, agents, files
        return {}

    def retire(self, session: Any, agent: Any | None = None) -> None:
        """Revoke provider access (no-op by default)."""
        del session, agent


class GitProviderPlugin(BaseServiceProviderPlugin):
    """Built-in Git service provider plugin (``kind = "git"``)."""

    def __init__(self) -> None:
        super().__init__(
            ServiceKindSpec(
                kind="git",
                service_names=("git", "forgejo"),
                allowed_schemes=frozenset({"http", "https", "ssh"}),
                supports_repository=True,
                support_service_name="forgejo",
                internal_port=13000,
                client_port=3000,
                requires_postgres=True,
                worker_route_names=("forgejo",),
            )
        )

    def validate_assignment(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        provider: Mapping[str, Any],
    ) -> None:
        """Validate Git assignment options and existing repository URL paths."""
        super().validate_assignment(service_name, assignment, provider)
        if assignment.get("provisioning") == "existing":
            path = urlsplit(str(provider.get("endpoint") or "")).path
            if not path.strip("/"):
                raise ValueError(
                    f"services.{service_name}.provider requires a complete repository URL"
                )

    def validate_consumer_view(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        view: Mapping[str, Any],
        *,
        effective_endpoint: str | None,
    ) -> None:
        """Ensure ``git.url`` aligns with the selected Git provider endpoint."""
        del service_name
        if effective_endpoint is None:
            return
        clone = view.get("url")
        if assignment.get("provisioning") == "existing":
            if clone != effective_endpoint:
                raise ValueError("git.url disagrees with services.git")
        elif clone is not None and (
            not isinstance(clone, str)
            or not self.validate_endpoint(clone).startswith(
                effective_endpoint.rstrip("/") + "/"
            )
        ):
            raise ValueError("git.url must belong to the selected Git base")


class CcccProviderPlugin(BaseServiceProviderPlugin):
    """Built-in CCCC chat service provider plugin (``kind = "cccc"``)."""

    def __init__(self) -> None:
        super().__init__(
            ServiceKindSpec(
                kind="cccc",
                service_names=("chat", "cccc"),
                allowed_schemes=frozenset({"http", "https"}),
                requires_https=True,
                supports_relay=True,
                supports_groups=True,
                support_service_name="cccc",
                internal_port=18849,
                client_port=8849,
                worker_route_names=("cccc",),
            )
        )

    def validate_endpoint(self, url: str) -> str:
        """Require canonical scheme, host, port, and slash-free path for CCCC."""
        return validate_basic_endpoint(
            url,
            self._spec.allowed_schemes,
            require_canonical_authority=True,
        )

    def validate_assignment(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        provider: Mapping[str, Any],
    ) -> None:
        """Validate CCCC group bindings and provisioning grant constraints."""
        super().validate_assignment(service_name, assignment, provider)
        field = f"services.{service_name}"
        if assignment.get("provisioning") == "managed" and assignment.get("grants_ref"):
            raise ValueError(f"{field}.grants_ref requires existing access")
        groups = assignment.get("groups") or {}
        if assignment.get("provisioning") == "existing" and not groups:
            raise ValueError(f"{field}.groups must identify existing groups")
        native_ids = [
            g["native_id"] if isinstance(g, Mapping) else g.native_id
            for g in groups.values()
        ]
        if len(set(native_ids)) != len(native_ids):
            raise ValueError(f"{field}.groups has duplicate native IDs")

    def validate_consumer_view(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        view: Mapping[str, Any],
        *,
        effective_endpoint: str | None,
    ) -> None:
        """Ensure ``chat.groups`` matches pinned group names."""
        del service_name, effective_endpoint
        groups = assignment.get("groups") or {}
        if groups and set(groups) != set(view.get("groups") or {}):
            raise ValueError("chat.groups disagrees with services.chat.groups")


class JmapProviderPlugin(BaseServiceProviderPlugin):
    """Built-in JMAP email service provider plugin (``kind = "jmap"``)."""

    def __init__(self) -> None:
        super().__init__(
            ServiceKindSpec(
                kind="jmap",
                service_names=("email", "stalwart"),
                allowed_schemes=frozenset({"http", "https"}),
                support_service_name="stalwart",
                internal_port=10080,
                client_port=8080,
                requires_postgres=True,
                worker_route_names=("stalwart",),
            )
        )

    def validate_assignment(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        provider: Mapping[str, Any],
    ) -> None:
        """Validate existing JMAP discovery endpoint paths."""
        super().validate_assignment(service_name, assignment, provider)
        if assignment.get("provisioning") == "existing":
            path = urlsplit(str(provider.get("endpoint") or "")).path
            if not path.strip("/"):
                raise ValueError(
                    f"services.{service_name}.provider requires a complete JMAP discovery URL"
                )

    def validate_consumer_view(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        view: Mapping[str, Any],
        *,
        effective_endpoint: str | None,
    ) -> None:
        """Ensure ``email.jmap_url`` matches the selected JMAP discovery URL."""
        del service_name, assignment
        if (
            view.get("jmap_url") != effective_endpoint
            or "management_url" in view
            or "base_url" in view
        ):
            raise ValueError("email.jmap_url must be the selected discovery endpoint")


class ObserverProviderPlugin(BaseServiceProviderPlugin):
    """Built-in model observer service provider plugin (``kind = "observer"``)."""

    def __init__(self) -> None:
        super().__init__(
            ServiceKindSpec(
                kind="observer",
                service_names=("model_observer", "observer"),
                allowed_schemes=frozenset({"http", "https"}),
                support_service_name="observer",
                internal_port=18002,
                client_port=8002,
                configured=True,
                worker_route_names=("observer",),
            )
        )


class PostgresqlProviderPlugin(BaseServiceProviderPlugin):
    """Built-in PostgreSQL service provider plugin (``kind = "postgresql"``)."""

    def __init__(self) -> None:
        super().__init__(
            ServiceKindSpec(
                kind="postgresql",
                service_names=("database", "postgres", "postgresql"),
                allowed_schemes=frozenset({"postgresql"}),
                allows_socket_dir=True,
                supports_database=True,
                support_service_name="postgres",
            )
        )

    def validate_endpoint(self, url: str) -> str:
        """Require explicit port and omit database path in PostgreSQL URLs."""
        try:
            return validate_basic_endpoint(
                url,
                self._spec.allowed_schemes,
                require_explicit_port=True,
                forbid_path=True,
            )
        except ValueError:
            raise ValueError(
                "PostgreSQL endpoint requires an explicit port and separate database"
            ) from None

    def validate_assignment(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        provider: Mapping[str, Any],
    ) -> None:
        """Require ``database`` and ``credential_ref`` and reject ``grants_ref``."""
        super().validate_assignment(service_name, assignment, provider)
        field = f"services.{service_name}"
        if (
            assignment.get("grants_ref")
            or not assignment.get("database")
            or not assignment.get("credential_ref")
        ):
            raise ValueError(f"{field} needs database and credential_ref")

    def validate_consumer_view(
        self,
        service_name: str,
        assignment: Mapping[str, Any],
        view: Mapping[str, Any],
        *,
        effective_endpoint: str | None,
    ) -> None:
        """Ensure derived database views match ``database`` and ``credential_ref``."""
        del effective_endpoint
        if view.get("database") != assignment.get("database") or view.get(
            "credential_ref"
        ) != assignment.get("credential_ref"):
            raise ValueError(
                f"{service_name} database view disagrees with services.{service_name}"
            )


BUILTIN_SERVICE_PROVIDERS: tuple[ServiceProviderPlugin, ...] = (
    GitProviderPlugin(),
    CcccProviderPlugin(),
    JmapProviderPlugin(),
    ObserverProviderPlugin(),
    PostgresqlProviderPlugin(),
)
