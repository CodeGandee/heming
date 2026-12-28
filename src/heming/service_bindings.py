"""Public, versioned service routes shared by fleet authoring and deployment."""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit

import yaml  # type: ignore[import-untyped]
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from heming.plugins import PluginRegistry, get_registry
from heming.python_env import Identifier

ServiceKind = Identifier
Provisioning = Literal["managed", "existing"]

BUILTIN_SERVICE_KIND_NAMES: tuple[str, ...] = (
    "git",
    "cccc",
    "jmap",
    "observer",
    "postgresql",
)
BUILTIN_SERVICE_KINDS: Mapping[str, str] = MappingProxyType(
    {
        "git": "git",
        "chat": "cccc",
        "email": "jmap",
        "model_observer": "observer",
        "database": "postgresql",
    }
)
SERVICE_KINDS: Mapping[str, str] = BUILTIN_SERVICE_KINDS


class ServiceBindingError(ValueError):
    """Represent an offline binding diagnostic naming only public fields."""


def service_kinds(registry: PluginRegistry | None = None) -> dict[str, str]:
    """Return logical service names mapped to registered protocol kinds.

    Parameters
    ----------
    registry
        Optional plugin registry override; defaults to the global registry.

    Returns
    -------
    dict of str to str
        Mapping from logical service names (built-in plus plugin-registered)
        to their protocol kind identifiers.
    """
    active = registry or get_registry()
    merged = dict(BUILTIN_SERVICE_KINDS)
    merged.update(active.service_name_kind_map())
    return merged


def checked_endpoint(
    url: str,
    kind: str,
    *,
    registry: PluginRegistry | None = None,
) -> str:
    """Validate a credential-free service endpoint using the registered provider plugin.

    Parameters
    ----------
    url
        Exact consumer URL.
    kind
        Registered service protocol kind identifier (for example ``"git"``,
        ``"cccc"``, ``"jmap"``, ``"observer"``, ``"postgresql"``, or a plugin kind).
    registry
        Optional plugin registry override.

    Returns
    -------
    str
        Original URL, preserving any authorized path prefix and port.

    Raises
    ------
    ValueError
        If ``kind`` is unregistered or the URL violates the provider's schema.
    """
    active = registry or get_registry()
    plugin = active.get_service_provider(kind)
    if plugin is None:
        raise ValueError(f"unknown service kind: {kind!r}")
    return plugin.validate_endpoint(url)


def _gateway_admin_endpoint(url: str) -> str:
    try:
        validated = checked_endpoint(url, "cccc")
    except ValueError as exc:
        raise ServiceBindingError(str(exc)) from None
    if not validated.startswith("https://"):
        raise ServiceBindingError("gateway administration requires HTTPS")
    return url


GatewayAdminEndpoint = Annotated[str, AfterValidator(_gateway_admin_endpoint)]


class _Binding(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Relay(_Binding):
    """Explicit loopback listener for an operator-selected private CCCC route."""

    listen: str
    port: Annotated[int, Field(gt=0, le=65535)]

    @model_validator(mode="after")
    def _check_listener(self) -> Self:
        try:
            address = ipaddress.IPv4Address(self.listen)
        except ValueError:
            raise ServiceBindingError(
                "relay.listen requires an IPv4 loopback address"
            ) from None
        if not address.is_loopback:
            raise ServiceBindingError("relay.listen requires an IPv4 loopback address")
        return self


class ServiceProvider(_Binding):
    """Declare one consumer route and optional private trust reference.

    Attributes
    ----------
    kind
        Registered service protocol kind (built-in or from a ``ServiceProviderPlugin``).
    endpoint, socket_dir
        Explicit URL or an exclusive local socket directory (for kinds that
        permit socket directories, such as ``postgresql``).
    trust_ref
        Logical reference to a CA or SSH known-hosts file.
    relay
        Optional loopback listener forwarding to the selected endpoint.
    extra
        Optional plugin-specific provider attributes.
    """

    kind: ServiceKind
    endpoint: str | None = None
    socket_dir: str | None = None
    trust_ref: Identifier | None = None
    relay: Relay | None = None
    extra: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_route(self) -> Self:
        plugin = get_registry().get_service_provider(self.kind)
        if plugin is None:
            raise ServiceBindingError(f"unknown service kind: {self.kind!r}")
        try:
            plugin.validate_provider_config(self.model_dump())
        except ServiceBindingError:
            raise
        except ValueError as exc:
            raise ServiceBindingError(str(exc)) from None
        return self


class ServiceGroup(_Binding):
    """Pin an existing CCCC group to its verified native identifier."""

    native_id: Identifier


class ServiceAssignment(_Binding):
    """Select a provider and ownership of this service's resources.

    Attributes
    ----------
    grants_ref, credential_ref
        Names of protected access records, never the credentials themselves.
    extra
        Optional plugin-specific assignment attributes.
    """

    provider: Identifier
    provisioning: Provisioning
    repository: Identifier | None = None
    groups: dict[Identifier, ServiceGroup] = Field(default_factory=dict)
    database: Identifier | None = None
    grants_ref: Identifier | None = None
    credential_ref: Identifier | None = None
    anonymous_read: bool = False
    extra: dict[str, Any] = Field(default_factory=dict)


class ServiceBindings(_Binding):
    """Validate a complete versioned selection of service routes for one run."""

    schema_version: Literal[1] = 1
    service_providers: dict[Identifier, ServiceProvider]
    services: dict[Identifier, ServiceAssignment]

    @classmethod
    def from_documents(
        cls, catalog: Mapping[str, Any], config: Mapping[str, Any]
    ) -> Self:
        """Validate the selection and any derived consumer views.

        Parameters
        ----------
        catalog, config
            Public resource catalog and run-service config mappings.

        Returns
        -------
        ServiceBindings
            The checked service selection, excluding unrelated fields.
        """
        bindings = cls.model_validate(
            {
                "schema_version": config.get("service_bindings_version", 1),
                "service_providers": catalog.get("service_providers"),
                "services": config.get("services"),
            }
        )
        registry = get_registry()
        known_names = service_kinds(registry)
        extra = config.get("extra_services", {})
        if not isinstance(extra, Mapping) or set(extra) - bindings.services.keys():
            raise ValueError("extra_services requires selected providers")
        for name in extra:
            if name in config or name in BUILTIN_SERVICE_KINDS:
                raise ValueError(
                    f"extra_services.{name} conflicts with a built-in or top-level view"
                )
        names_to_check = set(known_names) | set(bindings.services)
        for name in sorted(names_to_check):
            if name not in config and name not in extra:
                continue
            item = bindings.services.get(name)
            view = extra[name] if name in extra else config[name]
            if not item or not isinstance(view, Mapping):
                raise ValueError(f"services.{name} missing or inconsistent")
            provider = bindings.provider(name)
            plugin = registry.require_service_provider(provider.kind)
            endpoint = (
                bindings.effective_endpoint(name)
                if provider.endpoint is not None
                else None
            )
            if name in extra and (
                view.get("provider", provider.kind) != provider.kind
                or view.get("endpoint", endpoint) != endpoint
            ):
                raise ValueError(
                    f"extra_services.{name} conflicts with selected provider or endpoint"
                )
            plugin.validate_consumer_view(
                name,
                item.model_dump(),
                view,
                effective_endpoint=endpoint,
            )
        return bindings

    def provider(self, service: str) -> ServiceProvider:
        """Return the selected provider for one enabled logical service."""
        return self.service_providers[self.services[service].provider]

    def effective_endpoint(self, service: str) -> str:
        """Return the selected network URL as seen by a client inside the run."""
        provider = self.provider(service)
        if provider.endpoint is None:
            raise ValueError(f"services.{service} uses a socket directory")
        if relay := provider.relay:
            return (
                f"http://{relay.listen}:{relay.port}" + urlsplit(provider.endpoint).path
            )
        return provider.endpoint

    @model_validator(mode="after")
    def _check_assignments(self) -> Self:
        registry = get_registry()
        known_names = service_kinds(registry)
        for name, item in self.services.items():
            field = f"services.{name}"
            provider = self.service_providers.get(item.provider)
            if provider is None:
                raise ServiceBindingError(
                    f"{field}.provider is unknown or incompatible"
                )
            expected_kind = known_names.get(name)
            if expected_kind is not None and provider.kind != expected_kind:
                raise ServiceBindingError(
                    f"{field}.provider is unknown or incompatible"
                )
            plugin = registry.get_service_provider(provider.kind)
            if plugin is None:
                raise ServiceBindingError(
                    f"{field}.provider uses unknown kind {provider.kind!r}"
                )
            try:
                plugin.validate_assignment(
                    name, item.model_dump(), provider.model_dump()
                )
            except ServiceBindingError:
                raise
            except ValueError as exc:
                raise ServiceBindingError(str(exc)) from None
        return self


class _UniqueYamlLoader(yaml.SafeLoader):  # type: ignore[misc]
    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        result = super().construct_mapping(node, deep=deep)
        if len(result) != len(node.value):
            raise ValueError(
                f"duplicate mapping key at line {node.start_mark.line + 1}"
            )
        return result


def _read_yaml_file(path: Path) -> dict[str, Any]:
    try:
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueYamlLoader)
    except (yaml.YAMLError, OSError, ValueError) as exc:
        detail = exc.strerror if isinstance(exc, OSError) else str(exc)
        raise ValueError(f"{path.name}: {detail}") from None
    if not isinstance(data, dict) or not all(isinstance(k, str) for k in data):
        raise ValueError(f"{path.name}: expected a mapping with string keys")
    return data


def read_service_bindings(root: Path) -> ServiceBindings | None:
    """Read the selected provider and assignment fields in an instantiation.

    Parameters
    ----------
    root
        Instantiation directory containing the catalog and service config.

    Returns
    -------
    ServiceBindings or None
        Verified endpoints, or no selection for a resource-only handoff.
    """
    files = (root / "resources.yaml", root / "run-service/config.yaml")
    if not any(p.exists() or p.is_symlink() for p in files):
        return None
    if any(not p.is_file() or p.resolve() != p.absolute() for p in files):
        raise ValueError("missing or redirected service binding document")
    catalog, config = (_read_yaml_file(file) for file in files)
    if "service_providers" not in catalog and "services" not in config:
        return None
    return ServiceBindings.from_documents(catalog, config)
