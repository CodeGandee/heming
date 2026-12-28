"""Central typed plugin registry with ``importlib.metadata.entry_points`` discovery."""

from __future__ import annotations

import threading
from collections.abc import Iterable, Mapping
from copy import copy, deepcopy
from importlib import metadata
from typing import Any

import click

from .base import (
    ALL_ENTRY_POINT_GROUPS,
    CLI_ENTRY_POINT_GROUPS,
    EP_CLI_FLEET,
    EP_CLI_HOST,
    EP_CLI_RUN,
    EP_CLI_SUPPORT,
    EP_FACILITIES,
    EP_HOOKS,
    EP_MGR_ROUTES,
    EP_PROVIDERS,
    EP_RESOURCES,
    EP_TASKS,
    CliTarget,
    PluginConflictError,
    PluginError,
    PluginLoadError,
)
from .cli_routes import CliPlugin, MgrRoute, MgrRoutePlugin
from .facilities import FacilityPlugin, FacilityTopic, SkillFragment
from .hooks import AuditCheckSpec, AuditFinding, HookStage, LifecycleAuditHook
from .providers import BUILTIN_SERVICE_PROVIDERS, ServiceProviderPlugin
from .resources import DEFAULT_ROLE_PRIORITIES, ResourceBackendPlugin
from .tasks import ExtensionRef, GeneralTaskPlugin, TaskPlugin


def _instantiate(loaded: Any, ep_name: str, group: str) -> Any:
    """Resolve an entry point object or zero-argument factory into a plugin instance."""
    if isinstance(loaded, type):
        try:
            return loaded()
        except Exception as exc:
            raise PluginLoadError(
                f"Failed to instantiate plugin {ep_name!r} in {group!r}: {exc}"
            ) from exc
    if callable(loaded) and not _looks_like_plugin_instance(loaded):
        try:
            return loaded()
        except Exception as exc:
            raise PluginLoadError(
                f"Failed to call plugin factory {ep_name!r} in {group!r}: {exc}"
            ) from exc
    return loaded


def _looks_like_plugin_instance(obj: Any) -> bool:
    return isinstance(
        obj,
        (
            TaskPlugin,
            ServiceProviderPlugin,
            FacilityPlugin,
            ResourceBackendPlugin,
            CliPlugin,
            MgrRoutePlugin,
            LifecycleAuditHook,
        ),
    )


class PluginRegistry:
    """Typed registry holding built-in and dynamically discovered Heming plugins.

    Parameters
    ----------
    include_builtins
        When ``True`` (the default), pre-register the built-in ``general``
        task plugin and the five built-in service provider plugins
        (``git``, ``cccc``, ``jmap``, ``observer``, ``postgresql``).
    """

    def __init__(self, *, include_builtins: bool = True) -> None:
        self._tasks: dict[str, TaskPlugin] = {}
        self._policy_owners: dict[str, str] = {}
        self._providers: dict[str, ServiceProviderPlugin] = {}
        self._service_name_map: dict[str, str] = {}
        self._facilities: dict[str, FacilityPlugin] = {}
        self._resources: dict[str, ResourceBackendPlugin] = {}
        self._cli: dict[CliTarget, dict[str, CliPlugin]] = {
            "fleet": {},
            "run": {},
            "host": {},
            "support": {},
        }
        self._mgr_routes: dict[str, MgrRoutePlugin] = {}
        self._hooks: dict[str, LifecycleAuditHook] = {}
        self._selected: list[tuple[ExtensionRef, Any]] = []
        self._loaded_groups: set[str] = set()

        if include_builtins:
            self.register_task(GeneralTaskPlugin())
            for provider in BUILTIN_SERVICE_PROVIDERS:
                self.register_service_provider(provider)

    # ------------------------------------------------------------------
    # Registration methods
    # ------------------------------------------------------------------

    def for_member(self, member: str) -> PluginRegistry:
        """Project already verified plugins without loading any additional code."""
        if not self._selected:
            return self
        scoped = PluginRegistry()
        scoped._loaded_groups.update(ALL_ENTRY_POINT_GROUPS)
        for ref, plugin in self._selected:
            if not ref.members or member in ref.members:
                scoped._register_by_group(ref.group, plugin, replace=False)
                scoped._selected.append((ref, plugin))
        return scoped

    def register_task(self, plugin: TaskPlugin, *, replace: bool = False) -> None:
        """Register a :class:`TaskPlugin` under ``plugin.kind``."""
        if not isinstance(plugin, TaskPlugin):
            raise PluginLoadError(f"Expected TaskPlugin, got {type(plugin).__name__}")
        kind = plugin.kind
        if not replace and kind in self._tasks:
            raise PluginConflictError(f"Task plugin already registered: {kind!r}")
        if kind in self._tasks:
            old_section = self._tasks[kind].policy_section
            if old_section is not None and self._policy_owners.get(old_section) == kind:
                del self._policy_owners[old_section]
        section = plugin.policy_section
        if section is not None:
            owner = self._policy_owners.get(section)
            if owner is not None and owner != kind and not replace:
                raise PluginConflictError(
                    f"RunPolicy extension section {section!r} already owned by {owner!r}"
                )
            self._policy_owners[section] = kind
        self._tasks[kind] = plugin

    def register_service_provider(
        self,
        plugin: ServiceProviderPlugin,
        *,
        replace: bool = False,
    ) -> None:
        """Register a :class:`ServiceProviderPlugin` under ``plugin.kind``."""
        if not isinstance(plugin, ServiceProviderPlugin):
            raise PluginLoadError(
                f"Expected ServiceProviderPlugin, got {type(plugin).__name__}"
            )
        kind = plugin.kind
        if not replace and kind in self._providers:
            raise PluginConflictError(
                f"ServiceProviderPlugin already registered: {kind!r}"
            )
        if kind in self._providers:
            old = self._providers[kind]
            for name in old.spec.service_names:
                if self._service_name_map.get(name) == kind:
                    del self._service_name_map[name]
        for name in plugin.spec.service_names:
            existing = self._service_name_map.get(name)
            if existing is not None and existing != kind and not replace:
                raise PluginConflictError(
                    f"Logical service name {name!r} already mapped to {existing!r}"
                )
        self._providers[kind] = plugin
        for name in plugin.spec.service_names:
            self._service_name_map[name] = kind

    def register_facility(
        self,
        plugin: FacilityPlugin,
        *,
        replace: bool = False,
    ) -> None:
        """Register a :class:`FacilityPlugin` under ``plugin.name``."""
        if not isinstance(plugin, FacilityPlugin):
            raise PluginLoadError(
                f"Expected FacilityPlugin, got {type(plugin).__name__}"
            )
        if not replace and plugin.name in self._facilities:
            raise PluginConflictError(
                f"FacilityPlugin already registered: {plugin.name!r}"
            )
        self._facilities[plugin.name] = plugin

    def register_resource_backend(
        self,
        plugin: ResourceBackendPlugin,
        *,
        replace: bool = False,
    ) -> None:
        """Register a :class:`ResourceBackendPlugin` under ``plugin.kind``."""
        if not isinstance(plugin, ResourceBackendPlugin):
            raise PluginLoadError(
                f"Expected ResourceBackendPlugin, got {type(plugin).__name__}"
            )
        if not replace and plugin.kind in self._resources:
            raise PluginConflictError(
                f"ResourceBackendPlugin already registered: {plugin.kind!r}"
            )
        self._resources[plugin.kind] = plugin

    def register_cli(
        self,
        plugin: CliPlugin,
        *,
        target: CliTarget | None = None,
        replace: bool = False,
    ) -> None:
        """Register a :class:`CliPlugin` for its target manager CLI."""
        if not isinstance(plugin, CliPlugin):
            raise PluginLoadError(f"Expected CliPlugin, got {type(plugin).__name__}")
        resolved_target = target or plugin.target
        if resolved_target != plugin.target:
            raise PluginLoadError(
                f"CLI plugin {plugin.name!r} targets {plugin.target!r}, not {resolved_target!r}"
            )
        bucket = self._cli[resolved_target]
        if not replace and plugin.name in bucket:
            raise PluginConflictError(
                f"CliPlugin {plugin.name!r} already registered for {resolved_target!r}"
            )
        bucket[plugin.name] = plugin

    def register_mgr_route(
        self,
        plugin: MgrRoutePlugin,
        *,
        replace: bool = False,
    ) -> None:
        """Register a :class:`MgrRoutePlugin` under ``plugin.name``."""
        if not isinstance(plugin, MgrRoutePlugin):
            raise PluginLoadError(
                f"Expected MgrRoutePlugin, got {type(plugin).__name__}"
            )
        if not replace and plugin.name in self._mgr_routes:
            raise PluginConflictError(
                f"MgrRoutePlugin already registered: {plugin.name!r}"
            )
        self._mgr_routes[plugin.name] = plugin

    def register_hook(
        self,
        plugin: LifecycleAuditHook,
        *,
        replace: bool = False,
    ) -> None:
        """Register a :class:`LifecycleAuditHook` under ``plugin.name``."""
        if not isinstance(plugin, LifecycleAuditHook):
            raise PluginLoadError(
                f"Expected LifecycleAuditHook, got {type(plugin).__name__}"
            )
        if not replace and plugin.name in self._hooks:
            raise PluginConflictError(
                f"LifecycleAuditHook already registered: {plugin.name!r}"
            )
        self._hooks[plugin.name] = plugin

    # ------------------------------------------------------------------
    # Entry-point discovery
    # ------------------------------------------------------------------

    def load_entry_points(
        self,
        groups: Iterable[str] | None = None,
        *,
        replace: bool = False,
    ) -> int:
        """Discover and register installed plugins via ``importlib.metadata.entry_points``.

        Parameters
        ----------
        groups
            Optional subset of entry-point groups to scan. Defaults to all
            Heming SPI groups.
        replace
            When ``True``, allow discovered plugins to override an existing
            registration with the same key.

        Returns
        -------
        int
            Number of entry points loaded during this call.
        """
        selected = tuple(groups) if groups is not None else ALL_ENTRY_POINT_GROUPS
        loaded_count = 0
        for group in selected:
            if group in self._loaded_groups:
                continue
            eps = metadata.entry_points(group=group)
            for ep in sorted(eps, key=lambda item: item.name):
                try:
                    raw = ep.load()
                except Exception as exc:
                    raise PluginLoadError(
                        f"Failed to load entry point {ep.name!r} from {group!r}: {exc}"
                    ) from exc
                plugin = _instantiate(raw, ep.name, group)
                self._register_by_group(group, plugin, replace=replace)
                loaded_count += 1
            self._loaded_groups.add(group)
        return loaded_count

    def _register_by_group(
        self,
        group: str,
        plugin: Any,
        *,
        replace: bool,
    ) -> None:
        if group == EP_TASKS:
            self.register_task(plugin, replace=replace)
        elif group == EP_PROVIDERS:
            self.register_service_provider(plugin, replace=replace)
        elif group == EP_FACILITIES:
            self.register_facility(plugin, replace=replace)
        elif group == EP_RESOURCES:
            self.register_resource_backend(plugin, replace=replace)
        elif group == EP_CLI_FLEET:
            self.register_cli(plugin, target="fleet", replace=replace)
        elif group == EP_CLI_RUN:
            self.register_cli(plugin, target="run", replace=replace)
        elif group == EP_CLI_HOST:
            self.register_cli(plugin, target="host", replace=replace)
        elif group == EP_CLI_SUPPORT:
            self.register_cli(plugin, target="support", replace=replace)
        elif group == EP_MGR_ROUTES:
            self.register_mgr_route(plugin, replace=replace)
        elif group == EP_HOOKS:
            self.register_hook(plugin, replace=replace)
        else:
            raise PluginError(f"Unknown plugin entry-point group: {group!r}")

    # ------------------------------------------------------------------
    # Task queries
    # ------------------------------------------------------------------

    def get_task(self, kind: str) -> TaskPlugin | None:
        """Look up a registered :class:`TaskPlugin` by kind."""
        return self._tasks.get(kind)

    def require_task(self, kind: str) -> TaskPlugin:
        """Return a registered :class:`TaskPlugin` or raise :class:`PluginError`."""
        plugin = self._tasks.get(kind)
        if plugin is None:
            raise PluginError(f"Unknown task kind: {kind!r}")
        return plugin

    def task_kinds(self) -> tuple[str, ...]:
        """Return sorted registered task kinds."""
        return tuple(sorted(self._tasks))

    def validate_policy_extensions(
        self,
        extensions: Mapping[str, Mapping[str, Any]],
    ) -> dict[str, dict[str, Any]]:
        """Validate ``RunPolicy.extensions`` sections against registered task plugins."""
        validated: dict[str, dict[str, Any]] = {}
        for section, payload in extensions.items():
            owner_kind = self._policy_owners.get(section)
            if owner_kind is None:
                raise ValueError(f"unknown run_policy extension section: {section!r}")
            validated[section] = self._tasks[owner_kind].validate_policy(payload)
        return validated

    # ------------------------------------------------------------------
    # Service provider queries
    # ------------------------------------------------------------------

    def get_service_provider(self, kind: str) -> ServiceProviderPlugin | None:
        """Look up a registered :class:`ServiceProviderPlugin` by protocol kind."""
        return self._providers.get(kind)

    def require_service_provider(self, kind: str) -> ServiceProviderPlugin:
        """Return a registered :class:`ServiceProviderPlugin` or raise."""
        plugin = self._providers.get(kind)
        if plugin is None:
            raise PluginError(f"Unknown service kind: {kind!r}")
        return plugin

    def service_provider_for_name(
        self,
        service_name: str,
    ) -> ServiceProviderPlugin | None:
        """Resolve a logical service name (e.g. ``"chat"``) to its provider plugin."""
        kind = self._service_name_map.get(service_name)
        return self._providers.get(kind) if kind is not None else None

    def service_kinds(self) -> tuple[str, ...]:
        """Return sorted registered service protocol kinds."""
        return tuple(sorted(self._providers))

    def service_name_kind_map(self) -> dict[str, str]:
        """Return a copy of the logical service name to protocol kind mapping."""
        return dict(self._service_name_map)

    def support_ports(self) -> dict[str, int]:
        """Return internal support ports across all registered service providers."""
        return {
            plugin.spec.support_service_name: plugin.spec.internal_port
            for plugin in self._providers.values()
            if plugin.spec.support_service_name is not None
            and plugin.spec.internal_port is not None
        }

    def support_client_ports(self) -> dict[str, int]:
        """Return worker-facing proxy ports across all registered service providers."""
        return {
            plugin.spec.support_service_name: plugin.spec.client_port
            for plugin in self._providers.values()
            if plugin.spec.support_service_name is not None
            and plugin.spec.client_port is not None
        }

    def configured_services(self) -> tuple[str, ...]:
        """Return support service names that require live configuration activation."""
        return tuple(
            sorted(
                plugin.spec.support_service_name
                for plugin in self._providers.values()
                if plugin.spec.support_service_name is not None
                and plugin.spec.configured
            )
        )

    def postgres_dependent_services(self) -> frozenset[str]:
        """Return support service names that depend on bundled PostgreSQL."""
        return frozenset(
            plugin.spec.support_service_name
            for plugin in self._providers.values()
            if plugin.spec.support_service_name is not None
            and plugin.spec.requires_postgres
        )

    def worker_route_services(self) -> frozenset[str]:
        """Return proxy route names exposed to workers across all service plugins."""
        routes: set[str] = set()
        for plugin in self._providers.values():
            routes.update(plugin.spec.worker_route_names)
        return frozenset(routes)

    # ------------------------------------------------------------------
    # Facility queries
    # ------------------------------------------------------------------

    def facilities(self) -> tuple[FacilityPlugin, ...]:
        """Return registered :class:`FacilityPlugin` instances in name order."""
        return tuple(self._facilities[name] for name in sorted(self._facilities))

    def facility_topics(self) -> dict[str, FacilityTopic]:
        """Collect all plugin-contributed worker guidance topics."""
        topics: dict[str, FacilityTopic] = {}
        for plugin in self.facilities():
            for topic in plugin.topics():
                if topic.name in topics:
                    raise PluginConflictError(
                        f"Duplicate facility topic {topic.name!r} from {plugin.name!r}"
                    )
                topics[topic.name] = topic
        return topics

    def facility_command_templates(self) -> dict[str, list[str]]:
        """Collect all plugin-contributed command catalog templates."""
        merged: dict[str, list[str]] = {}
        for plugin in self.facilities():
            for name, argv in plugin.command_templates().items():
                if name in merged:
                    raise PluginConflictError(
                        f"Duplicate facility command {name!r} from {plugin.name!r}"
                    )
                merged[name] = list(argv)
        return merged

    def facility_skill_fragments(self) -> list[SkillFragment]:
        """Collect all plugin-contributed system-skill Markdown fragments."""
        fragments: list[SkillFragment] = []
        seen_paths: set[str] = set()
        for plugin in self.facilities():
            for fragment in plugin.skill_fragments():
                if fragment.relative_path in seen_paths:
                    raise PluginConflictError(
                        f"Duplicate skill fragment path {fragment.relative_path!r}"
                    )
                seen_paths.add(fragment.relative_path)
                fragments.append(fragment)
        return fragments

    # ------------------------------------------------------------------
    # Resource backend queries
    # ------------------------------------------------------------------

    def resource_backends(self) -> dict[str, ResourceBackendPlugin]:
        """Return a mapping of resource kind to registered backend plugin."""
        return dict(self._resources)

    def get_resource_backend(self, kind: str) -> ResourceBackendPlugin | None:
        """Look up a registered :class:`ResourceBackendPlugin` by kind."""
        return self._resources.get(kind)

    def role_priorities(
        self,
        overrides: Mapping[str, int] | None = None,
    ) -> dict[str, int]:
        """Compute effective lease role priorities across defaults, backends, and config.

        Parameters
        ----------
        overrides
            Optional operator configuration overrides that take highest precedence.

        Returns
        -------
        dict of str to int
            Role name to numeric priority mapping.
        """
        priorities = dict(DEFAULT_ROLE_PRIORITIES)
        for kind in sorted(self._resources):
            priorities.update(self._resources[kind].role_priorities())
        if overrides:
            priorities.update(overrides)
        return priorities

    # ------------------------------------------------------------------
    # CLI & UDS route queries
    # ------------------------------------------------------------------

    def cli_plugins(self, target: CliTarget) -> tuple[CliPlugin, ...]:
        """Return registered :class:`CliPlugin` instances for ``target``."""
        bucket = self._cli[target]
        return tuple(bucket[name] for name in sorted(bucket))

    def mount_cli_plugins(self, target: CliTarget, group: click.Group) -> list[str]:
        """Register all CLI plugins targeting ``target`` onto ``group``.

        Returns
        -------
        list of str
            Names of plugins mounted onto ``group``.
        """
        # Rebuild the extension portion every time a caller reuses its CLI.
        # Never expose a partially mounted or stale tree on selection failure.
        previous: dict[str, click.Command]
        original: dict[str, click.Command]
        previous, original = vars(group).get("_heming_contributions", ({}, {}))
        base = {
            key: original[key] if previous.get(key) is value else value
            for key, value in group.commands.items()
            if previous.get(key) is not value or key in original
        }
        group.commands = base
        plugins = self.cli_plugins(target)
        if not plugins:
            return []

        def tree(root: click.Group) -> dict[tuple[str, ...], click.Command]:
            commands: dict[tuple[str, ...], click.Command] = {}
            for name, command in root.commands.items():
                commands[(name,)] = command
                if isinstance(command, click.Group):
                    for path, child in tree(command).items():
                        commands[(name, *path)] = child
            return commands

        draft = copy(group)
        draft.commands = deepcopy(base)
        mounted = []
        for plugin in plugins:
            before = tree(draft)
            plugin.register(draft)
            after = tree(draft)
            if any(after.get(key) is not value for key, value in before.items()):
                raise PluginConflictError("CLI command shadows a registered command")
            mounted.append(plugin.name)
        group.commands = draft.commands
        vars(group)["_heming_contributions"] = (dict(draft.commands), base)
        return mounted

    def error_diagnostics(self) -> dict[str, str]:
        """Collect sanitized public error diagnostics from registered CLI plugins."""
        diagnostics: dict[str, str] = {}
        for target in sorted(CLI_ENTRY_POINT_GROUPS):
            for plugin in self.cli_plugins(target):
                diagnostics.update(plugin.error_diagnostics())
        return diagnostics

    def mgr_route_plugins(self) -> tuple[MgrRoutePlugin, ...]:
        """Return registered :class:`MgrRoutePlugin` instances in name order."""
        return tuple(self._mgr_routes[name] for name in sorted(self._mgr_routes))

    def mgr_routes(self) -> tuple[MgrRoute, ...]:
        """Collect all HTTP routes registered by :class:`MgrRoutePlugin` instances."""
        collected: list[MgrRoute] = []
        seen: set[tuple[str, str]] = set()
        for plugin in self.mgr_route_plugins():
            for route in plugin.routes():
                key = (route.method, route.path_pattern)
                if key in seen:
                    raise PluginConflictError(
                        f"Duplicate UDS route {route.method} {route.path_pattern} "
                        f"from {plugin.name!r}"
                    )
                seen.add(key)
                collected.append(route)
        return tuple(collected)

    # ------------------------------------------------------------------
    # Lifecycle audit hook queries
    # ------------------------------------------------------------------

    def audit_hooks(
        self,
        stage: HookStage | None = None,
    ) -> tuple[LifecycleAuditHook, ...]:
        """Return registered audit hooks, optionally filtered to one lifecycle stage."""
        hooks = [self._hooks[name] for name in sorted(self._hooks)]
        if stage is not None:
            hooks = [hook for hook in hooks if stage in hook.stages]
        return tuple(hooks)

    def release_gate_checks(self) -> tuple[AuditCheckSpec, ...]:
        """Collect all plugin-contributed stable-ID release-gate check specs."""
        checks: list[AuditCheckSpec] = []
        seen: set[str] = set()
        for hook in self.audit_hooks():
            for spec in hook.release_gate_checks():
                if spec.check_id in seen:
                    raise PluginConflictError(
                        f"Duplicate release-gate check ID {spec.check_id!r}"
                    )
                seen.add(spec.check_id)
                checks.append(spec)
        return tuple(checks)

    def run_audit_hooks(
        self,
        stage: HookStage,
        context: Mapping[str, Any],
    ) -> list[AuditFinding]:
        """Execute every audit hook registered for ``stage`` and collect findings."""
        dispatch_map = {
            "qualification": "run_qualification",
            "canary": "run_canary",
            "release_gate": "run_release_gate",
            "closeout": "run_closeout",
        }
        method_name = dispatch_map[stage]
        findings: list[AuditFinding] = []
        for hook in self.audit_hooks(stage):
            method = getattr(hook, method_name)
            findings.extend(method(context))
        return findings


_LOCK = threading.RLock()
_GLOBAL_REGISTRY: PluginRegistry | None = None


def get_registry(*, load_entrypoints: bool = True) -> PluginRegistry:
    """Return the process-wide :class:`PluginRegistry` singleton.

    Parameters
    ----------
    load_entrypoints
        When ``True``, ensure all Heming ``importlib.metadata.entry_points``
        groups have been discovered into the returned registry.

    Returns
    -------
    PluginRegistry
        Shared plugin registry initialized with built-in plugins.
    """
    from .selection import current_registry

    if (active := current_registry()) is not None:
        return active
    global _GLOBAL_REGISTRY
    with _LOCK:
        if _GLOBAL_REGISTRY is None:
            _GLOBAL_REGISTRY = PluginRegistry(include_builtins=True)
        if load_entrypoints:
            _GLOBAL_REGISTRY.load_entry_points()
        return _GLOBAL_REGISTRY


def set_registry(registry: PluginRegistry) -> None:
    """Replace the global :class:`PluginRegistry` (primarily for tests)."""
    global _GLOBAL_REGISTRY
    with _LOCK:
        _GLOBAL_REGISTRY = registry


def reset_registry() -> None:
    """Clear the cached global :class:`PluginRegistry` singleton."""
    global _GLOBAL_REGISTRY
    with _LOCK:
        _GLOBAL_REGISTRY = None


def load_plugins(
    groups: Iterable[str] | None = None,
    *,
    replace: bool = False,
) -> PluginRegistry:
    """Ensure the global registry has loaded the selected entry-point groups."""
    registry = get_registry(load_entrypoints=False)
    registry.load_entry_points(groups=groups, replace=replace)
    return registry
