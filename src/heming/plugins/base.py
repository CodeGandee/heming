"""Shared base definitions, error types, and entry-point group constants for plugins."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

EP_TASKS = "heming.tasks"
EP_PROVIDERS = "heming.providers"
EP_FACILITIES = "heming.facilities"
EP_RESOURCES = "heming.resources"
EP_CLI_FLEET = "heming.cli.fleet"
EP_CLI_RUN = "heming.cli.run"
EP_CLI_HOST = "heming.cli.host"
EP_CLI_SUPPORT = "heming.cli.support"
EP_MGR_ROUTES = "heming.mgr.routes"
EP_HOOKS = "heming.hooks"

ALL_ENTRY_POINT_GROUPS: tuple[str, ...] = (
    EP_TASKS,
    EP_PROVIDERS,
    EP_FACILITIES,
    EP_RESOURCES,
    EP_CLI_FLEET,
    EP_CLI_RUN,
    EP_CLI_HOST,
    EP_CLI_SUPPORT,
    EP_MGR_ROUTES,
    EP_HOOKS,
)

CliTarget = Literal["fleet", "run", "host", "support"]

CLI_ENTRY_POINT_GROUPS: dict[CliTarget, str] = {
    "fleet": EP_CLI_FLEET,
    "run": EP_CLI_RUN,
    "host": EP_CLI_HOST,
    "support": EP_CLI_SUPPORT,
}


class PluginError(RuntimeError):
    """Base error raised for invalid plugin declarations or lookup failures."""


class PluginConflictError(PluginError):
    """Raised when two plugins register the same unique identifier."""


class PluginLoadError(PluginError):
    """Raised when loading an entry point fails or produces an invalid plugin."""


@dataclass(frozen=True)
class PluginMetadata:
    """Optional descriptive metadata attached to a registered plugin.

    Attributes
    ----------
    name
        Unique plugin name within its SPI category.
    version
        Semantic version of the plugin distribution.
    description
        Short human-readable summary of the plugin's purpose.
    """

    name: str
    version: str = "0.0.0"
    description: str = ""
