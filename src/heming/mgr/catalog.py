"""Versioned core command templates for the Heming run manager with FacilityPlugin merging."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, TypedDict

from heming.plugins import PluginRegistry, get_registry

CATALOG_VERSION: Literal[4] = 4


@dataclass(frozen=True)
class Collaboration:
    """Scoped worker discovery facts, without contact details.

    Attributes
    ----------
    audience
        Reachability evidence for this worker.
    peer_count
        Number of distinct verified peer recipients.
    channels
        Currently verified transports, including operator-only routes.
    checkout
        Assigned repository checkout path when available.
    branch
        Assigned publication branch when available.
    shared_repository
        Whether another participant shares the same verified Git origin.
    """

    audience: Literal["solo", "reachable", "none", "unknown"]
    peer_count: int | None
    channels: list[str]
    checkout: str | None
    branch: str | None
    shared_repository: bool


class CommandCatalog(TypedDict):
    """Host-published command templates for installed worker tools.

    Attributes
    ----------
    version
        Manager expansion contract version.
    commands
        Argument vectors with named placeholder slots resolved on demand.
    """

    version: Literal[4]
    commands: dict[str, list[str]]


def core_command_templates() -> dict[str, list[str]]:
    """Return the built-in domain-agnostic core worker command templates."""
    git = ["git", "-C", "{project}"]
    operator = [
        "heming-run-mgr",
        "agent",
        "operator",
        "--contact",
        "{contact}",
        "--workdir",
        "{workdir}",
    ]
    return {
        "websearch": [
            "heming-run-mgr",
            "--config",
            "{manager_config}",
            "websearch",
            "capabilities",
        ],
        "git_status": [*git, "status", "--short", "--branch"],
        "git_push": [*git, "push", "origin", "{push_ref}"],
        "git_verify": [*git, "ls-remote", "--heads", "origin", "{branch}"],
        "operator": [*operator, "instructions"],
        "report": [*operator, "report", "--body-file", "{report_file}"],
        "private_report": [
            *operator,
            "report",
            "--private",
            "--body-file",
            "{report_file}",
        ],
    }


def command_catalog(registry: PluginRegistry | None = None) -> CommandCatalog:
    """Build a fresh command catalog combining Core and installed ``FacilityPlugin``s.

    Parameters
    ----------
    registry
        Optional plugin registry override; defaults to the global registry.

    Returns
    -------
    CommandCatalog
        Worker command templates whose arguments the host manager resolves on demand.
    """
    active = registry or get_registry()
    commands = core_command_templates()
    for name, argv in active.facility_command_templates().items():
        if name not in commands:
            commands[name] = list(argv)
    return {
        "version": CATALOG_VERSION,
        "commands": commands,
    }
