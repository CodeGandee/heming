"""Selection and version checks shared by fleet authoring and preparation."""

from __future__ import annotations

import warnings
from collections.abc import Mapping
from importlib.metadata import version
from pathlib import Path

from .system_skills import (
    HARNESS,
    Bundle,
    check_version,
    read_bundle,
    validate_bundle,
)

DEFAULT_GUIDE = """# Working agreements

1. At startup and resume, run `heming-run-mgr agent python-env` first. Use its explicit `pixi run` invocation for project Python commands, including `default`.
2. Invoke `heming-agent-harness->start()` for discovery. The installed run manager supplies current facts and the harness explains how to use each tool.

| Command | Purpose |
| --- | --- |
| `heming-run-mgr agent task` | Check your assignment, team charter and authorization before working. |
| `heming-run-mgr agent reminders` | Read current reminders when prompted. |
| `heming-run-mgr agent how` | List available tools and active plugin facilities for this run. |
| `heming-run-mgr agent how TOPIC` | Check live bindings, limits and applicable commands. |

- Refresh discovery when state changes or is uncertain. Respect holds and cutoff.
- Self-organize with reachable peers: inspect peer personas and expertise, discuss hypotheses, critiques, failures and reproducible findings, and share pushed code by full commit ID.
- Use managed CLI web search for relevant technical references when permitted. Keep private material local.
"""


class CompatibilityWarning(UserWarning):
    """A compatible difference from the installed infrastructure release."""

    def __init__(self, diagnostic: dict[str, str]) -> None:
        self.diagnostic = diagnostic
        super().__init__(
            f"{diagnostic['component']}: expected {diagnostic['expected']}, "
            f"observed {diagnostic['observed']}. {diagnostic['remediation']}"
        )


def compatible(component: str, declared: str) -> None:
    """Reject incompatible declarations and report compatible version differences.

    Parameters
    ----------
    component : str
        Component identifier or relative material path.
    declared : str
        Declared semantic version string.
    """
    for issue in check_version(component, declared, version("heming")):
        warnings.warn(CompatibilityWarning(issue), stacklevel=2)


def effective(fleet: list[str], additions: list[str]) -> list[str]:
    """Return the deterministic per-class union of system skill names.

    Parameters
    ----------
    fleet : list of str
        Fleet-level system skill names.
    additions : list of str
        Class-level additional system skill names.

    Returns
    -------
    list of str
        Sorted unique system skill names.
    """
    names = sorted(set(fleet + additions))
    for name in names:
        if not name or name.startswith(".") or "/" in name or "\\" in name:
            raise ValueError(f"invalid system skill name: {name!r}")
    return names


def select(
    names: list[str],
    files: dict[str, bytes],
    *,
    source: Path | None = None,
    catalog: Mapping[str, Bundle] | None = None,
) -> dict[str, dict[str, str]]:
    """Collect complete static bundles from exactly one stage.

    Parameters
    ----------
    names, files
        Selected names and the in-memory tree being prepared for publication.
    source, catalog
        Read local copies for validation and freeze, or injected resources for generation.

    Returns
    -------
    dict of str to dict of str to str
        Versions and digests for provenance.
    """
    records = {}
    for name in names:
        prefix = f"skills/system/{name}"
        if source is not None:
            path = source / prefix
            if path.resolve() != path:
                raise ValueError(f"redirected system skill {prefix}")
            bundle = read_bundle(path)
        elif catalog is not None and name in catalog:
            bundle = validate_bundle(name, catalog[name].files)
        else:
            raise ValueError(f"unknown system skill {name} in installed catalog")
        compatible(prefix, bundle.version)
        records[name] = {"version": bundle.version, "digest": bundle.digest}
        for key, content in bundle.files.items():
            if key.endswith(".j2"):
                raise ValueError(f"{prefix}/{key}: system skills must be static")
            files[f"{prefix}/{key}"] = content
    return records


def validate_fleet_guide(text: str) -> None:
    """Check Python discovery and harness delegation in a workspace guide.

    Parameters
    ----------
    text : str
        Literal workspace instructions at authoring time or after installation.
    """
    python = text.find("heming-run-mgr agent python-env")
    start = text.find(f"{HARNESS}->start()")
    if (
        not 0 <= python < start
        or "heming-run-mgr" in text[:python]
        or "\0" in text
        or not all(word in text.casefold() for word in ("startup", "resume"))
    ):
        raise ValueError(
            f"Expected Python discovery first, then the fleet harness {HARNESS}->start(). Run migrate"
        )
