"""Offline fleet system skill catalog and assisted migration."""

from __future__ import annotations

from collections.abc import Mapping
from importlib.metadata import version
from importlib.resources import as_file, files
from pathlib import Path
from types import MappingProxyType
from typing import Any

import click

from heming.fleet.common import publish
from heming.fleet.system_skills import (
    HARNESS,
    Bundle,
    augment_harness_bundle,
    baseline_digest,
    check_version,
    read_bundle,
)


def installed_catalog(*, include_plugins: bool = True) -> Mapping[str, Bundle]:
    """Return all validated skill resources from the installed distribution.

    Parameters
    ----------
    include_plugins : bool, optional
        When ``True`` (the default), merge facility pages contributed by
        installed :class:`heming.plugins.FacilityPlugin` providers into
        ``heming-agent-harness``.

    Returns
    -------
    Mapping of str to Bundle
        Read-only mapping from skill name to validated immutable bundle.
    """
    root = files("heming_fleet_mgr").joinpath("assets", "system-skills")
    with as_file(root) as path:
        bundles = {item.name: read_bundle(item) for item in sorted(path.iterdir())}
    if HARNESS not in bundles:
        raise ValueError(f"missing installed skill {HARNESS}")
    if include_plugins:
        bundles[HARNESS] = augment_harness_bundle(bundles[HARNESS])
    return MappingProxyType(bundles)


def _entry(bundle: Bundle) -> dict[str, Any]:
    return {
        "name": bundle.name,
        "description": bundle.description,
        "version": bundle.version,
        "digest": bundle.digest,
        "operations": list(bundle.operations),
        "dependencies": list(bundle.dependencies),
    }


def _release() -> str:
    return version("heming-fleet-mgr")


def _emit(**result: Any) -> None:
    from .cli import _emit as emit

    emit(dict(release=_release(), **result))


def _select(name: str) -> Bundle:
    catalog = installed_catalog()
    if name not in catalog:
        raise ValueError(f"unknown system skill {name!r}")
    return catalog[name]


@click.group("system-skills")
def system_skills() -> None:
    """Inspect, compare and export portable system skills offline."""


@system_skills.command("list")
def list_skills() -> None:
    """List packaged system skills and releases."""
    _emit(skills=[_entry(bundle) for bundle in installed_catalog().values()])


@system_skills.command()
@click.argument("name")
def show(name: str) -> None:
    """Inspect one skill's interface and resource files."""
    bundle = _select(name)
    _emit(**_entry(bundle), entrypoint="SKILL.md", files=sorted(bundle.files))


@system_skills.command()
@click.argument("name")
@click.option("--output", type=click.Path(path_type=Path), required=True)
@click.option("--dry-run", is_flag=True)
def export(name: str, output: Path, dry_run: bool) -> None:
    """Write a complete bundle to its own empty directory."""
    bundle = _select(name)
    if output.name != name:
        raise ValueError(f"expected output directory named {name}")
    warnings = check_version(name, bundle.version, _release())
    plan = publish(output, dict(bundle.files), stage="export", dry_run=dry_run)
    _emit(**_entry(bundle), warnings=warnings, **plan)


@system_skills.command()
@click.option("--source", type=click.Path(path_type=Path))
def verify(source: Path | None) -> None:
    """Validate the installed catalog or compare an edited copy with it."""
    if source is None:
        catalog = installed_catalog()
        _emit(
            skills=[_entry(bundle) for bundle in catalog.values()],
            warnings=[
                warning
                for b in catalog.values()
                for warning in check_version(b.name, b.version, _release())
            ],
        )
        return
    bundle = read_bundle(source)
    original = _select(bundle.name)
    baseline = None
    if source.parent.name == "system" and source.parent.parent.name == "skills":
        baseline = baseline_digest(source.parent.parent.parent, bundle.name)
    result = dict(
        **_entry(bundle),
        structurally_valid=True,
        catalog_digest=original.digest,
        catalog_version=original.version,
        equal=bundle.digest == original.digest,
        baseline_digest=baseline,
        customization="unknown"
        if baseline is None
        else "edited"
        if baseline != bundle.digest
        else "original",
    )
    try:
        warnings = check_version(bundle.name, bundle.version, _release())
    except ValueError:
        _emit(**result, compatible=False)
        raise
    _emit(**result, compatible=True, warnings=warnings)


@click.command()
@click.option("--source", type=click.Path(path_type=Path), required=True)
@click.option("--output", type=click.Path(path_type=Path), required=True)
@click.option("--dry-run", is_flag=True)
def migrate(source: Path, output: Path, dry_run: bool) -> None:
    """Prepare a separate specialization for operator review."""
    from heming.fleet.migration import migrate_specialization

    _emit(
        **migrate_specialization(
            source,
            output,
            installed_catalog(),
            _release(),
            dry_run=dry_run,
        )
    )
