"""Host wrapper for isolated one-worker throwaway canary preflights."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from heming.campaign.canary import (
    CanaryError,
    CanaryReport,
    CanarySpec,
    run_canary_preflight,
)
from heming.plugins import PluginRegistry, get_registry
from heming.plugins.selection import selected

from .containers import Document, Registration, parse_contract


def run_fleet_canary(
    spec: CanarySpec,
    fleet_file: Path | None = None,
    attempt_id: str | None = None,
    revision: str | None = None,
    *,
    registry: PluginRegistry | None = None,
) -> Document:
    """Execute a domain-agnostic throwaway canary preflight for a fleet run.

    Parameters
    ----------
    spec : CanarySpec
        Typed canary specification cloning ``production_config``.
    fleet_file : Path or None, optional
        Optional operator fleet plan JSON file verified against ``spec``.
    attempt_id : str or None, optional
        Optional release attempt identifier recorded in the output report.
    revision : str or None, optional
        Optional support request revision recorded in the output report.
    registry : PluginRegistry or None, optional
        Optional plugin registry override.

    Returns
    -------
    dict of str to Any
        Structured canary preflight report enriched with run metadata.
    """
    extra_context: dict[str, Any] = dict(spec.hook_context or {})
    if fleet_file is not None:
        try:
            settings = json.loads(fleet_file.read_bytes())
            plan = json.loads(Path(settings["plan"]).read_bytes())
            reg = parse_contract(Registration, plan["config"])
        except (OSError, KeyError, TypeError, ValueError) as exc:
            raise CanaryError(
                "Invalid fleet canary specification or staged plan"
            ) from exc
        if reg.run_id != spec.production_config.run_id:
            raise CanaryError(
                "Fleet canary plan run_id does not match production_config"
            )
        registry = selected(reg.task_runtime.model_dump(mode="json"))
        extra_context.update(
            {
                "fleet_id": reg.fleet_id,
                "registration_id": plan["registration"],
                "fleet_plan_path": str(settings["plan"]),
            }
        )
    effective_spec = replace(spec, hook_context=extra_context or None)
    report: CanaryReport = run_canary_preflight(
        effective_spec, registry=registry or get_registry()
    )
    return {
        **report.to_dict(),
        "run_id": spec.production_config.run_id,
        "attempt_id": attempt_id,
        "revision": revision,
    }
