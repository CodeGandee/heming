"""Discovery of fleet schemas, parsed documents and current stage summaries."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel

from heming.personas import persona_schema
from heming.worker_guidance import GuidanceDocument, parse_guidance

from .binding_models import BINDING_SCHEMAS
from .common import compare, read_yaml
from .composition import persona
from .guidance_composition import (
    AgentGuide,
    GuidanceBase,
    GuidanceExport,
    GuidanceLayer,
    GuidanceRecipe,
    compose_guidance,
    parse_base,
    parse_layer,
    read_source,
)
from .material_models import (
    AgentClass,
    AgentTemplate,
    FleetSpec,
    FrozenFleetSpec,
    SpecializationArgs,
    Team,
    TeamTemplate,
)
from .materials import validate_specialization, validate_templates, verify_snapshot
from .selection import effective
from .system_skills import baseline_digest, read_bundle

_CLASSES: dict[str, type[BaseModel]] = {
    "agent": AgentClass,
    "team": Team,
    "fleet-spec": FleetSpec,
}
_SCHEMA: dict[str, dict[str, type[BaseModel]]] = {
    "template": {"agent": AgentTemplate, "team": TeamTemplate},
    "specialization": {
        **_CLASSES,
        "guidance": GuidanceDocument,
        "guidance-v2": GuidanceBase,
        "guidance-layer": GuidanceLayer,
        "guidance-composed": GuidanceExport,
        "agent-guide": AgentGuide,
    },
    "inputs": {**_CLASSES, "fleet-spec": FrozenFleetSpec},
    "arguments": {
        "specialization": SpecializationArgs,
        "bindings": BINDING_SCHEMAS["bindings"],
        "guidance-recipe": GuidanceRecipe,
    },
    "bound": {k: v for k, v in BINDING_SCHEMAS.items() if k != "bindings"},
}
_SCHEMA["prepared"] = _SCHEMA["bound"]
STAGES = tuple(_SCHEMA)


def _model(stage: str, kind: str) -> type[BaseModel]:
    types = _SCHEMA[stage]
    if kind not in types:
        raise ValueError(f"{stage}: expected one of {', '.join(types)}")
    return types[kind]


def schema(stage: str, kind: str) -> dict[str, Any]:
    """Export the selected stage and document schema for authoring.

    Parameters
    ----------
    stage, kind
        Fleet authoring stage and document type identifier.

    Returns
    -------
    dict of str to Any
        JSON Schema mapping for the selected document.
    """
    if stage in {"template", "specialization", "inputs"} and kind == "persona":
        return persona_schema()
    return _model(stage, kind).model_json_schema(by_alias=True)


def parse(
    path: Path, stage: str, kind: str, context: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Parse one standalone document, rendering only operator-selected personas.

    Parameters
    ----------
    path, stage, kind
        Source file path, authoring stage, and document kind.
    context : dict of str to Any or None, optional
        Optional Jinja2 variables when parsing a persona document.

    Returns
    -------
    dict of str to Any
        Validated document mapping.
    """
    if stage in {"template", "specialization", "inputs"} and kind == "persona":
        return persona(path, context or {})
    if context is not None:
        raise ValueError("variable context applies only to persona documents")
    if stage == "specialization" and kind == "guidance":
        return parse_guidance(path.read_bytes()).model_dump(
            mode="json", exclude_unset=True
        )
    if stage == "specialization" and kind == "guidance-layer":
        return parse_layer(read_source(path)[1]).model_dump(exclude_unset=True)
    if stage == "specialization" and kind in {"guidance-v2", "guidance-composed"}:
        source = read_source(path)
        validated = parse_base(source[1])
        if validated.schema_version != 2:
            raise ValueError("expected guidance schema_version 2")
        if kind == "guidance-v2":
            return validated.model_dump(exclude_unset=True)
        if "by_instance" in validated.model_fields_set:
            raise ValueError("a composed document cannot contain by_instance")
        return compose_guidance(source).document
    result = _model(stage, kind).model_validate(read_yaml(path))
    return result.model_dump(mode="json", by_alias=True, exclude_unset=True)


def inspect_stage(root: Path, stage: str) -> dict[str, Any]:
    """Validate a stage and report its current composition or native observations.

    Parameters
    ----------
    root, stage
        The root of the selected stage and its explicit type.

    Returns
    -------
    dict of str to Any
        Structured public observations including unassigned fields or edits.
    """
    if stage == "template":
        return validate_templates(root)
    if stage == "arguments":
        raise ValueError("select a resolved argument document with parse --kind")
    result: dict[str, Any] = {}
    if stage in ("specialization", "inputs"):
        spec = (
            verify_snapshot(root)
            if stage == "inputs"
            else validate_specialization(root)
        )
        classes = sorted(file.stem for file in (root / "agents").glob("*.yaml"))
        personas_dir = root / "personas"
        personas = (
            sorted(
                file.stem
                for file in personas_dir.iterdir()
                if file.is_file() and file.suffix.lower() in {".yaml", ".yml", ".json"}
            )
            if personas_dir.is_dir()
            else []
        )
        teams = {
            name: {**choice, "roles": read_yaml(root / choice["definition"])["roles"]}
            for name, choice in spec["teams"].items()
        }
        result.update(
            fleet_id=spec["fleet_id"],
            task=spec["task"],
            communication=spec.get("communication"),
            teams=teams,
            personas=personas,
            worker_count=sum(
                t["count"] * sum(role["count"] for role in t["roles"].values())
                for t in teams.values()
            ),
            classes=classes,
            infrastructure_version=spec["infrastructure_version"],
            system_skills={
                name: effective(
                    spec["system_skills"],
                    read_yaml(root / "agents" / f"{name}.yaml").get(
                        "system_skills", []
                    ),
                )
                for name in classes
            },
            unassigned={
                name: ["execution", "git.branch", "workspace.root"] for name in classes
            },
        )
        result["bundles"] = {}
        for name in sorted(
            {s for names in result["system_skills"].values() for s in names}
        ):
            bundle = read_bundle(root / "skills/system" / name)
            result["bundles"][name] = {
                "version": bundle.version,
                "digest": bundle.digest,
                "original_digest": baseline_digest(root, name),
            }
    else:
        from .binding import validate_bindings

        bound = validate_bindings(root, public_only=stage == "prepared")
        result.update(
            fleet_id=bound["config"]["fleet_id"],
            run_id=bound["config"]["run_id"],
            task_ref=bound["config"].get("task_ref"),
            services=bound["config"]["services"],
            service_providers=bound["resources"]["service_providers"],
            agents={
                name: {
                    "python_environment": bound["config"]["python_environment"],
                    **fields,
                }
                for name, fields in bound["agents"].items()
            },
            worker_count=len(bound["agents"]),
            teams=bound["teams"]["teams"],
            handoffs=bound["teams"].get("handoffs", []),
            communication=bound["teams"].get("communication"),
        )
        if stage == "prepared":
            from .native import inspect_project

            result["native"] = inspect_project(root)
    record = root / "provenance/manifest.yaml"
    if (
        stage != "inputs"
        and record.is_file()
        and any(k in read_yaml(record) for k in ("specialize", "bind"))
    ):
        result["changes"] = compare(root)
    return result
