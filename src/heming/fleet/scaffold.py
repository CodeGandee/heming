"""Small standalone starting materials for Heming fleet authors."""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Mapping
from importlib.metadata import version
from pathlib import Path
from typing import Any

from .binding_models import starter_bindings
from .common import check_destination, publish, yaml_bytes
from .selection import DEFAULT_GUIDE, select
from .system_skills import HARNESS, Bundle

_SKILL_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def _skill(name: str) -> bytes:
    return f"""---
name: {name}
description: Use when performing the specialized task described here.
---

1. Define the required inputs.
2. Describe the task and how to verify its result.
""".encode()


def _starter_persona() -> dict[str, Any]:
    return {
        "name": "Researcher",
        "summary": "Investigates hypotheses systematically and shares reproducible evidence.",
        "occupation": {"title": "Collaborative systems researcher"},
        "skills": [
            "Hypothesis design",
            "Reproducible verification",
        ],
        "personality": {
            "traits": ["Curious and methodical", "Welcomes peer critique"],
        },
        "behaviors": {
            "general": ["Records measurements and commit IDs before drawing conclusions."],
        },
        "style": "Clear, evidence-first, and collaborative.",
        "communication_norms": [
            "Share hypotheses and intermediate findings openly with peers.",
            "Include full commit IDs when referencing repository changes.",
        ],
    }


def _agent(template: bool) -> dict[str, Any]:
    skills: list[str] = []
    if template:
        return {
            "kind": "researcher",
            "persona": "../personas/researcher.yaml",
            "inherent_skills": skills,
            "system_prompt": "- You specialize in {{ subject }}. Verify every claim and collaborate openly.",
        }
    return {
        "execution": None,
        "persona": "../personas/researcher.yaml",
        "system_prompt": "- You specialize in collaborative engineering. Verify every claim and collaborate openly.",
        "skills": skills,
        "git": {"repository": "team-project", "branch": None},
        "workspace": {
            "root": None,
            "project_dir": "project/",
            "notes_dir": "notes/",
            "scratch_dir": "scratch/",
        },
        "communication": {"chat": True, "email": False},
    }


def _team(template: bool) -> dict[str, Any]:
    member = (
        {"agent": "../../agents/researcher.yaml"}
        if template
        else {"class": "researcher"}
    )
    return {
        "charter": {
            "mission": "Explore the problem space, critique ideas, and converge on verified solutions.",
            "norms": [
                "Share evidence and failed attempts openly.",
                "Coordinate directly with teammates rather than waiting on rigid handoffs.",
            ],
        },
        "roles": {"researcher": {**member, "count": 1}},
    }


def _fleet(template: bool) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "fleet_id": "example",
        "system_skills": [HARNESS],
        "services": {
            "git": {
                "provider": "git",
                "repositories": {
                    "team-project": {
                        "default_branch": "main",
                        "protected_branches": ["main"],
                        "branch_policy": "per-instance",
                    }
                },
            },
            "chat": {"provider": "cccc", "groups": {"discussion": {"members": "all"}}},
            "email": {"enabled": False},
        },
        "communication": {
            "topology": "open-fleet",
        },
        "instructions": {
            "workspace_guide": "shared/AGENTS.md",
            "reminder_interval_seconds": 30,
        },
        "operator": {
            "name": "admin-operator",
            "replies_by_default": False,
            "acknowledgement_by_default": False,
        },
        "task": {
            "kind": "general",
            "task_id": "example",
            "guidance": "guidance.yaml",
        },
    }
    if template:
        spec.update(
            arguments={"subject": "collaborative engineering"},
            agents={"researcher": {"template": "researcher"}},
            teams={
                "core": {
                    "template": "core",
                    "count": 1,
                    "roles": {"researcher": "researcher"},
                }
            },
        )
    else:
        spec.update(
            kind="FleetSpec",
            version=1,
            infrastructure_version=version("heming"),
            teams={"core": {"definition": "teams/core/team.yaml", "count": 1}},
        )
    return spec


def write_file(
    path: Path, data: bytes, *, force: bool = False, dry_run: bool = False
) -> None:
    """Publish a single file without replacing siblings or following links.

    Parameters
    ----------
    path, data
        Target file path and raw bytes.
    force, dry_run
        Overwrite an existing regular file or preview without writing.
    """
    path = path.absolute()
    check_destination(path)
    if path.exists() and (not force or not path.is_file()):
        raise ValueError("unsafe or occupied file destination")
    if dry_run:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / "file"
        staged.write_bytes(data)
        if force:
            staged.replace(path)
        else:
            os.link(staged, path)


def scaffold(
    kind: str,
    output: Path,
    *,
    stage: str = "template",
    catalog: Mapping[str, Bundle] | None = None,
    force: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Create one independent example tree or component.

    Parameters
    ----------
    kind, output
        Starter kind and exact target file or directory.
    catalog
        Installed resources for a specialization starter.
    stage
        Schema for an agent or team component.
    force, dry_run
        Replace only the selected starter or preview its files.

    Returns
    -------
    dict of str to Any
        Generated paths and a reminder to customize example values.
    """
    if stage not in ("template", "specialization"):
        raise ValueError("expected template or specialization")
    template = stage == "template" if kind in ("team", "agent") else kind == "template"
    if kind in ("template", "specialization"):
        files = {
            "agents/researcher.yaml": yaml_bytes(_agent(template)),
            "personas/researcher.yaml": yaml_bytes(_starter_persona()),
            "teams/core/team.yaml": yaml_bytes(_team(template)),
            "shared/AGENTS.md": DEFAULT_GUIDE.encode(),
            "guidance.yaml": yaml_bytes(
                {
                    "schema_version": 1,
                    "task": {
                        "objectives": [
                            "Replace this example with your fleet's collaborative assignment."
                        ]
                    },
                }
            ),
            ("specialization-args.yaml" if template else "fleet-spec.yaml"): (
                b"# Customize task.kind, task.spec, personas, team charters, and communication topology as needed.\n"
                + yaml_bytes(_fleet(template))
            ),
        }
        if not template:
            check_destination(output)
            records = select([HARNESS], files, catalog=catalog)
            return {
                "starter": kind,
                **publish(
                    output,
                    files,
                    stage="specialize",
                    system_skills=records,
                    force=force,
                    dry_run=dry_run,
                ),
            }
    elif kind == "team":
        files = {"team.yaml": yaml_bytes(_team(template))}
    elif kind == "skill":
        if not _SKILL_NAME.fullmatch(output.name) or output.name.startswith("heming-"):
            raise ValueError(
                "use a lowercase hyphenated skill directory name not starting with 'heming-'"
            )
        files = {"SKILL.md": _skill(output.name)}
    else:
        documents = {
            "agent": _agent(template),
            "persona": {
                "name": "{{ name }}",
                "summary": "Concise public summary for teammate discovery.",
                "skills": ["Collaborative problem solving"],
                "style": "State the evidence for each recommendation.",
                "communication_norms": [
                    "Share intermediate findings and assumptions clearly."
                ],
            },
            "bindings": starter_bindings(),
        }
        if kind not in documents:
            raise ValueError("unknown starter kind")
        write_file(output, yaml_bytes(documents[kind]), force=force, dry_run=dry_run)
        return {"starter": kind, "dry_run": dry_run, "files": [output.name]}
    return {
        "starter": kind,
        **publish(output, files, stage="scaffold", force=force, dry_run=dry_run),
    }
