"""Offline authoring and initial assignment review for Heming Fleet Manager."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

import click

from heming.fleet.common import canonical_revision, check_destination, yaml_bytes
from heming.fleet.guidance_catalog import publish_guidance_file
from heming.fleet.guidance_composition import (
    Source,
    compose_guidance,
    guidance_directory,
    load_recipe,
    parse_base,
    parse_layer,
    read_source,
)
from heming.worker_guidance import (
    CATALOG_VERSION,
    Task,
    reminder_blocks,
    render_blocks,
    task_blocks,
)

_PATH = click.Path(path_type=Path)
_OUTPUT = "Write a new owner-only file instead of stdout."
type _Operation = Literal["validate", "compose", "render", "explain"]
type _Row = dict[str, Any]


def _publish(path: Path, data: bytes) -> None:
    """Publish a complete private file without replacing or traversing links."""
    path = path.absolute()
    try:
        check_destination(path)
    except RuntimeError:
        raise ValueError("unsafe guidance destination") from None
    with guidance_directory(path.parent, create=True) as directory:
        publish_guidance_file(directory, path.name, data)


def _emit(result: _Row, output: Path | None, *, markdown: str | None = None) -> None:
    if click.get_current_context().find_root().params["as_json"]:
        data = (json.dumps(result, ensure_ascii=False, allow_nan=False) + "\n").encode()
    elif markdown is not None:
        data = markdown.encode()
    else:
        data = yaml_bytes(result)
    if output is None:
        click.echo(data, nl=False)
    else:
        _publish(output, data)


def _check_agent(agent: str | None) -> None:
    if agent is not None and not agent.strip():
        raise ValueError("expected a nonblank agent name")


def _blocks(task: Task) -> list[_Row]:
    return task_blocks(task) + reminder_blocks(task)


def _bound(
    operation: _Operation, path: Path, agent: str | None, output: Path | None
) -> None:
    from heming.fleet.guidance_binding import bound_guidance

    members = bound_guidance(path.absolute())
    if agent is not None:
        if agent not in members:
            raise ValueError("unknown bound agent")
        members = {agent: members[agent]}
    if operation == "validate":
        _emit(
            {
                "valid": True,
                "scope": "bound",
                "view": "initial",
                "agents": list(members),
            },
            output,
        )
        return

    groups: dict[str, list[str]] = {}
    for name, result in members.items():
        key = canonical_revision(result.task.wire())
        groups.setdefault(key, []).append(name)

    rows: list[_Row] = []
    summary: _Row = {"view": "initial", "groups": rows}
    markdown: list[str] = []
    for digest, names in groups.items():
        row: _Row = {"agents": names, "initial_guidance_sha256": digest}
        if operation == "explain":
            row["traces"] = {name: members[name].trace for name in names}
        else:
            blocks = _blocks(members[names[0]].task)
            row["blocks"] = blocks
            markdown.append(
                f"# Initial guidance for {', '.join(names)}\n\n{render_blocks(blocks)}"
            )
        rows.append(row)
    if operation == "render":
        summary["description_catalog"] = CATALOG_VERSION
    _emit(summary, output, markdown="\n".join(markdown) if markdown else None)


def _standalone(
    operation: _Operation,
    base: Source,
    layers: list[Source],
    agent: str | None,
    output: Path | None,
) -> None:
    if operation == "validate":
        compose_guidance(base, layers)
        exceptions = parse_base(base[1]).by_instance
        for name in exceptions:
            compose_guidance(base, layers, agent=name)
        report: _Row = {
            "valid": True,
            "scope": "unbound",
            "checks": ["structure", "composition"],
            "exceptions_checked": len(exceptions),
        }
        if agent is not None:
            report["selection"] = "exception" if agent in exceptions else "shared"
        _emit(report, output)
        return

    selected = compose_guidance(base, layers, agent=agent, force=operation == "compose")
    if operation == "compose":
        _emit(selected.document, output)
    elif operation == "explain":
        _emit(selected.trace, output)
    else:
        blocks = _blocks(selected.task)
        _emit(
            {"description_catalog": CATALOG_VERSION, "blocks": blocks},
            output,
            markdown=render_blocks(blocks),
        )


@click.group()
def guidance() -> None:
    """Compose, check and preview task instructions offline."""


def _command(operation: _Operation, help_text: str) -> None:
    """Register commands sharing the same mutually exclusive selection modes."""

    @click.argument("file", type=_PATH, required=False)
    @click.option(
        "--overlay",
        "overlays",
        type=_PATH,
        multiple=True,
        help="Apply to FILE in order. Repeatable.",
    )
    @click.option("--config-dir", type=_PATH, help="Root of the Hydra recipe.")
    @click.option("--config-name", help="Primary recipe configuration name.")
    @click.option(
        "--override",
        "overrides",
        multiple=True,
        help="Ordered Hydra override. Repeatable.",
    )
    @click.option("--agent", help="Select a final logical worker by name.")
    @click.option("--output", type=_PATH, help=_OUTPUT)
    def run(
        file: Path | None,
        overlays: tuple[Path, ...],
        config_dir: Path | None,
        config_name: str | None,
        overrides: tuple[str, ...],
        agent: str | None,
        output: Path | None,
        bound: Path | None = None,
        layer: Path | None = None,
    ) -> None:
        _check_agent(agent)
        direct = file is not None or bool(overlays)
        recipe = config_dir is not None or config_name is not None or bool(overrides)
        if sum((direct, recipe, bound is not None, layer is not None)) != 1:
            raise ValueError("choose exactly one guidance input mode, see --help")
        if layer is not None:
            if agent is not None:
                raise ValueError("a structural layer check cannot select an agent")
            parse_layer(read_source(layer)[1])
            _emit({"valid": True, "scope": "layer", "checks": ["structure"]}, output)
            return
        if bound is not None:
            _bound(operation, bound, agent, output)
            return
        if recipe:
            if config_dir is None or not config_name:
                raise ValueError("a recipe requires --config-dir and --config-name")
            base, layers = load_recipe(config_dir, config_name, overrides)
        else:
            if file is None:
                raise ValueError("--overlay requires a base FILE")
            base = read_source(file)
            layers = [read_source(path) for path in overlays]
        _standalone(operation, base, layers, agent, output)

    if operation != "compose":
        click.option(
            "--bound", type=_PATH, help="Review a verified instantiation directory."
        )(run)
    if operation == "validate":
        click.option(
            "--layer", type=_PATH, help="Check only the structure of one overlay."
        )(run)
    guidance.command(operation, help=help_text)(run)


_command("compose", "Export one assignment to reusable YAML with references preserved.")
_command(
    "validate", "Check a layer, a complete task and its exceptions, or a bound fleet."
)
_command("render", "Preview resolved instructions and reminders as Markdown.")
_command(
    "explain", "Trace each field to its sources, including clears and replacements."
)


@guidance.command("diff")
@click.argument("left", type=_PATH)
@click.argument("right", type=_PATH)
@click.option("--left-agent", help="Select the worker in LEFT.")
@click.option("--right-agent", help="Select the worker in RIGHT.")
@click.option("--output", type=_PATH, help=_OUTPUT)
def diff(
    left: Path,
    right: Path,
    left_agent: str | None,
    right_agent: str | None,
    output: Path | None,
) -> None:
    """Compare two resolved tasks, including custom section and reminder order."""
    _check_agent(left_agent)
    _check_agent(right_agent)
    before = compose_guidance(read_source(left), agent=left_agent).task.wire()
    after = compose_guidance(read_source(right), agent=right_agent).task.wire()
    changes = []
    for key, value in before.items():
        if key == "constraints":
            for rule, previous in value.items():
                current = after[key][rule]
                if current != previous:
                    changes.append(
                        {
                            "path": ["task", key, rule],
                            "left": previous,
                            "right": current,
                        }
                    )
        elif value != after[key]:
            changes.append({"path": ["task", key], "left": value, "right": after[key]})
    _emit({"equal": not changes, "changes": changes}, output)
