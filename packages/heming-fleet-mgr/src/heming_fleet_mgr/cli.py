"""Click interface for the installed Heming fleet authoring tool."""

from __future__ import annotations

import json
import re
import sys
import warnings
from collections.abc import Callable
from pathlib import Path
from typing import Any

import click
from pydantic import ValidationError

from heming.commands import mount_cli_plugins
from heming.fleet import catalog, materials
from heming.fleet.common import compare, parse_yaml, render, yaml_bytes
from heming.fleet.composition import compose
from heming.fleet.scaffold import scaffold as create_starter
from heming.fleet.scaffold import write_file
from heming.fleet.selection import CompatibilityWarning
from heming.plugins import PluginError
from heming.service_bindings import ServiceBindingError

from .catalog import installed_catalog, migrate, system_skills
from .guidance import guidance


def _json() -> bool:
    return bool(click.get_current_context().find_root().params.get("as_json"))


def _emit(result: Any, *, raw: bool = False, output: Path | None = None) -> None:
    if raw and not _json():
        data = result.encode()
    elif _json():
        data = (
            json.dumps(result, ensure_ascii=False, allow_nan=False, default=str) + "\n"
        ).encode()
    else:
        data = yaml_bytes(result)
    if output is not None:
        write_file(output, data)
    else:
        click.echo(data, nl=False)


def _diagnostic(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        messages = []
        for error in exc.errors(include_input=False):
            location = ".".join(map(str, error["loc"]))
            reason = error.get("ctx", {}).get("error")
            detail = (
                str(reason)
                if isinstance(reason, ServiceBindingError)
                else error["type"]
            )
            messages.append(f"{location}: {detail}" if location else detail)
        return "\n".join(messages)
    if isinstance(exc, click.ClickException):
        return exc.format_message()
    if isinstance(exc, OSError):
        return exc.strerror or "file operation failed"
    if isinstance(exc, PluginError):
        return str(exc)
    if type(exc) is ValueError:
        return str(exc)
    return "invalid material or unsupported value"


class _Group(click.Group):
    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        structured = "--json" in args
        try:
            return super().parse_args(ctx, args)
        except click.UsageError:
            if not structured:
                raise
            click.echo(
                json.dumps({"error": "invalid fleet manager options, see --help"}),
                err=True,
            )
            ctx.exit(2)

    def invoke(self, ctx: click.Context) -> Any:
        try:
            with warnings.catch_warnings():
                original = warnings.showwarning

                def display(
                    message: Warning | str,
                    category: type[Warning],
                    *args: Any,
                    **kwargs: Any,
                ) -> None:
                    if isinstance(message, CompatibilityWarning):
                        click.echo(
                            json.dumps(message.diagnostic)
                            if ctx.params.get("as_json")
                            else f"Warning: {message}",
                            err=True,
                        )
                    else:
                        original(message, category, *args, **kwargs)

                warnings.showwarning = display
                warnings.simplefilter("once", CompatibilityWarning)
                return super().invoke(ctx)
        except (
            click.ClickException,
            PluginError,
            ValueError,
            OSError,
            KeyError,
            TypeError,
            ArithmeticError,
            RecursionError,
        ) as exc:
            if ctx.invoked_subcommand == "guidance" and isinstance(
                exc, click.UsageError
            ):
                message = "invalid guidance arguments, see guidance --help"
            else:
                message = re.sub(
                    r"(?i)(?:https?://|(?<![\w.-])/)\S+", "<path>", _diagnostic(exc)
                )
            if ctx.params.get("as_json"):
                click.echo(json.dumps({"error": message}), err=True)
                ctx.exit(1)
            raise click.ClickException(message) from None


@click.group("heming-fleet-mgr", cls=_Group)
@click.version_option(package_name="heming-fleet-mgr")
@click.option(
    "--json", "as_json", is_flag=True, help="Emit structured JSON for automation."
)
def main(as_json: bool) -> None:
    """Author a Heming fleet and prepare its run without starting agents."""


main.add_command(system_skills)
main.add_command(migrate)
main.add_command(guidance)

_PATH = click.Path(path_type=Path)


def _config[F: Callable[..., Any]](fn: F) -> F:
    fn = click.option(
        "--override",
        "overrides",
        multiple=True,
        help="Ordered Hydra override. Repeat to compose more.",
    )(fn)
    fn = click.option(
        "--config-name", required=True, help="Primary configuration name."
    )(fn)
    return click.option(
        "--config-dir",
        type=_PATH,
        required=True,
        help="Root of the configuration groups.",
    )(fn)


def _write[F: Callable[..., Any]](fn: F) -> F:
    fn = click.option(
        "--force", is_flag=True, help="Replace only the selected editable target."
    )(fn)
    return click.option(
        "--dry-run", is_flag=True, help="Check and preview without writing."
    )(fn)


def _source[F: Callable[..., Any]](fn: F) -> F:
    return click.option(
        "--source", type=_PATH, required=True, help="Input stage directory."
    )(fn)


def _output[F: Callable[..., Any]](fn: F) -> F:
    return click.option(
        "--output", type=_PATH, required=True, help="Exact target path."
    )(fn)


def _stage[F: Callable[..., Any]](fn: F) -> F:
    return click.option("--stage", type=click.Choice(catalog.STAGES), required=True)(fn)


def _context(context: Path | None, values: tuple[str, ...]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if context:
        with click.open_file(str(context), encoding="utf-8") as stream:
            result = parse_yaml(stream.read())
    for entry in values:
        key, sep, value = entry.partition("=")
        if not sep or not key:
            raise ValueError("expected --set NAME=VALUE")
        result[key] = value
    return result


@main.group()
def utils() -> None:
    """Use standalone composition and plain-text rendering."""


@utils.command("render")
@click.option("--string", help="One inline template.")
@click.option(
    "--file", "file_path", type=_PATH, help="One template file, or - for stdin."
)
@click.option("--context", type=_PATH, help="YAML or JSON mapping, or - for stdin.")
@click.option(
    "--set", "values", multiple=True, help="Override a text variable as NAME=VALUE."
)
@click.option("--output", type=_PATH, help="Write to a new file instead of stdout.")
def render_text(
    string: str | None,
    file_path: Path | None,
    context: Path | None,
    values: tuple[str, ...],
    output: Path | None,
) -> None:
    """Render one string or file as Jinja2 text, regardless of extension."""
    if (string is None) == (file_path is None) or file_path == context == Path("-"):
        raise ValueError(
            "choose one template source (--string or --file) and use stdin at most once"
        )
    if file_path is not None:
        with click.open_file(str(file_path), encoding="utf-8") as stream:
            string = stream.read()
    _emit(render(string or "", _context(context, values)), raw=True, output=output)


@utils.command("compose")
@_config
@click.option("--output", type=_PATH, help="Write to a new file instead of stdout.")
def compose_config(
    config_dir: Path, config_name: str, overrides: tuple[str, ...], output: Path | None
) -> None:
    """Resolve a Hydra configuration without fleet validation."""
    _emit(compose(config_dir, config_name, overrides, standalone=True), output=output)


@main.group()
def scaffold() -> None:
    """Write starter documents. Customize the example values before use."""


def _starter(kind: str) -> click.Command:
    def create(
        output: Path, force: bool, dry_run: bool, stage: str = "template"
    ) -> None:
        _emit(
            create_starter(
                kind,
                output,
                stage=stage,
                force=force,
                dry_run=dry_run,
                catalog=installed_catalog() if kind == "specialization" else None,
            )
        )

    if kind in {"team", "agent"}:
        click.option(
            "--stage",
            type=click.Choice(["template", "specialization"]),
            default="template",
            show_default=True,
        )(create)
    form = "file" if kind in ("bindings", "persona", "agent") else "directory"
    return click.command(kind, help=f"Create a starter {kind} {form}.")(
        _output(_write(create))
    )


for _kind in (
    "template",
    "specialization",
    "agent",
    "team",
    "skill",
    "persona",
    "bindings",
):
    scaffold.add_command(_starter(_kind))


@main.command()
@_source
@_output
@_config
@_write
def specialize(
    source: Path,
    output: Path,
    config_dir: Path,
    config_name: str,
    overrides: tuple[str, ...],
    force: bool,
    dry_run: bool,
) -> None:
    """Generate an editable specialization from templates and selections."""
    if config_dir.resolve().is_relative_to(output.resolve()):
        raise ValueError("configuration directory inside output")
    _emit(
        materials.specialize(
            source,
            output,
            compose(config_dir, config_name, overrides),
            catalog=installed_catalog(),
            force=force,
            dry_run=dry_run,
        )
    )


@main.command()
@_source
@_output
@click.option("--dry-run", is_flag=True)
def freeze(source: Path, output: Path, dry_run: bool) -> None:
    """Freeze one edited specialization in a new run's inputs directory."""
    _emit(materials.freeze(source, output, dry_run=dry_run))


@main.group()
def instantiate() -> None:
    """Bind on the host, then prepare in the selected image before launch."""


@instantiate.command()
@_source
@_output
@_config
@_write
def bind(
    source: Path,
    output: Path,
    config_dir: Path,
    config_name: str,
    overrides: tuple[str, ...],
    force: bool,
    dry_run: bool,
) -> None:
    """Expand frozen inputs into complete service and resource bindings."""
    if config_dir.resolve().is_relative_to(output.resolve()):
        raise ValueError("configuration directory inside output")
    from heming.fleet.binding import bind as bind_run

    _emit(
        bind_run(
            source,
            output,
            compose(config_dir, config_name, overrides),
            force=force,
            dry_run=dry_run,
        )
    )


@instantiate.command()
@_source
@_write
@click.option(
    "--deployment-stdin",
    is_flag=True,
    help="Read the private preparation request from the host manager on stdin.",
)
def prepare(source: Path, force: bool, dry_run: bool, deployment_stdin: bool) -> None:
    """Prepare native Houmao profiles from a mounted instantiation directory."""
    from heming.fleet.native import prepare as prepare_run

    if deployment_stdin:
        from heming.fleet.worktrees import prepare_deployment

        if force or dry_run:
            raise ValueError(
                "deployment preparation cannot force replacement or dry run"
            )
        _emit(prepare_deployment(source.absolute(), json.load(sys.stdin)))
    else:
        _emit(prepare_run(source, force=force, dry_run=dry_run))


@main.command()
@_stage
@click.option(
    "--kind", required=True, help="Document type such as agent or fleet-spec."
)
def schema(stage: str, kind: str) -> None:
    """Export JSON Schema for one document type."""
    click.echo(json.dumps(catalog.schema(stage, kind), indent=2))


@main.command()
@_stage
@click.option(
    "--kind", required=True, help="Document type such as agent, team or persona."
)
@click.option(
    "--context", type=_PATH, help="Private persona variables in YAML or JSON."
)
@click.option(
    "--set", "values", multiple=True, help="Override a persona variable as NAME=VALUE."
)
@click.argument("path", type=_PATH)
def parse(
    path: Path, stage: str, kind: str, context: Path | None, values: tuple[str, ...]
) -> None:
    """Return a validated document as JSON, rendering selected persona values."""
    variables = _context(context, values) if context or values else None
    click.echo(
        json.dumps(
            catalog.parse(path, stage, kind, variables), ensure_ascii=False, indent=2
        )
    )


@main.command()
@_stage
@click.argument("path", type=_PATH)
def inspect(path: Path, stage: str) -> None:
    """Show composition and outstanding bindings, or effective prepared profiles."""
    _emit(catalog.inspect_stage(path, stage))


@main.command()
@_stage
@click.argument("path", type=_PATH)
def validate(path: Path, stage: str) -> None:
    """Check references and structural integrity at the selected stage."""
    catalog.inspect_stage(path, stage)
    _emit({"valid": True, "stage": stage})


@main.command()
@click.argument("path", type=_PATH)
@click.argument("other", type=_PATH, required=False)
def diff(path: Path, other: Path | None) -> None:
    """Compare a tree with its baseline, or compare two supplied trees."""
    _emit(compare(path, other))


def mount_plugins(group: click.Group | None = None) -> list[str]:
    """Mount installed ``heming.cli.fleet`` plugins onto ``group`` (defaults to ``main``).

    Parameters
    ----------
    group : click.Group or None, optional
        Target Click group; defaults to the top-level ``main`` command group.

    Returns
    -------
    list of str
        Names of mounted CLI plugins.
    """
    return mount_cli_plugins(main if group is None else group, "fleet")


mount_plugins()
