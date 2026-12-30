"""Installed host operator CLI with dynamic ``heming.cli.host`` plugin mounting."""

from __future__ import annotations

import json
import re
from pathlib import Path

import click

from heming.commands import ManagerGroup, PublicError, commands, mount_cli_plugins

from .containers import container
from .resource_cli import resource
from .service_cli import participant, task_service


@click.group("heming-host-mgr", cls=ManagerGroup)
@click.version_option(package_name="heming-host-mgr")
def main() -> None:
    """Operate Heming fleet deployments, support services, and isolated runs."""


@main.command()
@click.option(
    "--config",
    type=click.Path(path_type=Path),
    required=True,
    help="Standalone resource checklist in YAML.",
)
@click.option(
    "--only",
    multiple=True,
    metavar="NAME",
    help="Check this declared name only. Repeat for multiple checks.",
)
@click.option("--json", "as_json", is_flag=True, help="Emit one redacted JSON report.")
def doctor(config: Path, only: tuple[str, ...], as_json: bool) -> None:
    """Check declared host resources without starting a run or contacting workers."""
    from .doctor import diagnose

    diagnose(config, only, as_json)


@main.group()
def run() -> None:
    """Prepare, qualify, and operate logical runs."""


@run.command("prepare-python")
@click.option(
    "--host-config",
    type=click.Path(path_type=Path),
    help="Use the protected account selection from this staging target.",
)
@click.option("--run-dir", type=click.Path(path_type=Path), required=True)
@click.option(
    "--json", "as_json", is_flag=True, help="Emit compact project identities."
)
def run_prepare_python(run_dir: Path, as_json: bool, host_config: Path | None) -> None:
    """Install the bound per-run Pixi project and verify shared projects.

    Run after binding and before support stage. An identical retry verifies
    the receipt and leaves worker changes intact.
    \f

    Parameters
    ----------
    run_dir : Path
        Absolute target fleet run root.
    as_json : bool
        Emit compact JSON on stdout.
    """
    from .python_prepare import prepare_python
    from .support_inputs import Blocked

    try:
        result = prepare_python(run_dir, host_config)
    except Blocked as exc:
        reason = str(exc)
        if not re.fullmatch(r"[a-zA-Z0-9_, -]{1,120}", reason):
            reason = "check the bound run, template and project permissions"
        raise PublicError("python_preparation_blocked", reason) from None
    except (OSError, ValueError, RuntimeError, LookupError, TypeError):
        raise PublicError(
            "invalid_python_project",
            "Verify the run binding, named template and project permissions.",
        ) from None
    click.echo(json.dumps(result, sort_keys=True, indent=None if as_json else 2))


@main.group()
def operator() -> None:
    """Inspect or authorize run-owned notices."""


@main.group()
def support() -> None:
    """Deploy shared support and operate one scoped registration."""


@support.command("stage")
@click.option(
    "--run-dir",
    type=click.Path(path_type=Path),
    required=True,
    help="Absolute bound fleet run root.",
)
@click.option(
    "--host-config",
    type=click.Path(path_type=Path),
    required=True,
    help="Private target YAML or JSON file.",
)
@click.option(
    "--dry-run",
    is_flag=True,
    help="Preview without writing files, reading credentials or making live calls.",
)
@click.option("--json", "as_json", is_flag=True, help="Emit a compact redacted plan.")
def support_stage(
    run_dir: Path, host_config: Path, dry_run: bool, as_json: bool
) -> None:
    """Stage a bound fleet run for subsequent provider preparation.

    Compare guide digests in the preview. Restage changed instructions under a
    fresh run and registration to preserve the existing deployment.
    \f

    Parameters
    ----------
    run_dir, host_config : Path
        Absolute run and placement inputs.
    dry_run, as_json : bool
        Preview-only and structured output options.
    """
    from subprocess import SubprocessError

    from .staging import deploy
    from .support_inputs import Blocked

    try:
        result = deploy(run_dir, host_config, dry_run=dry_run)
    except Blocked as exc:
        reason = str(exc)
        if not re.fullmatch(r"[a-zA-Z0-9_, -]{1,105}", reason):
            reason = "check protected references and absolute paths"
        raise PublicError("stage_blocked", f"Check fleet inputs ({reason}).") from None
    except (ValueError, RuntimeError, OSError, LookupError, TypeError, SubprocessError):
        raise PublicError(
            "invalid_stage",
            "Verify the run binding, target settings, release and prepared project.",
        ) from None
    click.echo(json.dumps(result, sort_keys=True, indent=None if as_json else 2))


@main.group()
def persona() -> None:
    """Manage local persona files and render Markdown or peer cards."""


def _campaign(args: list[str]) -> int:
    from .campaign import main as execute

    return execute(args)


def _provider(args: list[str]) -> int:
    from .support import main as execute

    return execute(args)


def _persona(args: list[str]) -> int:
    from .persona import main as execute

    return execute(args)


def _control(args: list[str]) -> int:
    from .support_control import main as execute

    return execute(args[1:])


commands(
    persona,
    _persona,
    ["create", "read", "update", "delete", "render", "peer-card"],
)
commands(
    run,
    _campaign,
    [
        "init-manifest",
        "start",
        "status",
        "pause",
        "resume",
        "health",
        "audit",
        "canary",
        "release-gate",
        "registry",
        "drain",
        "stop",
    ],
)
commands(run, _control, ["control"])
commands(
    support,
    _provider,
    ["up", "prepare", "provision", "mounts", "attach", "inspect", "assess", "down"],
)
commands(operator, _provider, ["announce", "notice-status", "operator-inbox"])
main.add_command(container)
main.add_command(resource)
main.add_command(task_service)
main.add_command(participant)


def mount_plugins() -> list[str]:
    """Mount all installed ``heming.cli.host`` CLI extension plugins onto ``main``.

    Returns
    -------
    list of str
        Names of plugins successfully mounted.
    """
    return mount_cli_plugins(main, "host")


mount_plugins()

if __name__ == "__main__":
    main()
