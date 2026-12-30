"""Run-local administration commands for a Heming support container."""

from __future__ import annotations

import json
import sys
from copy import deepcopy
from typing import Any

import click

from heming.plugins import PluginError, managed_registry, using_registry
from heming.providers.engine import deliver, execute
from heming.providers.session import Blocked, Paths, supervisor

from . import __version__


class _Manager(click.Group):
    def main(self, *args: Any, **kwargs: Any) -> Any:
        argv = kwargs.get("args", args[0] if args else sys.argv[1:])
        structured = isinstance(argv, (list, tuple)) and "--json" in argv
        try:
            # Commands registered for one invocation must never persist on the
            # process-wide command tree (including nested command groups).
            manager = deepcopy(self)
            with using_registry(managed_registry([])):
                if not structured:
                    return click.Group.main(manager, *args, **kwargs)
                kwargs["standalone_mode"] = False
                status = click.Group.main(manager, *args, **kwargs)
            if status:
                raise SystemExit(status)
        except (
            Blocked,
            PluginError,
            OSError,
            ValueError,
            KeyError,
            TypeError,
            click.ClickException,
        ) as error:
            code = error.code if isinstance(error, Blocked) else "invalid_request"
            click.echo(
                json.dumps(
                    {"schema_version": 2, "outcome": "blocked", "error_code": code}
                )
                if structured
                else code
            )
            raise SystemExit(1) from None


def _registration(
    ctx: click.Context, param: click.Parameter, value: str | None
) -> str | None:
    if value and not ctx.resilient_parsing:
        ctx.obj = value
        paths = _selected()
        ctx.meta["paths"] = paths
        if paths.registry is not None:
            ctx.with_resource(using_registry(paths.registry))
            assert isinstance(ctx.command, click.Group)
            paths.registry.mount_cli_plugins("support", ctx.command)
    return value


@click.group(cls=_Manager)
@click.version_option(__version__)
@click.option(
    "--registration",
    metavar="ID",
    callback=_registration,
    is_eager=True,
    help="Select the immutable run registration.",
)
@click.pass_context
def main(ctx: click.Context, registration: str | None) -> None:
    """Operate shared providers and reconcile one selected run."""
    ctx.obj = registration


def _selected() -> Paths:
    ctx = click.get_current_context()
    if isinstance(paths := ctx.meta.get("paths"), Paths):
        return paths
    registration = ctx.obj
    if not registration:
        raise Blocked("registration_required")
    return Paths.selected(registration, cli=True)


@main.command("service-grant")
@click.option("--file", type=click.Path(exists=True, dir_okay=False), required=True)
@click.option("--attest-revoked", is_flag=True)
def service_grant_receipt(file: str, attest_revoked: bool) -> None:
    """Verify a private service export or attest external revocation after checking it."""
    from pathlib import Path

    from heming.providers.task_grants import ServiceGrant, service_receipt

    path = Path(file)
    grant = ServiceGrant.model_validate_json(path.read_bytes())
    click.echo(json.dumps(service_receipt(path, grant, revoked=attest_revoked)))


@main.command()
def serve() -> None:
    """Start installation-wide private supervision from the verified deployment."""
    from .runtime.supervisor import serve as run_supervisor

    run_supervisor()


@main.command()
@click.option("--json", "as_json", is_flag=True)
def ready(as_json: bool) -> None:
    """Verify provisioning readiness for the shared installation."""
    click.echo(json.dumps(supervisor("ready"), indent=None if as_json else 2))


@main.group()
def run() -> None:
    """Prepare, confirm, export, or retire a single registered run."""


def _register(group: click.Group, verb: str, kind: str | None = None) -> None:
    def action(as_json: bool, identifier: str | None = None) -> None:
        scope = f"{kind}:{identifier}" if identifier else "run"
        if (
            not click.get_current_context().obj
            and verb in {"doctor", "status"}
            and not kind
        ):
            click.echo(
                json.dumps(
                    supervisor("ready" if verb == "doctor" else "status"),
                    indent=None if as_json else 2,
                )
            )
            return
        receipt = execute(verb, scope, _selected())
        click.echo(receipt.model_dump_json(indent=None if as_json else 2))
        if receipt.outcome != "ok":
            raise click.exceptions.Exit(1)

    command = click.option(
        "--json", "as_json", is_flag=True, help="Print one compact JSON receipt."
    )(action)
    if kind and verb != "list":
        command = click.argument("identifier")(command)
    help_text = {
        "doctor": "Check request identity, base services, and supervision.",
        "prepare": "Stage selected provider resources before worker startup.",
        "activate": "Confirm live dependencies and export the prepared selection.",
        "plan": "List missing prerequisites without modifying services.",
        "apply": "Reconcile selected resources and activate requested services.",
        "verify": "Confirm selected identities against native state.",
        "export": "Publish a verified selection for worker deployment.",
        "status": "Inspect current service state and pending bindings.",
        "list": f"List selected {kind}s.",
        "show": f"Inspect one {kind} and its bindings.",
        "retire": "Revoke one member's access after checking active work.",
        "logs": "Locate the restricted service log.",
        "restart": "Restart an owned service when safe.",
    }
    group.command(name=verb, help=help_text[verb])(command)


for _verb in ("doctor", "status"):
    _register(main, _verb)
for _verb in ("plan", "prepare", "activate", "apply", "verify", "export", "retire"):
    _register(run, _verb)

for _kind, _commands in {
    "agent": ("list", "show", "apply", "verify", "export", "retire"),
    "service": ("list", "status", "verify", "logs", "restart"),
}.items():
    _group = click.Group(_kind)
    main.add_command(_group)
    for _verb in _commands:
        _register(_group, _verb, _kind)


@main.group()
def operator() -> None:
    """Use the run's private operator bindings from the support container."""


def _dispatch(command: str, as_json: bool) -> None:
    result = deliver(command, sys.stdin.read(), _selected())
    click.echo(json.dumps(result, indent=None if as_json else 2))
    if result["outcome"] != "ok":
        raise click.exceptions.Exit(1)


@operator.command("send")
@click.option("--json", "as_json", is_flag=True)
def send(as_json: bool) -> None:
    """Submit an addressed notice from the run service on standard input."""
    _dispatch("send", as_json)


@operator.command("inbox")
@click.option("--json", "as_json", is_flag=True)
def inbox(as_json: bool) -> None:
    """Inspect one page of directed operator traffic without consuming it."""
    _dispatch("inbox", as_json)


@operator.command("retire")
@click.option("--json", "as_json", is_flag=True)
def retire(as_json: bool) -> None:
    """Withdraw only run-owned operator access at closeout."""
    receipt = execute("retire", "operator", _selected())
    click.echo(receipt.model_dump_json(indent=None if as_json else 2))
    if receipt.outcome != "ok":
        raise click.exceptions.Exit(1)


if __name__ == "__main__":
    main()
