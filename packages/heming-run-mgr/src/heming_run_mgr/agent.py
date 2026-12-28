"""Worker resource discovery through the authenticated run service."""

from __future__ import annotations

import json
import subprocess
from typing import TYPE_CHECKING, Any, Literal

import click

from heming.commands import PublicError
from heming.mgr.client import HemingMgrClient, HemingMgrError
from heming.mgr.config import ClientConfig

from .access import RunCommands

if TYPE_CHECKING:
    from .cli import _CliContext


_JSON = click.option("--json", "as_json", is_flag=True, help="Output JSON.")
_LIST_HINT = (
    "Run heming-run-mgr agent python-env list and select a project and environment."
)


def _identity() -> str:
    try:
        result = subprocess.run(
            ["houmao-mgr", "--print-json", "agents", "self", "identity"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=True,
        )
        identity = json.loads(result.stdout)["agent_id"]
        if (
            isinstance(identity, str)
            and identity.strip()
            and "/" not in identity
            and identity not in {".", ".."}
        ):
            return identity
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError):
        pass
    raise PublicError(
        "identity_unavailable", "Run this command inside the attached Houmao session."
    )


def _check_scope(data: dict[str, Any], cfg: ClientConfig, identity: str) -> None:
    if (
        data.get("houmao_agent_id") != identity
        or (cfg.agent_id and data.get("agent_id") != cfg.agent_id)
        or (cfg.run_id and data.get("run_id") != cfg.run_id)
    ):
        raise PublicError("inactive_binding", "Check the current worker attachment.")


def _request(
    action: Literal["show", "list", "set", "reset"],
    as_json: bool,
    project: str | None = None,
    name: str = "",
) -> None:
    current = click.get_current_context()
    if current.parent:
        as_json = as_json or current.parent.params.get("as_json", False)
    ctx: _CliContext = current.find_root().obj
    if ctx.run_dir:
        raise PublicError("invalid_request", "Use the provisioned worker binding.")
    identity = _identity()
    try:
        _, cfg = ctx.worker_binding()
        if not cfg.socket:
            raise ValueError("Missing worker socket")
        client = HemingMgrClient(cfg.socket, token=cfg.token, timeout_s=cfg.timeout_s)
        if action == "set":
            if project is None:
                catalog = client.available_python_envs(identity)
                _check_scope(catalog, cfg, identity)
                matches = [
                    row["project"]
                    for row in catalog["environments"]
                    if row["environment"] == name
                ]
                if not matches:
                    raise PublicError("unknown_environment", _LIST_HINT)
                if len(matches) != 1:
                    raise PublicError(
                        "ambiguous_environment", _LIST_HINT + " Specify --project ID."
                    )
                project = matches[0]
            data = client.set_python_env(identity, project, name)
        elif action == "list":
            data = client.available_python_envs(identity)
        elif action == "reset":
            data = client.reset_python_env(identity)
        else:
            data = client.python_env(identity)
        _check_scope(data, cfg, identity)
        if (
            "team_argv" in data
            or not isinstance(data["markdown"], str)
            or (action != "list" and type(data["available"]) is not bool)
        ):
            raise ValueError("invalid response")
    except HemingMgrError as error:
        if error.status_code in (401, 403):
            raise PublicError("access_denied", "Check the worker attachment.") from None
        if error.status_code in (400, 404, 409):
            raise PublicError("selection_rejected", _LIST_HINT) from None
        raise PublicError(
            "unavailable", "Check the current selection before retrying."
        ) from None
    except (ValueError, OSError, KeyError, TypeError, OverflowError, click.UsageError):
        raise PublicError(
            "invalid_binding", "Check the run manager binding and service version."
        ) from None

    if as_json:
        click.echo(json.dumps(data, ensure_ascii=False))
    else:
        click.echo(data["markdown"], nl=False)
    if action != "list" and not data["available"]:
        raise PublicError("environment_unavailable", _LIST_HINT)


@click.group(cls=RunCommands)
def agent() -> None:
    """Discover resources for this Houmao worker.

    Start with heming-run-mgr agent python-env. Then run heming-run-mgr
    agent task and heming-run-mgr agent how for your assignment and topics.
    Use agent how git and agent how communicate for your repository, branch,
    endpoints and contacts when enabled. Refresh after a restart or hold.
    Use agent reminders for a fresh lookup when the gateway prompts you.
    """


@agent.group("python-env", invoke_without_command=True)
@_JSON
@click.pass_context
def python_env(ctx: click.Context, as_json: bool) -> None:
    """Show the current advisory Python selection and explicit Pixi commands."""
    if ctx.invoked_subcommand is None:
        _request("show", as_json)


@python_env.command("list")
@_JSON
def environments(as_json: bool) -> None:
    """Show the bound Pixi projects, environment names and availability."""
    _request("list", as_json)


@python_env.command("set")
@click.argument("name")
@click.option("--project", help="Bound project ID. Required for ambiguous names.")
@_JSON
def select(name: str, project: str | None, as_json: bool) -> None:
    """Save this worker's preference across sessions without activating it."""
    _request("set", as_json, project, name)


@python_env.command()
@_JSON
def reset(as_json: bool) -> None:
    """Restore the prepared instance override or run default."""
    _request("reset", as_json)


@agent.group("operation")
def operation() -> None:
    """Discover, request and reconcile your organization's operations."""


def _operation(action: str, **body: Any) -> None:
    ctx: _CliContext = click.get_current_context().find_root().obj
    try:
        client, _ = ctx.worker_client()
        _, result = client.request(
            "GET" if action == "list" else "POST",
            f"/v1/operations/{action}",
            body=body or None,
            retry_transient=False,
            require_object=True,
        )
    except HemingMgrError as exc:
        raise PublicError(
            exc.error_code or "operation_failed",
            "Check operation access and request status.",
        ) from None
    click.echo(json.dumps(result, ensure_ascii=False))


@operation.command("list")
def operation_list() -> None:
    """Show current direct, mediated and unavailable operations."""
    _operation("list")


@operation.command("request")
@click.argument("name")
@click.option("--target", required=True)
@click.option("--key", required=True)
@click.option("--input", "payload", required=True)
def operation_request(name: str, target: str, key: str, payload: str) -> None:
    """Submit a JSON object to one bound operation."""
    try:
        data = json.loads(payload)
    except ValueError:
        raise click.BadParameter(
            "Expected a JSON object", param_hint="--input"
        ) from None
    _operation("request", name=name, target=target, request_key=key, input=data)


@operation.command("status")
@click.argument("key")
def operation_status(key: str) -> None:
    """Look up your own request with its original key."""
    _operation("status", request_key=key)


@operation.command("release")
@click.argument("key")
def operation_release(key: str) -> None:
    """Return your own quiescent host slot using its original request key."""
    _operation("release", request_key=key)
