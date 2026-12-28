"""Generic worker-facing chat, Git, peer discovery, mail rendering, and skill commands."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Literal
from uuid import UUID, uuid4

import click

from heming.worker.chat import ChatRoute, exchange
from heming.worker.git_cred import (
    format_git_credential,
    git_ssh,
    parse_credential_query,
    resolve_git_credential,
)
from heming.worker.mail_loop import (
    DEFAULT_RENDERER_RELPATH,
    MAIL_FAMILY_ALIASES,
    MEMBERS_FILE_ENV_VAR,
    PLAN_DIR_ENV_VAR,
    PeerMail,
    discover,
    render_message,
    resolve_members_file,
    resolve_plan_dir,
)
from heming.worker.skills import (
    MAIL_HANDLER_SKILL_NAME,
    export_notifier_appendix,
    export_skill,
    list_bundled_skills,
    load_mail_notifier_appendix,
)

from .discovery import discover as discover_guidance

CONTEXT_ENV_VAR = "HEMING_CONTEXT"


def _resolve_context_path(ctx: click.Context, explicit: Path | None) -> Path:
    parent_context = ctx.obj.get("context_path") if isinstance(ctx.obj, dict) else None
    resolved = explicit or parent_context or os.environ.get(CONTEXT_ENV_VAR)
    if not resolved:
        raise click.UsageError(
            f"A provisioned --context or {CONTEXT_ENV_VAR} is required", ctx=ctx
        )
    return Path(resolved)


def _echo_json(payload: Any, *, indent: int | None = None) -> None:
    click.echo(json.dumps(payload, indent=indent, default=str))


def _context_option(func: Any) -> Any:
    return click.option(
        "--context",
        "context_path",
        type=click.Path(path_type=Path),
        default=None,
        help=f"Path to the provisioned participant context (or {CONTEXT_ENV_VAR}).",
    )(func)


@click.group("git")
def git() -> None:
    """Authenticate Git transports with the provisioned repository grant."""


@click.command("task")
@click.option(
    "--json", "as_json", is_flag=True, help="Include scope and revision metadata."
)
def task_cmd(as_json: bool) -> None:
    """Retrieve the current assignment and run controls."""
    discover_guidance("task", topic=None, as_json=as_json)


@click.command("reminders")
@click.option(
    "--json", "as_json", is_flag=True, help="Show ordered reminder blocks and scope."
)
def reminders_cmd(as_json: bool) -> None:
    """Read the latest reminders and current controls without starting work."""
    discover_guidance("reminders", topic=None, as_json=as_json)


@click.command("how")
@click.argument("topic", required=False)
@click.option(
    "--json", "as_json", is_flag=True, help="Include scope and revision metadata."
)
def how_cmd(topic: str | None, as_json: bool) -> None:
    """List available capabilities or get current commands for TOPIC."""
    discover_guidance("topics", topic=topic, as_json=as_json)


@click.group(
    "chat", help="Read or send shared messages through your managed CCCC session."
)
def chat_group() -> None:
    """Use the current worker attachment for chat."""


def _chat_route(action: str) -> ChatRoute:
    from .discovery import query

    response = query("topics", topic="communicate")
    channel = response["blocks"][-1]["content"]["channels"].get("cccc")
    setup_report = response["phase"] == "prepared" and action == "report"
    if not channel or (action not in channel["operations"] and not setup_report):
        raise click.ClickException("No current CCCC permission for this operation")
    return ChatRoute(
        response["agent_id"],
        channel["gateway_incarnation"],
        channel["instance"],
        tuple(channel["peers"].values()),
    )


@chat_group.command("read")
@click.option("--limit", type=click.IntRange(1, 100), default=50, show_default=True)
@click.option(
    "--handle", help="Retrieve the complete body for this history or inbox handle."
)
def chat_read_cmd(limit: int, handle: str | None) -> None:
    """Read non-consuming previews or retrieve a full message by handle."""
    try:
        result = exchange(_chat_route("read"), "read", limit=limit, handle=handle)
    except (OSError, ValueError, TypeError, RuntimeError, KeyError) as exc:
        raise click.ClickException(str(exc)) from None
    _echo_json(result)


@chat_group.command("send")
@click.option(
    "--to",
    "recipients",
    default="all",
    show_default=True,
    help="Comma-separated peers, all for peers only, or admin-operator alone.",
)
@click.option("--text", required=True, help="Shared message text.")
def chat_send_cmd(recipients: str, text: str) -> None:
    """Send once to explicit peers or to the operator."""
    try:
        action = "report" if recipients.strip() == "admin-operator" else "send"
        result = exchange(_chat_route(action), "send", recipients.split(","), text)
    except (OSError, ValueError, TypeError, RuntimeError, KeyError) as exc:
        raise click.ClickException(str(exc)) from None
    _echo_json(result)


@click.command("peers")
@_context_option
@click.option(
    "--members-file",
    type=click.Path(path_type=Path),
    default=None,
    envvar=MEMBERS_FILE_ENV_VAR,
    help="Path to the published members.json roster.",
)
@click.pass_context
def peers_cmd(
    ctx: click.Context,
    context_path: Path | None,
    members_file: Path | None,
) -> None:
    """List all currently enrolled reachable peers except yourself."""
    resolved_context = _resolve_context_path(ctx, context_path)
    try:
        resolved_members = resolve_members_file(members_file)
        roster, own, peers = discover(resolved_context, resolved_members)
    except (OSError, ValueError, KeyError) as exc:
        raise click.ClickException(f"Peer discovery: {exc}") from None
    _echo_json(
        {
            "run_id": roster.run_id,
            "self": own.agent_id,
            "peers": [member.model_dump() for member in peers],
        },
        indent=2,
    )


@click.command("render")
@click.argument("family", type=click.Choice(tuple(MAIL_FAMILY_ALIASES.keys())))
@_context_option
@click.option(
    "--members-file",
    type=click.Path(path_type=Path),
    default=None,
    envvar=MEMBERS_FILE_ENV_VAR,
    help="Path to the published members.json roster.",
)
@click.option(
    "--plan-dir",
    type=click.Path(path_type=Path),
    default=None,
    envvar=PLAN_DIR_ENV_VAR,
    help="Path to the plan directory containing specs/comms/renderers/peer-mail.md.j2.",
)
@click.option("--to", "recipient", required=True, help="Recipient agent ID from peers.")
@click.option("--text", required=True, help="Message body.")
@click.option(
    "--handoff-id",
    type=click.UUID,
    default=None,
    help="Original handoff UUID for a reply.",
)
@click.option("--commit", default=None, help="Full lowercase 40-character Git SHA.")
@click.option("--receipt", default=None, help="Optional artifact or run receipt path.")
@click.pass_context
def render_cmd(
    ctx: click.Context,
    family: Literal["question", "result", "finding"],
    context_path: Path | None,
    members_file: Path | None,
    plan_dir: Path | None,
    recipient: str,
    text: str,
    handoff_id: UUID | None,
    commit: str | None,
    receipt: str | None,
) -> None:
    """Render a typed peer-mail Markdown body from the configured template."""
    resolved_context = _resolve_context_path(ctx, context_path)
    try:
        resolved_members = resolve_members_file(members_file)
        resolved_plan = resolve_plan_dir(plan_dir)
        roster, own, peers = discover(resolved_context, resolved_members)
    except (OSError, ValueError, KeyError) as exc:
        raise click.ClickException(f"Peer mail: {exc}") from None
    if not any(member.agent_id == recipient for member in peers):
        raise click.UsageError("Recipient must be a current enrolled peer", ctx=ctx)
    if family == "result" and handoff_id is None:
        raise click.UsageError("A reply requires the request's --handoff-id", ctx=ctx)
    try:
        message = PeerMail(
            schema_id=MAIL_FAMILY_ALIASES[family],
            run_id=roster.run_id,
            task_id=roster.task_id,
            handoff_id=handoff_id or uuid4(),
            sender=own.agent_id,
            recipient=recipient,
            text=text,
            commit=commit,
            receipt=receipt,
        )
        rendered = render_message(message, resolved_plan / DEFAULT_RENDERER_RELPATH)
    except (OSError, ValueError, KeyError) as exc:
        raise click.ClickException(f"Peer mail: {exc}") from None
    click.echo(rendered, nl=False)


@git.command("credential")
@click.argument("credential_file", type=click.Path(path_type=Path))
@click.argument("operation", default="get", required=False)
def git_credential_cmd(credential_file: Path, operation: str) -> None:
    """Answer Git's exact HTTP(S) repository request with credential.useHttpPath=true."""
    try:
        query = parse_credential_query(sys.stdin)
        resolved = resolve_git_credential(credential_file, operation, query)
    except (OSError, TypeError, ValueError):
        raise click.ClickException("Unable to use Git grant") from None
    if resolved is not None:
        username, password = resolved
        click.echo(format_git_credential(username, password), nl=False)


@git.command("ssh", context_settings={"ignore_unknown_options": True})
@click.argument("credential_file", type=click.Path(path_type=Path))
@click.argument("arguments", nargs=-1, type=click.UNPROCESSED)
def git_ssh_cmd(credential_file: Path, arguments: tuple[str, ...]) -> None:
    """Use a pinned host key and scoped SSH grant with Git's ssh.variant=ssh."""
    try:
        status = git_ssh(credential_file, arguments)
    except (OSError, TypeError, ValueError):
        raise click.ClickException("Unable to use Git SSH grant") from None
    if status:
        raise click.exceptions.Exit(status)


@click.group("skills")
def skills_group() -> None:
    """Inspect and export packaged Houmao fleet skills and mail-notifier prompts."""


@skills_group.command("list")
def skills_list_cmd() -> None:
    """List bundled skill names packaged with ``heming``."""
    _echo_json({"skills": list(list_bundled_skills())})


@skills_group.command("export")
@click.argument("destination", type=click.Path(path_type=Path))
@click.option(
    "--skill",
    "skill_name",
    default=MAIL_HANDLER_SKILL_NAME,
    show_default=True,
    help="Bundled skill name to materialize.",
)
@click.option(
    "--overwrite",
    is_flag=True,
    default=False,
    help="Overwrite an existing exported skill directory.",
)
def skills_export_cmd(destination: Path, skill_name: str, overwrite: bool) -> None:
    """Export one bundled skill directory for ``houmao-mgr --with-skill``."""
    try:
        exported = export_skill(destination, skill_name=skill_name, overwrite=overwrite)
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from None
    _echo_json(
        {
            "skill": skill_name,
            "path": str(exported),
            "skill_md": str(exported / "SKILL.md"),
        }
    )


@skills_group.command("notifier-appendix")
@click.option(
    "--output",
    "output_path",
    type=click.Path(path_type=Path),
    default=None,
    help="Optional file path to write the packaged notifier appendix Markdown.",
)
@click.option(
    "--overwrite",
    is_flag=True,
    default=False,
    help="Overwrite an existing output file.",
)
def skills_notifier_appendix_cmd(output_path: Path | None, overwrite: bool) -> None:
    """Print or export the packaged Houmao ``unread_only`` mail-notifier appendix."""
    try:
        if output_path is not None:
            written = export_notifier_appendix(output_path, overwrite=overwrite)
            _echo_json({"path": str(written)})
            return
        click.echo(load_mail_notifier_appendix())
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from None
