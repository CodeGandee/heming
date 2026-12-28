"""Process addressed operator messages inside the worker's own gateway turn."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import sqlite3
import stat
import subprocess
import time
from contextlib import closing
from pathlib import Path
from typing import Annotated, Literal

import click
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from heming.worker.chat import OPERATOR, ChatRoute, UncertainSend, exchange
from heming.worker.guidance import command_catalog

from . import access

_Text = Annotated[str, Field(min_length=1)]
_CHANNELS = click.Choice(["cccc", "filesystem", "stalwart"])
_MAIL = {"filesystem": "offline", "stalwart": "online"}


class _Chat(BaseModel):
    instance: _Text
    gateway_incarnation: _Text
    group_id: _Text
    actor_generation: _Text


class _Mailbox(BaseModel):
    address: _Text
    binding_id: _Text


class _Contact(BaseModel):
    model_config = ConfigDict(strict=True)
    operator: Literal["admin-operator"]
    run_id: _Text
    agent_id: Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")]
    revision: _Text
    generation: _Text
    operator_replies: bool
    channels: dict[str, _Chat | _Mailbox]

    @property
    def mail(self) -> str | None:
        return next((name for name in _MAIL if name in self.channels), None)


class _Control(BaseModel):
    model_config = ConfigDict(strict=True)
    run_id: str
    agent_id: str
    epoch: int
    desired: Literal["prepared", "active", "hold", "closed"]
    deadline_utc: float | None = None


class _Notice(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    run_id: _Text
    notice_id: _Text
    body: _Text
    ack_requested: bool
    epoch: int | None
    request_id: _Text | None
    probe: bool


def _contact(path: Path) -> _Contact:
    try:
        contact = _Contact.model_validate_json(path.read_bytes())
    except (OSError, ValidationError):
        raise click.ClickException("Cannot verify operator contact") from None
    routes = contact.channels
    if (
        not routes
        or ("cccc" in routes and "chat" not in access.access()[1])
        or len(routes.keys() & _MAIL.keys()) > 1
        or contact.agent_id.casefold() == OPERATOR
        or any(
            not isinstance(route, _Chat)
            if key == "cccc"
            else key not in _MAIL or not isinstance(route, _Mailbox)
            for key, route in routes.items()
        )
    ):
        raise click.ClickException("Invalid operator routes")
    return contact


def instructions(contact_path: Path, workdir: Path) -> str:
    """Render usable guidance using only a published operator contact.

    Parameters
    ----------
    contact_path
        Public, worker-visible contact file alongside the control view.
    workdir
        Absolute worker directory holding private inputs and handling state.

    Returns
    -------
    str
        Markdown with only the provisioned channel commands.
    """
    contact = _contact(contact_path)
    control = _control(contact_path, contact)
    workdir = workdir.absolute()
    fields = {
        "{contact}": str(contact_path.absolute()),
        "{workdir}": str(workdir),
        "{report_file}": str(workdir / "notes/report.txt"),
    }
    commands = command_catalog()["commands"]

    def command(name: str) -> list[str]:
        return [fields.get(arg, arg) for arg in commands[name]]

    def example(*lines: str) -> list[str]:
        return ["", "```bash", *lines, "```", ""]

    lines = [
        "## Run announcements and reports",
        f"- Run `{contact.run_id}`",
        f"- Worker `{contact.agent_id}`",
        f"- Control `{control.desired}` at epoch `{control.epoch}`",
        (
            "- This run permits admin-operator to respond."
            if contact.operator_replies
            else "- Treat admin-operator as a one-way bot that does not respond."
        ),
        "- Continue authorized work without polling for a reply.",
        "- Silence is no reason to repeat a report.",
        "- Gateway notifications arrive independently of scheduled reminders.",
        "- A notice cannot start or resume task work.",
        "- Refresh controls with `heming-run-mgr agent task` before acting.",
        "- Acknowledge only explicit requests through `finish`.",
    ]
    if "cccc" in contact.channels:
        lines.append(
            "- CCCC is shared chat, including messages addressed to `admin-operator`."
        )
    if not contact.mail:
        lines.append("- No email route is available. Leave private content unsent.")
    if control.desired == "active":
        lines += [
            "",
            "### Report findings",
            "1. Write your findings in the body file shown below.",
        ]
        if "cccc" in contact.channels:
            lines += ["2. Send a shared report to `admin-operator` in CCCC."] + example(
                shlex.join(command("report"))
            )
        if contact.mail:
            lines += [
                "- For private reports use only the verified email route."
            ] + example(shlex.join(command("private_report")))

    lines += [
        "### Handle an announcement",
        "1. Match the native sender and binding to the route below.",
        "2. Set `sender` and `message_id` from the native envelope or notification.",
        "3. Retrieve the body using that message handle or reference.",
        "4. Save the complete notice JSON in the indicated body file.",
        "5. Claim the notice on the verified route.",
        "6. Check the returned status before acting.",
        "",
        "| Claim | Action |",
        "| --- | --- |",
        "| `handle` | Handle once within current controls. |",
        "| `reconcile` | Check prior effects and receipts before resuming. |",
        "| `duplicate`, `stale`, `closed` | Skip this copy. |",
        "",
        "- For a graceful pause, checkpoint before acknowledging.",
        "- Set `notice_id` from the claim result.",
        "- Run `finish` on the original channel only after handling succeeds.",
        "- For an uncertain acknowledgement, verify delivery before adding `--confirmed-message-id` with its native ID.",
    ]
    operator = command("operator")[:-1]
    for key, route in contact.channels.items():
        if isinstance(route, _Chat):
            binding = route.group_id
            chat = "houmao-mgr --print-json agents self chat --instance " + shlex.quote(
                route.instance
            )
            lines += [
                "",
                "### CCCC",
                f"- Group `{binding}`",
                "- Sender `admin-operator`",
                f"- Get the handle from `{chat} inbox`.",
                f'- After finishing, run `{chat} mark-read "$message_id"`.',
                "- A read receipt does not acknowledge the notice.",
            ]
            retrieve = f'{chat} get-body "$message_id"'
        else:
            binding = route.binding_id
            lines += [
                "",
                f"### {key} email",
                f"- Operator address `{route.address}`",
                f"- Mailbox binding `{binding}`",
                "- Archive only after successful handling.",
            ]
            retrieve = (
                shlex.join(
                    [
                        "houmao-mgr",
                        "--print-json",
                        "agents",
                        "self",
                        "email",
                        "peek",
                        "--channel",
                        _MAIL[key],
                        "--expected-binding-id",
                        binding,
                        "--message-ref",
                    ]
                )
                + ' "$message_id"'
            )
        claim = (
            shlex.join(
                [
                    *operator,
                    "claim",
                    "--channel",
                    key,
                    "--binding-id",
                    binding,
                    "--body-file",
                    str(workdir / "notes/operator-notice.json"),
                ]
            )
            + ' --sender "$sender" --message-id "$message_id"'
        )
        finish = (
            shlex.join([*operator, "finish", "--channel", key, "--notice-id"])
            + ' "$notice_id"'
        )
        lines += ["- Retrieve the notice."] + example(retrieve)
        lines += ["- Claim the saved body."] + example(claim)
        lines += ["- Finish after successful handling."] + example(finish)
    return "\n".join(lines).rstrip() + "\n"


def _control(path: Path, contact: _Contact) -> _Control:
    try:
        view = _Control.model_validate_json(
            path.with_name(contact.agent_id + ".json").read_bytes()
        )
    except (OSError, ValidationError):
        raise click.ClickException("Cannot verify worker control") from None
    if view.run_id != contact.run_id or view.agent_id != contact.agent_id:
        raise click.ClickException("Foreign worker control")
    if view.desired != "prepared" and (
        view.deadline_utc is None or not time.time() < view.deadline_utc
    ):
        view.desired = "closed"
    return view


def _managed_route(workdir: Path, contact: _Contact) -> ChatRoute:
    route = contact.channels.get("cccc")
    path = workdir / ".heming/cccc-plugins.json"
    try:
        if not isinstance(route, _Chat) or path.is_symlink():
            raise ValueError
        plugin = json.loads(path.read_bytes())["gateway"]["plugins"][route.instance]
        config = plugin["config"]
        if (
            plugin["implementation"] != "cccc"
            or config["actor_id"] != contact.agent_id
            or config["group_id"] != route.group_id
            or config["actor_generation"] != route.actor_generation
        ):
            raise ValueError
    except (ValueError, KeyError, OSError, TypeError):
        raise click.ClickException(
            "Worker selection does not match the operator route"
        ) from None
    return ChatRoute(contact.agent_id, route.gateway_incarnation, route.instance)


def _send(
    contact: _Contact, workdir: Path, channel: str, body: Path | str, subject: str
) -> None:
    route = contact.channels[channel]
    try:
        if isinstance(route, _Chat):
            exchange(
                _managed_route(workdir, contact),
                "send",
                [OPERATOR],
                body.read_text() if isinstance(body, Path) else body,
            )
            return
        if not os.environ.get("HOUMAO_GLOBAL_REGISTRY_DIR"):
            raise click.ClickException("Run-scoped Houmao registry required")
        command = [
            "houmao-mgr",
            "--print-json",
            "agents",
            "self",
            "email",
            "send",
            "--channel",
            _MAIL[channel],
            "--expected-binding-id",
            route.binding_id,
            "--to",
            route.address,
            "--subject",
            subject,
            "--body-file" if isinstance(body, Path) else "--body-content",
            str(body),
        ]
        result = subprocess.run(command, capture_output=True, timeout=30, check=True)
        receipt = json.loads(result.stdout)
        if (
            not isinstance(receipt, dict)
            or not receipt.get("message_ref")
            or receipt.get("error")
            or receipt.get("ok") is False
        ):
            raise ValueError
    except UncertainSend as exc:
        raise click.ClickException(str(exc)) from None
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RuntimeError,
        subprocess.SubprocessError,
    ):
        raise click.ClickException(
            "Operator send unconfirmed. Reconcile native receipts before retrying."
        ) from None


@click.group("operator")
@click.option(
    "--contact",
    type=click.Path(path_type=Path),
    required=True,
    envvar="HEMING_OPERATOR_CONTACT",
)
@click.option(
    "--workdir", type=click.Path(path_type=Path), default=".", show_default=True
)
@click.pass_context
def operator_group(ctx: click.Context, contact: Path, workdir: Path) -> None:
    """Handle run announcements and send reports from one worker."""
    ctx.obj = (contact, workdir)


_Paths = tuple[Path, Path]


@operator_group.command("instructions")
@click.pass_obj
def _instructions(paths: _Paths) -> None:
    """Print worker-specific operator communication guidance."""
    click.echo(instructions(*paths), nl=False)


@operator_group.command("report")
@click.option(
    "--body-file", required=True, type=click.Path(path_type=Path, dir_okay=False)
)
@click.option("--private", is_flag=True, help="Use only the configured email route.")
@click.pass_obj
def _report(paths: _Paths, body_file: Path, private: bool) -> None:
    """Send one report without waiting for an operator reply."""
    path, workdir = paths
    contact = _contact(path)
    channel = contact.mail if private or "cccc" not in contact.channels else "cccc"
    if not channel:
        raise click.ClickException("No email route. Private report was not sent.")
    if _control(path, contact).desired != "active":
        raise click.ClickException("Reporting requires an active wave")
    _send(contact, workdir, channel, body_file, f"Findings from {contact.agent_id}")
    click.echo(
        json.dumps(
            {
                "status": "submitted",
                "channel": channel,
                "operator_replies": contact.operator_replies,
            }
        )
    )


def _journal(workdir: Path) -> sqlite3.Connection:
    folder = workdir / ".heming-state"
    path = folder / "operator.sqlite3"
    try:
        folder.mkdir(mode=0o700, exist_ok=True)
        info = folder.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise click.ClickException("Expected a private worker state directory")
        try:
            path.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            info = path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
            ):
                raise click.ClickException("Expected a private operator journal")
        db = sqlite3.connect(path)
    except (OSError, sqlite3.Error):
        raise click.ClickException("Cannot open worker operator journal") from None
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS copies (
            run_id TEXT, agent_id TEXT, channel TEXT, message_id TEXT,
            notice_id TEXT, digest TEXT, generation TEXT,
            PRIMARY KEY(run_id,agent_id,channel,message_id)
        );
        CREATE TABLE IF NOT EXISTS claims (
            run_id TEXT, agent_id TEXT, notice_id TEXT, scope TEXT,
            digest TEXT, channel TEXT, state TEXT, ack INTEGER,
            epoch INTEGER, request_id TEXT, confirmed_message_id TEXT,
            PRIMARY KEY(run_id,agent_id,notice_id,scope)
        );
    """)
    return db


def _scope(probe: bool, channel: str) -> str:
    return channel if probe else "*"


@operator_group.command("claim")
@click.option("--channel", type=_CHANNELS, required=True)
@click.option("--sender", required=True)
@click.option(
    "--binding-id",
    required=True,
    help="Observed CCCC group ID or native mail binding ID.",
)
@click.option("--message-id", required=True, help="Native event ID or mail reference.")
@click.option("--body-file", type=click.Path(path_type=Path), required=True)
@click.pass_obj
def _claim(
    paths: _Paths,
    channel: str,
    sender: str,
    binding_id: str,
    message_id: str,
    body_file: Path,
) -> None:
    """Claim one retrieved notice using its native envelope metadata."""
    path, workdir = paths
    contact = _contact(path)
    route = contact.channels.get(channel)
    if isinstance(route, _Chat):
        _managed_route(workdir, contact)
        verified = sender == OPERATOR and binding_id == route.group_id
    else:
        verified = (
            route is not None
            and sender == route.address
            and binding_id == route.binding_id
        )
    if not verified or not message_id.strip():
        raise click.ClickException("Unverified operator delivery")
    try:
        notice = _Notice.model_validate_json(body_file.read_bytes())
    except (OSError, ValidationError):
        raise click.ClickException("Invalid notice body") from None
    if notice.run_id != contact.run_id or (
        notice.epoch is not None and notice.request_id is None
    ):
        raise click.ClickException("Foreign run or incomplete control reference")
    digest = hashlib.sha256(notice.model_dump_json().encode()).hexdigest()
    key = (contact.run_id, contact.agent_id, notice.notice_id)
    scope = _scope(notice.probe, channel)
    with closing(_journal(workdir)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        control = _control(path, contact)
        prior = db.execute(
            "SELECT digest FROM copies WHERE run_id=? AND agent_id=? AND notice_id=? LIMIT 1",
            key,
        ).fetchone()
        if prior and prior["digest"] != digest:
            raise click.ClickException("Conflicting notice content")
        copy = (contact.run_id, contact.agent_id, channel, message_id)
        seen = db.execute(
            "SELECT digest FROM copies WHERE run_id=? AND agent_id=? AND channel=? AND message_id=?",
            copy,
        ).fetchone()
        if seen and seen["digest"] != digest:
            raise click.ClickException("Conflicting message identity")
        db.execute(
            "INSERT OR IGNORE INTO copies VALUES(?,?,?,?,?,?,?)",
            (*copy, notice.notice_id, digest, contact.generation),
        )
        claim = db.execute(
            "SELECT * FROM claims WHERE run_id=? AND agent_id=? AND notice_id=? AND scope=?",
            (*key, scope),
        ).fetchone()
        if control.desired == "closed":
            status = "closed"
        elif (notice.probe and control.desired != "prepared") or (
            notice.epoch is not None and notice.epoch != control.epoch
        ):
            status = "stale"
        elif claim is not None:
            status = "duplicate" if claim["state"] == "done" else "reconcile"
        else:
            status = "handle"
            db.execute(
                "INSERT INTO claims VALUES(?,?,?,?,?,?, 'claimed',?,?,?,NULL)",
                (
                    *key,
                    scope,
                    digest,
                    channel,
                    notice.ack_requested,
                    notice.epoch,
                    notice.request_id,
                ),
            )
    click.echo(
        json.dumps(
            {
                "status": status,
                "notice_id": notice.notice_id,
                "channel": claim["channel"] if claim else channel,
                "ack_requested": notice.ack_requested,
                "control": control.model_dump(),
            }
        )
    )


@operator_group.command("finish")
@click.option("--notice-id", required=True)
@click.option("--channel", type=_CHANNELS, required=True)
@click.option(
    "--confirmed-message-id",
    help="After interrupted send only, supply the verified native acknowledgement receipt.",
)
@click.pass_obj
def _finish(
    paths: _Paths, notice_id: str, channel: str, confirmed_message_id: str | None
) -> None:
    """Record handling and send an explicitly requested acknowledgement once."""
    path, workdir = paths
    contact = _contact(path)
    with closing(_journal(workdir)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        control = _control(path, contact)
        key = (
            contact.run_id,
            contact.agent_id,
            notice_id,
            _scope(control.desired == "prepared", channel),
        )
        where = "WHERE run_id=? AND agent_id=? AND notice_id=? AND scope=?"
        row = db.execute("SELECT * FROM claims " + where, key).fetchone()
        if row is None and control.desired == "prepared":
            key = (*key[:3], "*")
            row = db.execute("SELECT * FROM claims " + where, key).fetchone()
        if not row or row["channel"] != channel or channel not in contact.channels:
            raise click.ClickException("Missing original notice claim")
        if row["state"] == "done":
            click.echo(json.dumps({"status": "duplicate", "notice_id": notice_id}))
            return
        if control.desired == "closed" or (
            row["epoch"] is not None and row["epoch"] != control.epoch
        ):
            raise click.ClickException("Closed wave or superseded control epoch")
        if row["state"] == "sending":
            if not confirmed_message_id or not confirmed_message_id.strip():
                raise click.ClickException(
                    "Uncertain acknowledgement. Reconcile native evidence before finishing."
                )
        elif confirmed_message_id is not None:
            raise click.ClickException("No interrupted acknowledgement")
        elif row["ack"]:
            db.execute("UPDATE claims SET state='sending' " + where, key)
            db.commit()
            body = json.dumps(
                {
                    "run_id": contact.run_id,
                    "notice_id": notice_id,
                    "agent_id": contact.agent_id,
                    "ack": True,
                    "epoch": row["epoch"],
                    "request_id": row["request_id"],
                }
            )
            _send(contact, workdir, channel, body, f"Acknowledgement {notice_id}")
        db.execute(
            "UPDATE claims SET state='done', confirmed_message_id=? " + where,
            (confirmed_message_id, *key),
        )
    click.echo(
        json.dumps(
            {"status": "done", "notice_id": notice_id, "acknowledged": bool(row["ack"])}
        )
    )
