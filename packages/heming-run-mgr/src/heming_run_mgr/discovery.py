"""Read scoped worker instructions through the installed manager client."""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import quote

import click

from heming.mgr.client import HemingMgrClient, HemingMgrError
from heming.mgr.guidance_render import available_topics
from heming.worker.guidance import (
    Deadline,
    render_response,
    validate_response,
)

from . import access

if TYPE_CHECKING:
    from .cli import _CliContext


@click.command("deadline")
@click.option(
    "--json", "as_json", is_flag=True, help="Print the current deadline as JSON."
)
def deadline_cmd(as_json: bool) -> None:
    """Show the run's effective authoring deadline and remaining seconds."""
    ctx: _CliContext = click.get_current_context().find_root().obj
    try:
        _, binding = ctx.worker_binding()
        if not binding.socket or not binding.agent_id or not binding.run_id:
            raise ValueError
        client = HemingMgrClient(
            binding.socket,
            token=binding.token,
            timeout_s=binding.timeout_s,
            expected_worker=(binding.run_id, binding.agent_id),
        )
        _, data = client.request("GET", "/v1/deadline", require_object=True)
        view = Deadline.model_validate(data)
    except (OSError, ValueError, RuntimeError, TypeError, OverflowError):
        raise click.ClickException(
            "Cannot verify the run deadline. Check the worker binding."
        ) from None
    if as_json:
        click.echo(view.model_dump_json())
        return
    end = (
        datetime.fromtimestamp(view.deadline_utc, UTC).isoformat()
        if view.deadline_utc
        else "unset"
    )
    click.echo(
        f"{view.phase}  deadline {end}  remaining {view.remaining_seconds}s  revision {view.revision}"
    )
    if view.recovery_required:
        click.echo("Authoring is closed pending manual operator recovery.")


def _attachment(run: str, aid: str) -> tuple[str, str] | None:
    """Read the host's verified current generation independently of manager output."""
    if access.access()[0] != "worker":
        return None
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", aid):
        raise ValueError
    registry = Path(os.environ["HOUMAO_GLOBAL_REGISTRY_DIR"])
    path = registry.parent / "worker-control" / f"operator-{aid}.json"
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError
    contact = json.loads(path.read_bytes())
    generation, revision = contact["generation"], contact["revision"]
    if (
        contact["run_id"] != run
        or contact["agent_id"] != aid
        or not isinstance(generation, str)
        or not generation.strip()
        or not generation.isprintable()
        or not isinstance(revision, str)
        or not revision
    ):
        raise ValueError
    return generation, revision


def discover(
    view: Literal["task", "topics", "reminders"], *, topic: str | None, as_json: bool
) -> None:
    """Print a validated, uncached task or capability response.

    Parameters
    ----------
    view
        Task, reminder or topic discovery endpoint.
    topic
        Optional single capability to look up.
    as_json
        Print the scoped JSON envelope instead of Markdown.
    """
    data = query(view, topic=topic)
    output = (
        json.dumps(data, ensure_ascii=False, allow_nan=False) + "\n"
        if as_json
        else render_response(data)
    )
    click.echo(output, nl=False)


def query(
    view: Literal["task", "topics", "reminders"], *, topic: str | None
) -> dict[str, Any]:
    """Return the current verified worker response for one capability."""
    unavailable = (
        "Topic unavailable. List current capabilities with `heming-run-mgr agent how`."
    )
    topics_map = available_topics()
    if topic is not None and topic not in topics_map:
        raise click.ClickException(unavailable)
    try:
        ctx: _CliContext = click.get_current_context().find_root().obj
        _, binding = ctx.worker_binding()
        if not binding.run_id or not binding.agent_id or not binding.socket:
            raise ValueError
        attachment = _attachment(binding.run_id, binding.agent_id)
        client = HemingMgrClient(
            binding.socket,
            token=binding.token,
            timeout_s=binding.timeout_s,
            expected_worker=(binding.run_id, binding.agent_id),
            expected_generation=attachment[0] if attachment else None,
            max_retries=0,
        )
        path = f"/v1/guidance/{view}"
        if topic is None:
            status, data = client.request("GET", path)
        else:
            status, data = client.request(
                "POST", path + "/" + quote(topic, safe=""), body={}
            )
        validate_response(data)
        if (
            status != 200
            or data["run_id"] != binding.run_id
            or data["agent_id"] != binding.agent_id
            or data["topic"] != (topic or view)
            or (
                attachment
                and (
                    (data["generation"], data["revision"]) != attachment
                    or _attachment(binding.run_id, binding.agent_id) != attachment
                )
            )
        ):
            raise ValueError
        return dict(data)
    except (
        OSError,
        KeyError,
        ValueError,
        RuntimeError,
        TypeError,
        OverflowError,
    ) as exc:
        if (
            topic is not None
            and isinstance(exc, HemingMgrError)
            and exc.status_code in {403, 404}
        ):
            raise click.ClickException(unavailable) from None
        raise click.ClickException(
            "Cannot verify current instructions. Check the worker binding and manager, then retry `heming-run-mgr agent task`."
        ) from None
