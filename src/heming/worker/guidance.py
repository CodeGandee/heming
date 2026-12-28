"""Verify scoped discovery documents and render them for workers."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from heming.mgr.catalog import (
    CATALOG_VERSION,
    CommandCatalog,
    command_catalog,
)
from heming.mgr.guidance_render import (
    _code,
    _shell,
    available_topics,
    live_block_meta,
)
from heming.plugins import PluginRegistry, get_registry
from heming.worker_guidance import (
    CATALOG_VERSION as DESCRIPTION_CATALOG,
)
from heming.worker_guidance import (
    render_blocks,
    validate_blocks,
)

__all__ = [
    "CATALOG_VERSION",
    "CommandCatalog",
    "Deadline",
    "command_catalog",
    "render_response",
    "validate_response",
]

type Row = dict[str, Any]
_Text = Annotated[str, Field(min_length=1)]
_Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
_Commit = Annotated[str, Field(pattern=r"^[a-f0-9]{40}$")]
_Channel = Literal["cccc", "stalwart", "filesystem"]
_Audience = Literal["solo", "reachable", "none", "unknown"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class _Collaboration(_Strict):
    audience: _Audience
    peer_count: int | None = Field(ge=0)
    channels: list[_Channel]
    checkout: _Text | None
    branch: _Text | None
    shared_repository: bool


class Deadline(_Strict):
    """Effective worker deadline and control evidence from the service."""

    phase: Literal["prepared", "active", "hold", "pending", "expired", "closed"]
    deadline_utc: float | None = Field(gt=0, lt=253402300799)
    original_deadline_utc: float | None = Field(gt=0, lt=253402300799)
    enforced_deadline_utc: float | None = Field(gt=0, lt=253402300799)
    revision: int = Field(ge=0)
    remaining_seconds: int = Field(ge=0)
    recovery_required: bool


class _Response(_Strict):
    run_id: _Text
    agent_id: _Text
    generation: _Text | None
    revision: _Text
    task_revision: _Digest
    assignment_revision: _Digest
    binding_digest: _Digest
    guidance_revision: int = Field(ge=1)
    epoch: int = Field(ge=0)
    observed_at: float = Field(gt=0)
    catalog_version: int
    description_catalog: int
    topic: _Text
    phase: Literal["prepared", "active", "hold", "closed", "unknown"]
    deadline: Deadline
    blocks: list[Row]
    collaboration: _Collaboration | None = None
    harness_topic: str | None = None


class _Command(_Strict):
    name: _Text
    argv: list[_Text] = Field(min_length=2)


class _Facts(_Strict):
    warnings: list[_Text]


class _Assignment(_Facts):
    task_id: _Text
    task_kind: _Text | None = None
    commands: list[_Command] = Field(default_factory=list)
    reporting: list[_Text]
    criteria: list[_Text] | None = None
    operator_replies: bool | None = None


class _Route(_Strict):
    peers: dict[_Text, _Text]
    operations: list[Literal["read", "report", "send"]]
    endpoint: _Text | None = None


class _Chat(_Route):
    visibility: Literal["shared"]
    instance: _Text
    gateway_incarnation: _Text
    group_id: _Text


class _Email(_Route):
    visibility: Literal["private"]
    operator_address: _Text
    channel: Literal["online", "offline"]
    binding_id: _Text


class _Communication(_Facts):
    workdir: _Text
    contact: _Text | None = None
    operator_replies: bool
    audience: _Audience
    channels: dict[_Channel, _Chat | _Email]
    missing_inputs: list[_Text]
    peer_directory: list[Row] | None = None


class _Research(_Facts):
    providers: list[_Text]
    operations: list[Literal["capabilities", "read", "dump", "search", "fetch"]]
    retained_results: bool
    remaining_requests: int | None
    default_rpm: int | None
    provider_rpm: dict[str, int]
    missing_inputs: list[_Text]


class _Git(_Facts):
    checkout: _Text | None = None
    branch: _Text | None = None
    push_ref: _Text | None = None
    repository: _Text | None = None
    shared_repository: bool | None = None
    pushed_head: _Commit | None = None
    commands: list[_Command] = Field(default_factory=list)


class _Topic(_Strict):
    key: _Text
    purpose: _Text


class _Index(_Facts):
    topics: list[_Topic]
    model_api: _Text | None = None


class _PluginTopic(_Facts):
    commands: list[_Command] = Field(default_factory=list)
    markdown: str | None = None


_MODELS: dict[str, type[_Facts]] = {
    "assignment": _Assignment,
    "topics": _Index,
    "communicate": _Communication,
    "research": _Research,
    "git": _Git,
}

_PIXI = [
    "pixi",
    "run",
    "--as-is",
    "--manifest-path",
    "{manifest}",
    "--environment",
    "{environment}",
]


def _matches_template(command: _Command, templates: dict[str, list[str]]) -> bool:
    """Allow declared variable arguments without accepting modified shell bodies."""
    if command.name not in templates:
        return False
    args = command.argv
    template: list[str] = []
    for element in templates[command.name]:
        if element == "{worker_pixi}":
            template.extend(_PIXI)
        elif element == "{worker_python_options}":
            if args[len(template) : len(template) + 1] == ["--python-manifest"]:
                template.extend(
                    [
                        "--python-manifest",
                        "{manifest}",
                        "--python-environment",
                        "{environment}",
                    ]
                )
        else:
            template.append(element)
    return len(template) == len(args) and all(
        part == arg or (part.startswith("{") and part.endswith("}"))
        for part, arg in zip(template, args, strict=True)
    )


def _check_live(
    key: str,
    content: Row,
    active: bool,
    *,
    registry: PluginRegistry,
) -> None:
    model_cls = _MODELS.get(key, _PluginTopic)
    result = model_cls.model_validate(content)
    nullable = {"push_ref", "pushed_head", "remaining_requests", "default_rpm"}
    if any(value is None and field not in nullable for field, value in content.items()):
        raise ValueError("unexpected empty discovery field")
    topics_map = available_topics(registry)
    if isinstance(result, _Index) and (
        len({t.key for t in result.topics}) != len(result.topics)
        or any(topics_map.get(t.key) != t.purpose for t in result.topics)
    ):
        raise ValueError("invalid topic catalog")
    if isinstance(result, _Communication):
        if bool(result.channels) != bool(result.contact):
            raise ValueError("invalid operator contact")
        for channel, route in result.channels.items():
            if (
                (channel == "cccc") != isinstance(route, _Chat)
                or (
                    isinstance(route, _Email)
                    and (channel == "stalwart") != (route.channel == "online")
                )
                or (route.operations and not active)
                or ("send" in route.operations and not route.peers)
            ):
                raise ValueError("invalid channel")
    if (
        isinstance(result, _Research)
        and (
            not active
            or not result.providers
            or not result.retained_results
            or result.remaining_requests == 0
        )
        and ({"search", "fetch"} & set(result.operations))
    ):
        raise ValueError("unverified research")
    if isinstance(result, _Git) and (
        result.push_ref
        and (not active or result.push_ref != f"HEAD:refs/heads/{result.branch}")
    ):
        raise ValueError("unverified Git ref")
    if isinstance(result, (_Assignment, _Git, _PluginTopic)):
        templates = command_catalog(registry)["commands"]
        for command in result.commands:
            if (
                not _matches_template(command, templates)
                or any(not arg.isprintable() or "```" in arg for arg in command.argv)
            ):
                raise ValueError("invalid command")


def validate_response(
    data: Row, *, registry: PluginRegistry | None = None
) -> None:
    """Validate one complete discovery envelope before displaying either view.

    Parameters
    ----------
    data
        Response to an authenticated discovery query.
    registry
        Optional plugin registry override.
    """
    active_registry = registry or get_registry()
    topics_map = available_topics(active_registry)
    view = _Response.model_validate(data)
    topic = view.topic
    blocks = view.blocks
    active = view.phase == "active"
    if (
        view.catalog_version != CATALOG_VERSION
        or view.description_catalog != DESCRIPTION_CATALOG
        or (topic == "task") != (view.collaboration is not None)
        or ("collaboration" in data) != (topic == "task")
        or ("harness_topic" in data) != (topic in topics_map)
        or (topic in topics_map and view.harness_topic != topic)
        or (
            active
            and (
                not view.generation
                or view.deadline.phase != "active"
                or view.deadline.recovery_required
                or not view.deadline.deadline_utc
                or view.deadline.deadline_utc <= view.observed_at
            )
        )
    ):
        raise ValueError("inconsistent discovery response")
    if topic == "reminders":
        validate_blocks(blocks, reminders=True)
        if not active and blocks:
            raise ValueError("unauthorized reminder")
        return
    if topic == "task":
        validate_blocks(blocks[:-1])
        key = "assignment"
    elif (topic == "topics" or topic in topics_map) and len(blocks) == 1:
        key = topic
    else:
        raise ValueError("invalid discovery topic")
    if not blocks or set(blocks[-1]) != {"id", "title", "description", "content"}:
        raise ValueError("missing discovery block")
    block = blocks[-1]
    if block["id"] != key or (block["title"], block["description"]) != live_block_meta(
        key, registry=active_registry
    ):
        raise ValueError("invalid discovery block")
    _check_live(key, block["content"], active, registry=active_registry)


def _collaboration(summary: Row) -> list[str]:
    rows: list[str] = []
    if summary["branch"]:
        rows.append(f"- Checkout — {_code(summary['checkout'])}")
        rows.append(
            f"- Working branch — {_code(summary['branch'])}. Publish only on this branch."
        )
    if summary["shared_repository"]:
        rows.append(
            "- Authorized participants can read pushed code in this shared repository."
        )
    rows.append(
        {
            "solo": "- This run has one worker.",
            "reachable": f"- Reachable peers — {summary['peer_count']}.",
            "none": "- No authorized peer contacts.",
            "unknown": "- Peer reachability is unverified.",
        }[summary["audience"]]
    )
    if "cccc" in summary["channels"]:
        rows.append(
            "- CCCC is the primary shared discussion channel. Directed messages are shared too."
        )
    if set(summary["channels"]) - {"cccc"}:
        rows.append("- Email is available for private correspondence.")
    return rows


def _channels(routes: Row) -> list[str]:
    rows = []
    for key, route in routes.items():
        if key == "cccc":
            rows.append(
                f"- CCCC group {_code(route['group_id'])} is shared, including directed posts."
            )
            rows.append(f"- Managed chat instance — {_code(route['instance'])}")
        else:
            rows.append(
                f"- Private {key} email — {route['channel']}. Mail binding ID — {_code(route['binding_id'])}"
            )
            rows.append(f"- Operator address — {_code(route['operator_address'])}")
        if "endpoint" in route:
            rows.append(
                f"- {'JMAP' if key == 'stalwart' else key} endpoint — {_code(route['endpoint'])}"
            )
        if route["peers"]:
            rows.append(
                f"- {key} peers — "
                + ", ".join(
                    _code(peer) if peer == dest else f"{_code(peer)} ({_code(dest)})"
                    for peer, dest in sorted(route["peers"].items())
                )
            )
        if route["operations"]:
            rows.append(f"- {key} operations — " + ", ".join(route["operations"]))
    return rows


def _facts(content: Row) -> list[str]:
    rows = [f"- {warning}" for warning in content["warnings"]]
    for key, value in content.items():
        label = key.replace("_", " ").capitalize()
        if key == "topics":
            rows.extend(f"- {_code(t['key'])} — {t['purpose']}" for t in value)
        elif key == "channels":
            rows.extend(_channels(value))
        elif key == "peer_directory":
            if value:
                rows.append("- Peer directory:")
            for entry in value:
                display = entry.get("persona_name") or entry.get("name") or ""
                role = entry.get("role") or ""
                summary = entry.get("persona_summary") or entry.get("summary") or ""
                team = f" [{entry['team']}]" if entry.get("team") else ""
                header = f"  - Peer {_code(entry['agent_id'])}"
                if display:
                    header += f" ({display})"
                header += team
                details = [part for part in (role, summary) if part]
                if details:
                    header += " — " + ": ".join(details)
                rows.append(header)
        elif key == "operator_replies":
            rows.append(
                "- `admin-operator` "
                + ("can reply." if value else "sends announcements only.")
            )
        elif key == "provider_rpm":
            rows.extend(f"- {name} RPM — {rpm}" for name, rpm in value.items())
        elif key == "markdown":
            rows.append(str(value))
        elif key in {"commands", "warnings"}:
            continue
        elif isinstance(value, list):
            if key in {"criteria", "reporting"}:
                rows.extend(f"- {label} — {item}" for item in value)
            elif value:
                rows.append(f"- {label} — " + ", ".join(_code(item) for item in value))
        elif value is None:
            if key == "remaining_requests":
                rows.append(f"- {label} — unlimited")
        else:
            rows.append(f"- {label} — {_code(value)}")
    for cmd in content.get("commands", []):
        rows.append(f"- {_code(cmd['name'])}" + _shell(cmd["argv"]))
    return rows


def render_response(data: Row) -> str:
    """Format one verified service reply, preserving authored Markdown verbatim.

    Parameters
    ----------
    data
        Discovery response after scope and block validation.
    """
    deadline = data["deadline"]
    phase = data["phase"]
    window = {"prepared": "setup", "unknown": "unverified"}.get(phase, phase)
    rows = [
        f"- Authoring — **{window}**. Control epoch {data['epoch']}.",
        f"- Guidance revision {data['guidance_revision']}. Refresh `heming-run-mgr agent task` on change.",
    ]
    if deadline["deadline_utc"]:
        end = datetime.fromtimestamp(deadline["deadline_utc"], UTC).isoformat()
        rows.append(
            f"- Authoring deadline — {end}. Time left — {deadline['remaining_seconds']} s."
        )
    if phase != "active":
        rows.append(
            "- Follow only explicit setup requests."
            if phase == "prepared"
            else "- Start no new work."
        )
    if deadline["recovery_required"]:
        rows.append("- Authoring is closed pending manual operator recovery.")
    blocks = data["blocks"]
    if data["topic"] == "reminders":
        if not blocks:
            rows.append(
                "- No reminders."
                if phase == "active"
                else "- Reminders unavailable under current controls."
            )
        return "\n".join(rows) + "\n" + ("\n" + render_blocks(blocks) if blocks else "")
    if data["topic"] == "task":
        rows.append(f"- Task revision — {_code(data['task_revision'])}")
        rows.extend(["", render_blocks(blocks[:-1]).rstrip("\n")])
    live = blocks[-1]
    rows.extend(["", "## " + live["title"], "", live["description"], ""])
    if "collaboration" in data:
        rows.extend(_collaboration(data["collaboration"]))
        rows.append("- Current topics — `heming-run-mgr agent how`.")
    rows.extend(_facts(live["content"]))
    if "harness_topic" in data:
        rows.append(
            f"- Procedure — `heming-agent-harness->how()` for `{data['harness_topic']}`."
        )
    return "\n".join(rows).rstrip() + "\n"
