"""Scoped, side-effect-free observations and live worker command vectors."""

from __future__ import annotations

import re
import secrets
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from heming.mgr.catalog import Collaboration
from heming.mgr.state import StateError
from heming.plugins import PluginRegistry, get_registry

from .catalog import command_catalog

type Row = dict[str, Any]

CORE_TOPICS: dict[str, str] = {
    "git": "Check the working branch and push a revision.",
    "research": "Use the configured research tools.",
    "communicate": "Collaborate with peers, report findings, and handle notices.",
}
TOPICS: dict[str, str] = dict(CORE_TOPICS)

CORE_LIVE_BLOCKS: dict[str, tuple[str, str]] = {
    "assignment": (
        "Assignment",
        "Check your workspace and current access before acting.",
    ),
    "topics": (
        "Available topics",
        "Choose a topic for current facts and restrictions.",
    ),
    "communicate": (
        "Communicate",
        "Use these contacts and peer channels for this run.",
    ),
    "research": ("Research", "Check local eligibility and limits before a request."),
    "git": ("Git", "Publish only on your own assigned branch."),
}
LIVE_BLOCKS: dict[str, tuple[str, str]] = dict(CORE_LIVE_BLOCKS)


def available_topics(registry: PluginRegistry | None = None) -> dict[str, str]:
    """Return core topics merged with all ``FacilityPlugin``-contributed topics.

    Parameters
    ----------
    registry
        Optional plugin registry override.

    Returns
    -------
    dict of str to str
        Mapping of topic key to concise purpose string.
    """
    active = registry or get_registry()
    merged = dict(CORE_TOPICS)
    for name, topic in active.facility_topics().items():
        if name not in merged:
            merged[name] = topic.summary
    return merged


def live_block_meta(
    key: str, *, registry: PluginRegistry | None = None
) -> tuple[str, str]:
    """Return ``(title, description)`` for a core or plugin-contributed live block."""
    if key in CORE_LIVE_BLOCKS:
        return CORE_LIVE_BLOCKS[key]
    active = registry or get_registry()
    topic = active.facility_topics().get(key)
    if topic is not None:
        return topic.title, topic.summary
    return key.replace("_", " ").title(), "Inspect live facility state and commands."


def _code(value: object) -> str:
    text = str(value)
    fence = "`" * (1 + max((len(m) for m in re.findall(r"`+", text)), default=0))
    return f"{fence} {text} {fence}" if "`" in text else f"{fence}{text}{fence}"


def _shell(args: list[str]) -> str:
    return "\n```bash\n" + shlex.join(args) + "\n```\n"


_PROJECT_AUDIENCE = {
    "per-run": "teammates in this run",
    "per-fleet": "other runs using this fleet project",
    "cross-fleet": "other runs and fleets using this project",
}


def _project_scope(entry: Row) -> str:
    scope = entry["scope"]
    return f"{_code(scope)} ({_PROJECT_AUDIENCE[scope]})"


def render_python_env(selection: Row) -> str:
    """Render selected experiment Python and direct manager discovery commands.

    Parameters
    ----------
    selection
        Current worker observation.
    """
    rows = [
        "## Python environment",
        f"- Project — {_code(selection['project'])}",
        f"- Edits affect — {_project_scope(selection)}",
        f"- Environment — {_code(selection['environment'])}",
        f"- Source — {_code(selection['source'])}",
        f"- Manifest — {_code(selection['manifest'])}",
    ]
    if selection["available"]:
        argv = selection["python_argv"]
        rows.extend(
            [
                f"- Interpreter — {_code(selection['interpreter'])}",
                "- Run a script or module when authorized. Replace the example arguments.",
                _shell([*argv, "example.py"]),
                _shell([*argv, "-m", "pytest"]),
            ]
        )
    else:
        rows.extend(
            [
                f"- Unavailable — {_code(selection['reason'])}",
                "- Run `heming-run-mgr agent python-env list`, then use `set` or `reset`.",
            ]
        )
    rows.extend(
        [
            "- Check assignment and controls before working.",
            _shell(["heming-run-mgr", "agent", "task"]),
            "- List available operations.",
            _shell(["heming-run-mgr", "agent", "how"]),
        ]
    )
    rows.append("- This selection is advisory. Reset clears only your preference.")
    return "\n".join(rows).rstrip() + "\n"


def render_python_list(entries: list[Row]) -> str:
    """Format observed project and environment pairs for worker discovery."""
    rows = [
        "## Python environments",
        "| Project | Environment | Scope (who sees edits) | Status |",
        "| --- | --- | --- | --- |",
    ]
    for entry in entries:
        status = "available" if entry["available"] else entry["reason"]
        rows.append(
            f"| {_code(entry['project'])} | {_code(entry['environment'])} | "
            f"{_project_scope(entry)} | {_code(status)} |"
        )
    rows.append(
        "\n- Select with `heming-run-mgr agent python-env set --project ID NAME`."
    )
    return "\n".join(rows) + "\n"


@dataclass(frozen=True)
class _Commands:
    catalog: Row
    member: Row
    aid: str
    root: Path
    timeout: int
    python_env: Row | None

    def command(self, name: str, **extra: str) -> Row:
        work = Path(self.member["workdir"])
        uid = secrets.token_hex(12)
        slots = {
            "workdir": str(work),
            "project": str(work / "project"),
            "manager_config": str(work / ".heming/heming-run-mgr.yaml"),
            "receipt": str(work / "notes" / f"lease-{uid}.json"),
            "timeout": str(self.timeout),
            "branch": self.member.get("branch") or "",
            "push_ref": f"HEAD:refs/heads/{self.member['branch']}"
            if self.member.get("branch")
            else "",
            **extra,
        }
        args: list[str] = []
        for arg in self.catalog["commands"][name]:
            if arg == "{worker_pixi}":
                if self.python_env is not None:
                    args.extend(self.python_env["python_argv"][:-1])
            elif arg == "{worker_python_options}":
                if self.python_env is not None:
                    args.extend(
                        [
                            "--python-manifest",
                            self.python_env["manifest"],
                            "--python-environment",
                            self.python_env["environment"],
                        ]
                    )
            elif re.fullmatch(r"\{[a-z_]+\}", arg):
                args.append(slots[arg[1:-1]])
            else:
                args.append(arg)
        return {"name": name, "argv": args}


def collaboration(
    data: Row, aid: str, desired: str, affected: set[str]
) -> Collaboration:
    """Project reachable workers and shared Git access from verified member routes.

    Parameters
    ----------
    data
        Bound publication document.
    aid
        Authenticated caller agent ID.
    desired
        Current authoring state.
    affected
        Unverified provider route names.
    """
    members = data["members"]
    member = members[aid]
    verified = desired != "unknown" and data["phase"] == "attached"
    channels = [
        c
        for c in sorted(member["channels"])
        if verified and {"stalwart": "jmap"}.get(c, c) not in affected
    ]
    routes = member.get("peer_routes", {})
    peers = {peer for c in channels for peer in routes.get(c, {})}
    solo = verified and len(members) == 1
    complete = verified and set(channels) == member["channels"].keys() == routes.keys()
    origin = (
        member["origins"].get("git")
        if "git" in member["topics"] and "git" not in affected and desired != "unknown"
        else None
    )
    return Collaboration(
        audience="solo"
        if solo
        else "reachable"
        if peers
        else "none"
        if complete
        else "unknown",
        peer_count=len(peers) if peers or solo or complete else None,
        channels=channels,
        checkout=str(Path(member["workdir"]) / "project") if origin else None,
        branch=member["branch"] if origin else None,
        shared_repository=bool(
            origin
            and any(
                peer != aid and row["origins"].get("git") == origin
                for peer, row in members.items()
            )
        ),
    )


def _contacts(cmd: _Commands, active: bool, summary: Collaboration) -> Row:
    member = cmd.member
    channels: dict[str, Row] = {}
    warnings: list[str] = []
    info: Row = {
        "workdir": member["workdir"],
        "operator_replies": member["operator_replies"],
        "audience": summary.audience,
        "channels": channels,
        "warnings": warnings,
        "missing_inputs": [],
    }
    if peer_directory := member.get("peer_directory"):
        info["peer_directory"] = peer_directory
    for name, contact in member["channels"].items():
        if name not in summary.channels:
            warnings.append(f"{name} route unavailable.")
            continue
        peers = member.get("peer_routes", {}).get(name)
        if peers is None:
            warnings.append(f"{name} peer access unverified.")
        operations: list[str] = []
        if active:
            operations = ["read", "report"]
            if peers:
                operations.append("send")
        route: Row = {"peers": peers or {}, "operations": operations}
        if name == "cccc":
            route.update(
                visibility="shared",
                group_id=contact["group_id"],
                instance=contact["instance"],
                gateway_incarnation=contact["gateway_incarnation"],
            )
        else:
            route.update(
                visibility="private",
                channel="online" if name == "stalwart" else "offline",
                operator_address=contact["address"],
                binding_id=contact["binding_id"],
            )
        if endpoint := member["origins"].get("jmap" if name == "stalwart" else name):
            route["endpoint"] = endpoint
        channels[name] = route
    if channels:
        info["contact"] = str(cmd.root / "worker-control" / f"operator-{cmd.aid}.json")
        if active:
            info["missing_inputs"].append("message body")
            if any(route["peers"] for route in channels.values()):
                info["missing_inputs"].append("recipient")
    if not channels.keys() - {"cccc"}:
        warnings.append("No verified private email route.")
    return info


def _research(
    active: bool, statuses: dict[str, str | None] | None, limits: Row | None
) -> Row:
    providers = [p for p, reason in (statuses or {}).items() if reason is None]
    limits = limits or {}
    bound = limits.get("request_limit")
    remaining = max(0, bound - limits["used"]) if bound is not None else None
    warnings: list[str] = []
    if not providers:
        warnings.append("Web search unavailable. No eligible provider.")
    if remaining == 0:
        warnings.append("Request allowance exhausted.")
    retained = bool(limits.get("retained_results"))
    live = active and retained and bool(providers) and remaining != 0
    if not retained:
        warnings.append("Research access unverified.")
    return {
        "providers": providers,
        "operations": (["capabilities", "read", "dump"] if retained else [])
        + (["search", "fetch"] if live else []),
        "retained_results": retained,
        "remaining_requests": remaining,
        "default_rpm": limits.get("default_rpm"),
        "provider_rpm": {
            p: limits["providers"][p]
            for p in providers
            if p in limits.get("providers", {})
        },
        "warnings": warnings,
        "missing_inputs": ["public search terms or URL"] if live else [],
    }


def _plugin_topic(
    topic: str,
    context: Row,
    registry: PluginRegistry,
) -> Row | None:
    for plugin in registry.facilities():
        names = {t.name for t in plugin.topics()}
        if topic not in names:
            continue
        rendered = plugin.render_topic(topic, context)
        return {
            "warnings": [],
            "commands": [],
            **({"markdown": rendered} if rendered is not None else {}),
        }
    return None


def render(
    data: Row,
    aid: str,
    topic: str,
    body: Row,
    desired: str,
    status: Row,
    root: Path,
    now: float,
    search_status: dict[str, str | None] | None = None,
    python_env: Row | None = None,
    *,
    summary: Collaboration,
    deadline_view: Row | None = None,
    observer_available: bool = True,
    search_limits: Row | None = None,
    registry: PluginRegistry | None = None,
) -> Row:
    """Project authorized live facts for core and ``FacilityPlugin`` topics.

    Parameters
    ----------
    data
        Complete published assignment document.
    aid
        Authenticated member agent ID.
    topic
        Requested view or capability topic.
    body
        Optional caller-supplied local observations.
    desired
        Effective control state.
    status
        Current run-manager resource/slot status view.
    root
        Run root path.
    now
        Observation wall-clock timestamp.
    search_status
        Local web search provider availability map.
    python_env
        Effective Python selection observation when bound.
    summary
        Current worker collaboration projection.
    deadline_view
        Current effective cutoff independently of lifecycle state.
    observer_available
        Whether the model observer endpoint passed consumer verification.
    search_limits
        Current worker-visible web search request limits.
    registry
        Optional plugin registry override.

    Returns
    -------
    dict
        Live block envelope and optional ``harness_topic`` key.
    """
    active_registry = (registry or get_registry()).for_member(aid)
    data = {**data, "catalog": command_catalog(active_registry)}
    topics_map = available_topics(active_registry)
    m = data["members"][aid]
    task = data["task"]
    deadline = (deadline_view or data["control"])["deadline_utc"]
    active = desired == "active" and deadline is not None and deadline > now
    cmd = _Commands(data["catalog"], m, aid, root, 300, python_env)
    warnings: list[str] = []
    info: Row = {"warnings": warnings}

    if topic == "topics":
        info["topics"] = [
            {"key": key, "purpose": topics_map[key]}
            for key in m["topics"]
            if key in topics_map
        ]
        if endpoint := m["origins"].get("observer"):
            if observer_available and desired != "unknown":
                info["model_api"] = endpoint
            else:
                warnings.append("Model API unavailable.")
    elif topic == "task":
        info.update(
            task_id=task["task_id"],
            commands=[],
            reporting=m["reporting"] or task["reporting"],
        )
        if task.get("kind"):
            info["task_kind"] = task["kind"]
        if task.get("criteria"):
            info["criteria"] = task["criteria"]
        if summary.channels:
            info["operator_replies"] = m["operator_replies"]
        if set(summary.channels) != m["channels"].keys():
            warnings.append("Some communication routes are unverified.")
        if "git" in m["topics"] and not summary.branch:
            warnings.append("Git route unavailable.")
    elif topic == "communicate":
        info = _contacts(cmd, active, summary)
    elif topic == "research":
        info = _research(active, search_status, search_limits)
    elif topic == "git":
        if summary.branch:
            info.update(
                checkout=summary.checkout,
                branch=summary.branch,
                push_ref="HEAD:refs/heads/" + summary.branch if active else None,
                repository=m["origins"]["git"],
                shared_repository=summary.shared_repository,
            )
            if active:
                info["commands"] = [
                    cmd.command("git_status"),
                    cmd.command("git_push"),
                    cmd.command("git_verify"),
                ]
        else:
            warnings.append("Git route unavailable.")
    else:
        plugin_info = _plugin_topic(
            topic,
            {
                "run_id": data["run_id"],
                "agent_id": aid,
                "member": m,
                "task": task,
                "body": body,
                "active": active,
                "desired": desired,
                "status": status,
                "python_env": python_env,
                "root": str(root),
                "catalog": data["catalog"],
            },
            active_registry,
        )
        if plugin_info is None:
            raise StateError(404, "unknown_topic")
        info = plugin_info

    key = "assignment" if topic == "task" else topic
    title, description = live_block_meta(key, registry=active_registry)
    return {
        "blocks": [
            {"id": key, "title": title, "description": description, "content": info}
        ],
        **({"harness_topic": topic} if topic in topics_map else {}),
    }
