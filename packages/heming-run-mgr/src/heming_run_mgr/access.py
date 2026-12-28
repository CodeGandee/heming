"""Trusted run configuration and effective-UID filtering for ``heming-run-mgr``."""

from __future__ import annotations

import json
import os
import pwd
import re
from pathlib import Path

import click

from heming.accounts import worker_uids
from heming.commands import AccessDenied, ManagerGroup

CONFIG = Path("/opt/heming/config/capabilities.json")
CORE_FEATURES = frozenset({"agent", "websearch", "chat", "git"})
_FEATURE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


def access() -> tuple[str, frozenset[str]]:
    """Read only the root-owned deployment policy, independent of client options."""
    if not CONFIG.exists():
        if os.geteuid() in {20001, 20002} or pwd.getpwuid(os.geteuid()).pw_name in {
            "heming-worker",
            "heming-service",
        }:
            raise AccessDenied("Missing trusted run configuration")
        return "standalone", CORE_FEATURES
    try:
        if CONFIG.resolve() != CONFIG or any(
            p.stat().st_mode & 0o022
            or (
                p.stat().st_uid != 0
                and not (
                    p.is_relative_to(CONFIG.parent)
                    and p.stat().st_uid != 20002
                    and os.statvfs(p).f_flag & os.ST_RDONLY
                )
            )
            for p in [CONFIG, *CONFIG.parents]
        ):
            raise ValueError
        data = json.loads(CONFIG.read_bytes())
        raw_caps = data["capabilities"]
        if (
            type(data["version"]) is not int
            or data["version"] != 1
            or not isinstance(raw_caps, list)
            or any(
                not isinstance(cap, str) or not _FEATURE_RE.fullmatch(cap)
                for cap in raw_caps
            )
            or len(raw_caps) != len(set(raw_caps))
            or type(data["worker_uid"]) is not int
            or data["worker_uid"] != 20002
            or type(data["service_uid"]) is not int
            or data["service_uid"] != 20001
        ):
            raise ValueError
        features = frozenset(raw_caps)
        role = {
            **dict.fromkeys(worker_uids(data), "worker"),
            data["service_uid"]: "service",
            0: "init",
        }[os.geteuid()]
        if role == "worker" and "member_capabilities" in data:
            for aid, account in data["worker_accounts"]["members"].items():
                if account["uid"] == os.geteuid():
                    features = features.intersection(data["member_capabilities"][aid])
        return role, features
    except (ValueError, KeyError, TypeError, OSError):
        raise AccessDenied("Invalid run access policy") from None


_HELP = {
    "launch": "Start trusted run services.",
    "websearch-environment": "Deliver the private web search environment.",
    "chat": "Read and send shared messages through CCCC.",
    "git": "Authenticate Git with the provisioned repository grant.",
    "task": "Retrieve your assignment and current controls.",
    "reminders": "Read current task reminders and controls.",
    "deadline": "Show the effective authoring deadline and remaining seconds.",
    "how": "Discover capabilities or get current commands for one topic.",
    "operator": "Read announcements and report to the run operator.",
    "peers": "List other reachable participants in the run.",
    "render": "Render a structured peer email.",
    "skills": "List and export bundled skills and notifier text.",
}


class RunCommands(ManagerGroup):
    """Enforce role and feature visibility both for discovery and direct invocation."""

    def _allowed(self, name: str) -> bool:
        role, features = access()
        if name == "watchdog":
            return role == "service" or (
                self.name == "heming-run-mgr"
                and role == "standalone"
                and name in self.commands
            )
        if self.name == "service":
            if name == "websearch-environment":
                return role == "init" and "websearch" in features
            if role == "standalone":
                return name != "launch"
            if name == "launch":
                return role == "init"
            return role == "service"
        if name == "admin":
            return role in {"standalone", "service"}
        if name == "service":
            return role != "worker"
        if self.name == "agent":
            return "agent" in features and role in {"worker", "standalone"}
        if name in {"agent", "chat", "git"}:
            return name in features and role in {"worker", "standalone"}
        if name == "websearch":
            allowed_role = "service" if self.name == "admin" else "worker"
            return name in features and role in {allowed_role, "standalone"}
        return True

    def list_commands(self, ctx: click.Context) -> list[str]:
        """List only capabilities assigned to the effective role."""
        return sorted(
            {
                name
                for name in [*super().list_commands(ctx), *self._local()]
                if self._allowed(name)
            }
        )

    def _local(self) -> dict[str, tuple[str, str]]:
        if self.name == "heming-run-mgr":
            return {
                **(
                    {"watchdog": ("watchdog", "control")}
                    if access()[0] == "service"
                    else {}
                ),
                "git": ("worker", "git"),
                "chat": ("worker", "chat_group"),
            }
        if self.name == "agent":
            return {
                "task": ("worker", "task_cmd"),
                "reminders": ("worker", "reminders_cmd"),
                "deadline": ("discovery", "deadline_cmd"),
                "how": ("worker", "how_cmd"),
                "operator": ("operator", "operator_group"),
                "peers": ("worker", "peers_cmd"),
                "render": ("worker", "render_cmd"),
                "skills": ("worker", "skills_group"),
            }
        if self.name == "service":
            return {
                "watchdog": ("watchdog", "serve"),
                "launch": ("init", "launch"),
                "websearch-environment": ("init", "websearch_environment"),
            }
        return {}

    def get_command(self, ctx: click.Context, cmd_name: str) -> click.Command | None:
        """Enforce role and feature policy without accepting client overrides."""
        if not self._allowed(cmd_name):
            raise AccessDenied("Unauthorized or disabled operation")
        local = self._local()
        if cmd_name in local:
            from importlib import import_module

            module, entry = local[cmd_name]
            obj: click.Command = getattr(
                import_module("." + module, __package__), entry
            )
            return obj
        return super().get_command(ctx, cmd_name)

    def format_commands(
        self, ctx: click.Context, formatter: click.HelpFormatter
    ) -> None:
        """Keep heavyweight service modules unloaded while rendering help."""
        rows = []
        for name in self.list_commands(ctx):
            cmd = self.commands.get(name)
            rows.append(
                (
                    name,
                    cmd.get_short_help_str() if cmd else _HELP.get(name, ""),
                )
            )
        with formatter.section("Commands"):
            formatter.write_dl(rows)
