"""Resolve effective fleet assignments into one versioned support request on the host."""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from heming.fleet.deployment import FleetDeployment, resolve_deployment
from heming.plugins import EP_PROVIDERS
from heming.plugins.selection import selected as selected_plugins
from heming.python_env import PythonBindings, resolve_instantiation
from heming.service_bindings import ServiceBindings
from heming.support import Request, revision_for
from heming.support_installation import (
    ENV_PREFIX,
    SERVICES,
    installation_alias,
    worker_routes,
)

type Object = dict[str, Any]


class Blocked(ValueError):
    """A sanitized field or step prevented a complete support handoff."""


def require(condition: object, field: str) -> None:
    """Stop on a failed prerequisite, reporting the field name only."""
    if not condition:
        raise Blocked(field)


def digest(path: Path) -> str:
    """Hash an existing regular file without following redirected input paths.

    Parameters
    ----------
    path : Path
        Regular file path to hash.

    Returns
    -------
    str
        Lowercase hexadecimal SHA-256 digest.
    """
    require(
        path.is_file() and path.resolve() == path, f"missing or redirected file {path}"
    )
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def document(path: Path) -> Object:
    """Load plain YAML or JSON without resolving interpolation or executable tags.

    Parameters
    ----------
    path : Path
        Path to a YAML or JSON mapping file.

    Returns
    -------
    dict of str to Any
        Decoded mapping.
    """
    try:
        value = yaml.safe_load(path.read_bytes())
    except (OSError, yaml.YAMLError) as exc:
        raise Blocked(f"missing or invalid input {path}") from exc
    require(isinstance(value, dict), f"expected mapping {path}")
    return value


def checked_path(value: str | Path) -> Path:
    """Require an absolute local bind source with literal Compose syntax.

    Parameters
    ----------
    value : str or Path
        Candidate absolute host filesystem path.

    Returns
    -------
    Path
        Verified canonical absolute path.
    """
    path = Path(value)
    require(
        path.is_absolute()
        and path.resolve() == path
        and len(path.parts) > 2
        and re.fullmatch(r"[a-zA-Z0-9/._+-]+", str(path)),
        "unsafe or redirected host path",
    )
    return path


def _ref(item: Object, base: Path) -> Path:
    path = checked_path(base / item["ref"])
    require(digest(path) == item["sha256"], f"input digest {path}")
    return path


def _slug(value: str) -> str:
    require(
        isinstance(value, str)
        and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", value),
        "unsafe identifier",
    )
    return value


@dataclass(frozen=True)
class Selection:
    """Validated projection and its host-only deployment inputs."""

    request: Request
    raw: Object
    settings: Object
    host_services: dict[str, str]
    credentials: dict[str, Path]
    runtime: Object
    seed: Path | None
    sources: dict[str, Path]
    python_bindings: PythonBindings | None
    fleet: FleetDeployment | None
    schedule: Object
    generated: dict[str, Object]

    @property
    def bundled(self) -> set[str]:
        """Return exactly the locally provisioned services."""
        return {k for k, v in self.request.services.items() if v.mode == "provision"}

    def installation(self, run: Path) -> Path:
        """Return the independently selected support installation directory."""
        path = checked_path(self.settings["installation"])
        require(
            not path.is_relative_to(run) and not run.is_relative_to(path / "support"),
            "installation overlaps run",
        )
        return path

    def environment(self, run: Path, logs: Path) -> dict[str, str]:
        """Resolve persistent Compose settings separately from registration inputs.

        Parameters
        ----------
        run, logs
            Selected run root and per-run logs. Shared provider logs remain in the installation.

        Returns
        -------
        dict of str to str
            ``HEMING_*`` environment variables for Compose deployment.
        """
        del logs
        if "installation" not in self.settings:
            return {}
        installation = self.installation(run)
        support = installation / "support"
        enabled = worker_routes(
            self.settings.get("_local_services", self.bundled),
            registry=selected_plugins(
                self.runtime.get("task_runtime", {}), groups=[EP_PROVIDERS]
            ),
        )
        requested = self.settings.get("enabled")
        previous = support / "config/installation.json"
        if requested is None and previous.is_file():
            requested = list(document(previous)["services"])
        if requested is not None:
            require(
                isinstance(requested, list)
                and enabled <= set(requested) <= set(SERVICES),
                "provider selection",
            )
            enabled = set(requested)
        image = self.settings["image"]
        require(
            re.fullmatch(r"(?:[\w./:-]+@)?sha256:[a-f0-9]{64}", image),
            "support image digest",
        )
        seconds = self.settings.get("setup_seconds", 300)
        require(type(seconds) is int and seconds > 0, "setup_seconds")
        identity = _slug(self.settings["installation_id"])
        inputs = {
            "PROJECT_NAME": installation_alias(identity),
            "INSTALLATION_ID": identity,
            "INSTALLATION_DIR": installation,
            "IMAGE": image,
            "SETUP_SECONDS": seconds,
            "SOURCE_DIR": support / "source",
            "CONFIG_DIR": support / "config",
            "WHEELS_DIR": support / "wheels",
            "LOGS_DIR": support / "logs",
            **{f"ENABLE_{k.upper()}": int(k in enabled) for k in SERVICES},
        }
        return {f"{ENV_PREFIX}{key}": str(value) for key, value in inputs.items()}


def require_coverage(request: Request) -> None:
    """Reject incomplete worker preparation while allowing service provisioning.

    Parameters
    ----------
    request : Request
        Resolved run, including every participating worker.
    """
    selected = {r.agent_id for r in request.operator_routes}
    missing = {agent.agent_id for agent in request.agents} - selected
    require(not missing, "missing operator route for " + ", ".join(sorted(missing)))


def resolve(run: Path, host_config: Path) -> Selection:
    """Resolve one bound fleet or explicit service-only selection before publication.

    Parameters
    ----------
    run, host_config
        Target run root and protected placement file.

    Returns
    -------
    Selection
        Validated support request and host staging inputs.
    """
    from heming.plugins import EP_TASKS, managed_registry, using_registry

    from .host_target import read_target

    checked_path(run)
    target = read_target(host_config)
    registry = managed_registry(
        target.approved_extensions, groups=[EP_TASKS, EP_PROVIDERS]
    )
    with using_registry(registry):
        return _resolve(run, host_config, target)


def _resolve(run: Path, host_config: Path, target: Any) -> Selection:
    from .endpoint_inputs import project_services
    from .stage_plan import schedule_for

    runtime = target.model_dump(mode="json", exclude_none=True)
    runtime["host"] = target.hostname
    settings = runtime["support"]
    sources = {"host_config": host_config}
    generation = 1
    settings["generation"] = generation
    seed = None
    bindings = None
    generated: dict[str, Object] = {}
    schedule: Object = {}
    raw: Object = {"schema_version": 2, "agents": [], "operator_route_version": 1}
    host: dict[str, str] = {}
    if observation := target.service_only:
        require(
            not (run / "instantiation").exists() and not (run / "inputs").exists(),
            "unexpected fleet materials",
        )
        fleet = None
        service_bindings = observation.bindings
        raw.update(
            fleet_id=observation.fleet_id,
            run_id=observation.run_id,
            registration_id=observation.registration,
        )
    else:
        root = checked_path(run / "instantiation")
        fleet = resolve_deployment(root)
        cfg = fleet.docs["config"]
        require(
            fleet.docs["launch"]["project"] == str(root / "houmao"),
            "run path differs from instantiation",
        )
        raw.update(
            fleet_id=cfg["fleet_id"],
            run_id=cfg["run_id"],
            registration_id=cfg["registration"],
            operator_replies=cfg["operator"]["replies_by_default"],
        )
        service_bindings = ServiceBindings.from_documents(fleet.docs["resources"], cfg)
        runtime["instantiation"] = str(root)
        for path in (
            "resources.yaml",
            "launch.yaml",
            "run-service/config.yaml",
            "run-service/teams.yaml",
            "run-service/agents.yaml",
        ):
            sources[path] = checked_path(root / path)
        sources["fleet_spec"] = checked_path(run / "inputs/fleet-spec.yaml")
        bindings = resolve_instantiation(root)
        require(bindings, "worker Python bindings")
        host = {"manager": "provision"}
    require(run.name == raw["run_id"], "run_id")
    runtime.update(fleet_id=raw["fleet_id"], run_id=raw["run_id"])
    require(
        settings["providers"].keys()
        <= {s.provider for s in service_bindings.services.values()},
        "unknown provider placement",
    )
    services, credentials = project_services(service_bindings, runtime)
    raw["services"] = services
    require(
        {s["installation_id"] for s in services.values() if s.get("installation_id")}
        == settings["installations"].keys(),
        "unselected installation",
    )
    if fleet:
        cfg = fleet.docs["config"]
        git = fleet.resources["git"]
        git_key = "forgejo" if "forgejo" in services else "git"
        selected_git = services[git_key]
        selected_git.setdefault("repository", git["repository"])
        selected_git.update(
            default_branch=git["default_branch"],
            protected_branches=git["protected_branches"],
        )
        if selected_git["provisioning"] == "managed":
            if url := git.get("url"):
                selected_git["clone_url"] = url
            require(target.seed, "managed Git requires seed")
            assert target.seed
            seed = _ref(target.seed.model_dump(), host_config.parent)
            if git.get("seed"):
                require(
                    git["seed"]["commit"] == target.seed.commit,
                    "Git seed commit mismatch",
                )
            raw["seed"] = {
                "commit": target.seed.commit,
                "sha256": target.seed.sha256,
                "path": "/etc/heming/config/seed.bundle",
            }
            sources["seed"] = seed
        else:
            require(target.seed is None, "existing Git uses its granted seed")
            if git.get("seed"):
                selected_git["seed_commit"] = git["seed"]["commit"]
        groups = cfg.get("chat", {}).get("groups", {})
        if "cccc" in services:
            services["cccc"].setdefault(
                "groups", {k: g["namespace"] for k, g in groups.items()}
            )
        chat = {name: k for k, g in groups.items() for name in g["members"]}
        mail = cfg.get("email", {}).get("addresses", {})
        if mail:
            raw["operator_mail_address"] = mail["admin-operator"]
            raw["mail_domain"] = mail["admin-operator"].split("@")[1]
        observers = cfg.get("model_observer", {}).get("members", [])
        comm = fleet.docs["teams"].get("communication") or {}
        reachable = comm.get("reachable_peers") or {}
        channel_groups = comm.get("channel_groups") or {}

        for aid, agent in sorted(fleet.docs["agents"].items()):
            card = agent.get("persona_card") or {}
            cross_channels = sorted(
                gname
                for gname, gspec in channel_groups.items()
                if aid in gspec.get("members", [])
            )
            entry: Object = {
                "agent_id": aid,
                "worker_dir": str(
                    checked_path(Path(cfg["workspace_root"]) / agent["workdir"])
                ),
                "git_account": git["accounts"][aid],
                "branch": agent["git_branch"],
                "mail": "stalwart" if aid in mail else "disabled",
                "mail_address": mail.get(aid),
                "observer": aid in observers,
                "chat_group": chat.get(aid),
                "role": agent["role"],
                "team": agent["team"],
            }
            if aid in reachable:
                entry["peers"] = reachable[aid]
            if card.get("name"):
                entry["persona_name"] = card["name"]
            if card.get("summary"):
                entry["persona_summary"] = card["summary"]
            if card.get("skills"):
                entry["skills"] = list(card["skills"])
            if card.get("communication_norms"):
                entry["communication_norms"] = list(card["communication_norms"])
            if cross_channels:
                entry["allowed_cross_team_channels"] = cross_channels
            raw["agents"].append(entry)

        runtime["worker_accounts"] = target.worker_accounts.resolve(
            run,
            {a["agent_id"]: a["worker_dir"] for a in raw["agents"]},
            operator=os.geteuid(),
            groups={os.getegid(), *os.getgroups()},
        )
        from heming.plugins import TaskRuntimeSpec
        from heming.plugins.selection import verify_selection

        verify_selection(
            TaskRuntimeSpec.model_validate(cfg["task_runtime"]).extensions,
            target.approved_extensions,
            fleet.fleet["task"]["kind"],
            {row["kind"] for row in fleet.resources["service_providers"].values()},
            set(fleet.docs["agents"]),
        )
        from .role_plan import resolve_roles

        runtime.update(
            resolve_roles(
                target, cfg, services, credentials, raw, runtime.get("provider_routes")
            )
        )
        from heming.accounts import account_digest

        from .python_projects import select_accounts, verify_account_projects

        accounts = runtime["worker_accounts"]
        pin = checked_path(run / "worker-accounts.json")
        if pin.exists() or accounts["mode"] == "per-agent":
            require(
                pin.is_file()
                and pin.stat().st_uid == os.geteuid()
                and not pin.stat().st_mode & 0o077
                and pin.stat().st_nlink == 1
                and document(pin) == {"account_digest": account_digest(accounts)},
                "missing or changed worker account preparation",
            )
            sources["accounts"] = pin
        assert bindings
        bindings = select_accounts(bindings, accounts)
        verify_account_projects(bindings, accounts)
        schedule = schedule_for(fleet, target)
        runtime.update(
            slots=schedule["slots"],
            role_priorities=schedule["role_priorities"],
            pins=schedule["pins"],
        )
        settings["require_websearch"] = bool(
            cfg.get("websearch", {}).get("enabled", False)
        )
        if cfg.get("task_binding"):
            raw.setdefault("extensions", {})["task_binding"] = cfg["task_binding"]
        if cfg.get("run_policy"):
            raw.setdefault("extensions", {})["run_policy"] = cfg["run_policy"]

    raw["revision"] = revision_for(raw)
    request = Request.model_validate(raw)
    return Selection(
        request,
        raw,
        settings,
        host,
        credentials,
        runtime,
        seed,
        sources,
        bindings,
        fleet,
        schedule,
        generated,
    )
