"""Resolve one frozen Heming fleet roster into editable host documents, offline."""

from __future__ import annotations

import copy
import re
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from typing import Any

from heming.personas import (
    PeerPersonaCard,
    Persona,
    render_peer_directory,
    render_persona,
)
from heming.plugins import (
    PluginError,
    TaskBindingContext,
    TaskMember,
    get_registry,
    task_runtime,
)
from heming.python_env import PythonBindings, run_project_root
from heming.service_bindings import ServiceBindings
from heming.worker_guidance import GATEWAY_PROMPT

from .binding_models import (
    BINDING_SCHEMAS,
    Bindings,
    Resources,
)
from .common import (
    _public_arguments,
    canonical_revision,
    inventory,
    publish,
    read_yaml,
    render,
    yaml_bytes,
)
from .guidance_binding import (
    BoundGuidance,
    binding_reference,
    prepare_guidance,
    read_binding,
)
from .materials import frozen_catalog, verify_snapshot
from .selection import validate_fleet_guide

Row = dict[str, Any]
Rows = dict[str, Row]

_FILES = {
    "resources": "resources.yaml",
    "config": "run-service/config.yaml",
    "agents": "run-service/agents.yaml",
    "teams": "run-service/teams.yaml",
    "launch": "launch.yaml",
}
_OPERATOR = "admin-operator"


def _check_subset(names: set[str], valid: set[str], label: str) -> None:
    if missing := names - valid:
        raise ValueError(
            f"{label} references unknown names: {', '.join(sorted(missing))}"
        )


def _routes(
    rule: Row, senders: list[str], receivers: list[str], base: Path, source: Path
) -> list[Row]:
    route = dict(rule)
    if ref := rule.get("message_schema"):
        target = (base / ref).resolve(strict=True)
        route["message_schema"] = (
            "inputs/" + target.relative_to(source.resolve()).as_posix()
        )
    return [
        {**route, "from": left, "to": right}
        for left, right in product(senders, receivers)
        if left != right
    ]


def _resolve_frozen_persona(source: Path, ref: str, *, base: Path | None = None) -> str:
    """Resolve a persona reference to a relative POSIX path under ``source/personas/``."""
    root = source.resolve()
    personas_root = (root / "personas").resolve()
    if ref.startswith("inputs/"):
        ref = ref.removeprefix("inputs/")
    candidates: list[Path] = []
    if "/" not in ref and not ref.startswith("."):
        for suffix in ("", ".yaml", ".yml", ".json"):
            candidates.append(personas_root / f"{ref}{suffix}")
    else:
        anchor = base if base is not None else root
        candidates.append((anchor / ref).resolve())
    for candidate in candidates:
        if (
            candidate.is_file()
            and candidate.resolve() == candidate
            and candidate.is_relative_to(personas_root)
        ):
            return candidate.relative_to(root).as_posix()
    raise ValueError(f"unknown or redirected frozen persona reference: {ref!r}")


def _merge_persona_override(base_doc: Row | None, override: Row) -> Row:
    """Deep-merge a private per-instance persona override onto an optional base."""
    if base_doc is None:
        return copy.deepcopy(override)
    merged = copy.deepcopy(base_doc)
    target = merged["persona"] if isinstance(merged.get("persona"), dict) else merged
    patch = (
        override["persona"] if isinstance(override.get("persona"), dict) else override
    )
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            target[key] = {**target[key], **value}
        else:
            target[key] = copy.deepcopy(value)
    return merged


def _roster(
    source: Path, fleet: Row, args: Bindings
) -> tuple[Rows, Row, dict[str, str]]:
    _check_subset(set(args.instances), set(fleet["teams"]), "instances")
    teams: Rows = {}
    agents: Rows = {}
    role_personas: dict[str, str] = {}
    routes: list[Row] = []
    for key, ref in fleet["teams"].items():
        path = source / ref["definition"]
        team = read_yaml(path)
        names = args.instances.get(key, [])
        if len(names) > ref["count"]:
            raise ValueError(f"instances.{key} has more rows than frozen teams")
        for index in range(ref["count"]):
            overrides = names[index] if index < len(names) else {}
            _check_subset(set(overrides), {"name", *team["roles"]}, f"instances.{key}")
            name = overrides.get("name", f"{key}-{index + 1:03}")
            if not isinstance(name, str) or name in teams or name == _OPERATOR:
                raise ValueError(
                    f"instances.{key} has a duplicate, invalid or reserved team name"
                )
            roles: dict[str, list[str]] = {}
            for role, spec in team["roles"].items():
                members = overrides.get(
                    role, [f"{name}-{role}-{n + 1:03}" for n in range(spec["count"])]
                )
                if not isinstance(members, list) or len(members) != spec["count"]:
                    raise ValueError(
                        f"instances.{key}.{role} needs {spec['count']} names per team"
                    )
                roles[role] = members
                role_persona_rel = (
                    _resolve_frozen_persona(source, spec["persona"], base=path.parent)
                    if spec.get("persona")
                    else None
                )
                for agent in members:
                    if agent in agents or agent == _OPERATOR:
                        raise ValueError(f"duplicate or reserved agent name: {agent}")
                    agents[agent] = {
                        "team": name,
                        "role": role,
                        "class": spec["class"],
                        "houmao_profile": agent,
                        "git_branch": f"agents/{agent}",
                        "workdir": f"agents/{agent}",
                    }
                    if role_persona_rel is not None:
                        role_personas[agent] = role_persona_rel
            team_entry: Row = {"definition": key, "roles": roles}
            if "charter" in team and team["charter"] is not None:
                team_entry["charter"] = team["charter"]
            if "extra" in team:
                team_entry["extra"] = team["extra"]
            teams[name] = team_entry
            for rule in team.get("handoffs", []):
                routes.extend(
                    _routes(
                        rule,
                        roles[rule["from"]],
                        roles[rule["to"]],
                        path.parent,
                        source,
                    )
                )

    def endpoints(endpoint: Row) -> list[str]:
        return [
            worker
            for team in teams.values()
            if team["definition"] == endpoint["team"]
            for worker in team["roles"][endpoint["role"]]
        ]

    for rule in fleet.get("cross_team_handoffs", []):
        routes.extend(
            _routes(
                rule, endpoints(rule["from"]), endpoints(rule["to"]), source, source
            )
        )
    return agents, {"teams": teams, "handoffs": routes}, role_personas


def _resolve_communication(fleet: Row, teams_doc: Row, agents: Rows) -> Row:
    """Resolve fleet communication topology, channel groups, and peer reachability."""
    comm = fleet.get("communication") or {}
    topology = comm.get("topology", "open-fleet")
    cross_team = comm.get("cross_team") or (
        {"enabled": False, "discovery": "none", "channels": []}
        if topology == "team-only"
        else {
            "enabled": True,
            "discovery": "full" if topology == "open-fleet" else "summary",
            "channels": ["chat"],
        }
    )
    teams = teams_doc["teams"]

    def match_group(spec: Row) -> list[str]:
        selector = spec.get("members", "all")
        if selector == "all":
            return sorted(agents)
        matched: set[str] = set()
        sel_teams = set(selector.get("teams", []))
        sel_classes = set(selector.get("classes", []))
        sel_roles = {(ep["team"], ep["role"]) for ep in selector.get("roles", [])}
        for aid, row in agents.items():
            team_def = teams[row["team"]]["definition"]
            if (
                team_def in sel_teams
                or row["class"] in sel_classes
                or (team_def, row["role"]) in sel_roles
            ):
                matched.add(aid)
        return sorted(matched)

    bound_groups: dict[str, Row] = {}
    for gname, gspec in (comm.get("channel_groups") or {}).items():
        entry: Row = {
            "members": match_group(gspec),
            "channels": list(gspec.get("channels", ["chat"])),
        }
        if gspec.get("description"):
            entry["description"] = gspec["description"]
        bound_groups[gname] = entry

    allowed_pairs = {
        frozenset((left, right))
        for left, right in (cross_team.get("allowed_pairs") or [])
    }
    liaisons = {
        (ep["team"], ep["role"]) for ep in (cross_team.get("liaison_roles") or [])
    }

    reachable: dict[str, list[str]] = {}
    all_ids = sorted(agents)
    for aid in all_ids:
        row = agents[aid]
        my_team = row["team"]
        my_def = teams[my_team]["definition"]
        my_role = row["role"]
        peers: set[str] = set()

        if topology != "channel-groups":
            for other in all_ids:
                if other == aid:
                    continue
                other_row = agents[other]
                other_team = other_row["team"]
                if other_team == my_team:
                    peers.add(other)
                    continue
                if topology == "open-fleet":
                    peers.add(other)
                elif topology == "cross-team" and cross_team.get("enabled"):
                    other_def = teams[other_team]["definition"]
                    pair_ok = (
                        not allowed_pairs
                        or frozenset((my_def, other_def)) in allowed_pairs
                        or my_def == other_def
                    )
                    liaison_ok = not liaisons or (
                        (my_def, my_role) in liaisons
                        and (other_def, other_row["role"]) in liaisons
                    )
                    if pair_ok and liaison_ok:
                        peers.add(other)

        for group in bound_groups.values():
            if aid in group["members"]:
                peers.update(m for m in group["members"] if m != aid)

        reachable[aid] = sorted(peers)

    return {
        "topology": topology,
        "cross_team": cross_team,
        "channel_groups": bound_groups,
        "reachable_peers": reachable,
    }


def _select(
    source: Path,
    args: Bindings,
    agents: Rows,
    classes: Rows,
    role_personas: dict[str, str],
    guides: set[str],
    fleet_id: str,
) -> tuple[Row, dict[str, str | None], dict[str, str | None]]:
    """Apply field-level overrides (execution, python, persona, guidance)."""
    choices = args.assignments
    class_names = {row["class"] for row in agents.values()}
    _check_subset(set(choices.by_class), class_names, "assignments.by_class")
    _check_subset(set(choices.by_instance), set(agents), "assignments.by_instance")
    _check_subset(set(args.prompt_overlays), set(agents), "prompt_overlays")
    _check_subset(set(args.persona_overrides), set(agents), "persona_overrides")
    resources = args.resources
    for field, selected in [
        ("defaults", choices.defaults),
        *[(f"by_class.{k}", v) for k, v in choices.by_class.items()],
        *[(f"by_instance.{k}", w) for k, w in choices.by_instance.items()],
    ]:
        if (
            selected.execution is not None
            and selected.execution not in resources.execution_profiles
        ):
            raise ValueError(f"assignments.{field}.execution is unknown")
        if (
            selected.python_environment is not None
            and selected.python_environment not in resources.python_environments
        ):
            raise ValueError(f"assignments.{field}.python_environment is unknown")
        if (
            selected.agent_guidance not in (None, "none")
            and selected.agent_guidance not in guides
        ):
            raise ValueError(f"assignments.{field}.agent_guidance is unknown")
        if selected.persona not in (None, "none"):
            _resolve_frozen_persona(source, str(selected.persona))

    class_personas: dict[str, str | None] = {}
    for cls_name, cls_doc in classes.items():
        ref = cls_doc.get("persona")
        class_personas[cls_name] = (
            _resolve_frozen_persona(source, ref, base=source / "agents")
            if ref
            else None
        )

    python = {choices.defaults.python_environment}
    execution: set[str] = set()
    selections: dict[str, str | None] = {}
    selected_personas: dict[str, str | None] = {}
    for aid, row in agents.items():
        values = choices.defaults.model_dump()
        # Precedence for persona: defaults < class < role < by_class < by_instance
        resolved_persona: str | None = (
            None
            if choices.defaults.persona in (None, "none")
            else _resolve_frozen_persona(source, str(choices.defaults.persona))
        )
        if class_personas.get(row["class"]) is not None:
            resolved_persona = class_personas[row["class"]]
        if aid in role_personas:
            resolved_persona = role_personas[aid]

        for override in (
            choices.by_class.get(row["class"]),
            choices.by_instance.get(aid),
        ):
            if override:
                dumped = override.model_dump(exclude_none=True)
                if "persona" in dumped:
                    choice_p = dumped["persona"]
                    resolved_persona = (
                        None
                        if choice_p == "none"
                        else _resolve_frozen_persona(source, str(choice_p))
                    )
                values.update(dumped)
        row["execution"] = values["execution"]
        selections[aid] = values["agent_guidance"]
        selected_personas[aid] = resolved_persona
        if resolved_persona is not None:
            row["persona"] = f"inputs/{resolved_persona}"
        execution.add(row["execution"])
        if values["python_environment"] != choices.defaults.python_environment:
            row["python_environment"] = values["python_environment"]
            python.add(row["python_environment"])

    models = {resources.execution_profiles[key].model for key in execution}
    include: dict[str, Any] = {
        "python_environments": python,
        "python_projects": {
            resources.python_environments[key].project for key in python
        },
        "model_providers": {resources.models[key].provider for key in models},
        "models": models,
        "execution_profiles": execution,
        "service_providers": {item.provider for item in args.services.values()},
        "extra": True,
    }
    bound = resources.model_dump(mode="json", include=include, exclude_unset=True)
    for project in bound["python_projects"].values():
        if "template" in project:
            root = run_project_root(Path(args.space), fleet_id, args.run_id)
            project.update(
                scope="per-run",
                fleet_id=fleet_id,
                run_id=args.run_id,
                manifest=str(root / "pixi.toml"),
            )
    return bound, selections, selected_personas


def _attach_persona_cards(
    source: Path,
    agents: Rows,
    selected_personas: dict[str, str | None],
    config: Row,
    teams_doc: Row,
) -> None:
    """Attach public peer-discovery persona cards to bound agent entries."""
    chat_groups = config.get("chat", {}).get("groups", {})
    email_addrs = config.get("email", {}).get("addresses", {})
    comm_groups = (teams_doc.get("communication") or {}).get("channel_groups", {})

    for aid, row in agents.items():
        persona_rel = selected_personas.get(aid)
        if persona_rel is None:
            continue
        channels: list[str] = []
        for gname, grp in chat_groups.items():
            if aid in grp["members"]:
                channels.append(f"chat:{gname}")
        if aid in email_addrs:
            channels.append("email")
        for gname, grp in comm_groups.items():
            if aid in grp["members"]:
                channels.append(f"group:{gname}")
        model = Persona.from_document(read_yaml(source / persona_rel))
        row["persona_card"] = model.to_peer_card(
            agent_id=aid,
            role=row["role"],
            team=row["team"],
            channels=channels,
        ).to_dict()


def _required_services(fleet: Row) -> set[str]:
    declared = fleet["services"]
    enabled = {"git"}
    if declared.get("chat"):
        enabled.add("chat")
    if declared.get("email", {}).get("enabled"):
        enabled.add("email")
    if declared.get("model_observer"):
        enabled.add("model_observer")
    for extra_name in declared.get("extra_services", {}):
        enabled.add(extra_name)
    return enabled


def _check_services(fleet: Row, bindings: ServiceBindings) -> None:
    required = _required_services(fleet)
    missing = required - bindings.services.keys()
    if missing:
        raise ValueError(
            f"services missing required bindings: {', '.join(sorted(missing))}"
        )
    if disabled := bindings.services.keys() - required:
        raise ValueError(
            f"services selected for disabled channels: {', '.join(sorted(disabled))}"
        )
    for name in ("git", "chat", "email"):
        if (
            name in required
            and fleet["services"][name]["provider"] != bindings.provider(name).kind
        ):
            raise ValueError(
                f"services.{name} protocol differs from the specialization"
            )
    for extra_name, extra_decl in fleet["services"].get("extra_services", {}).items():
        declared_kind = extra_decl.get("provider")
        if (
            isinstance(declared_kind, str)
            and bindings.provider(extra_name).kind != declared_kind
        ):
            raise ValueError(
                f"services.{extra_name} protocol differs from the specialization"
            )


def _service(
    args: Bindings, fleet: Row, classes: Rows, agents: Rows, run: Path, workspace: Path
) -> Row:
    services = fleet["services"]
    bindings = args.service_bindings()
    _check_services(fleet, bindings)
    registration = (
        args.registration
        or sha256(f"{fleet['fleet_id']}/{args.run_id}".encode()).hexdigest()[:24]
    )
    git = services["git"]
    repositories = {
        classes[row["class"]]["git"]["repository"] for row in agents.values()
    }
    if len(repositories) != 1:
        raise ValueError("git.repository must be shared across all workers")
    repo = repositories.pop()
    declaration = git["repositories"][repo]
    config: Row = {
        "fleet_id": fleet["fleet_id"],
        "run_id": args.run_id,
        "registration": registration,
        "service_bindings_version": bindings.schema_version,
        "services": args.model_dump(
            mode="json", include={"services"}, exclude_unset=True
        )["services"],
        "workspace_root": str(workspace),
        "python_environment": args.assignments.defaults.python_environment,
        "task_ref": "inputs/fleet-spec.yaml#/task",
        "operator": fleet["operator"],
        "reminder_interval_seconds": fleet["instructions"]["reminder_interval_seconds"],
        "state_store": args.state_store.model_dump()
        if args.state_store
        else {"backend": "sqlite", "path": str(run / "run-service/state/run.sqlite")},
        "git": {
            "provider": git["provider"],
            "repository": repo,
            "protected_branches": declaration["protected_branches"],
            "accounts": args.git_accounts
            if args.git_accounts is not None
            else {name: f"{registration}-{name}" for name in agents},
        },
    }
    if args.git_url:
        config["git"]["url"] = args.git_url
    elif args.services["git"].provisioning == "existing":
        config["git"]["url"] = bindings.effective_endpoint("git")
    if "extra" in fleet:
        config["extra"] = fleet["extra"]
    if declaration.get("seed"):
        config["git"]["seed"] = declaration["seed"]

    def audience(rule: Row, channel: str | None = None) -> list[str]:
        selector = rule.get("members", "all")
        return [
            aid
            for aid, row in agents.items()
            if (selector == "all" or row["class"] in selector["classes"])
            and (not channel or classes[row["class"]]["communication"][channel])
        ]

    if chat := services.get("chat"):
        config["chat"] = {
            "provider": chat["provider"],
            "groups": {
                key: {
                    "namespace": f"{registration}-{key}",
                    "members": audience(group, "chat"),
                    "operator": _OPERATOR,
                }
                for key, group in chat["groups"].items()
            },
        }
    if (mail := services.get("email")) and mail["enabled"]:
        if not args.email_domain or not mail.get("provider"):
            raise ValueError(
                "email_domain and email.provider are required with email enabled"
            )
        config["email"] = {
            "provider": mail["provider"],
            "jmap_url": bindings.effective_endpoint("email"),
            "addresses": {
                name: f"{name}@{args.email_domain}"
                for name in [*audience(mail, "email"), _OPERATOR]
            },
        }
    if (search := services.get("websearch")) and search["enabled"]:
        config["websearch"] = {"enabled": True, **(args.websearch or {})}
    elif args.websearch:
        raise ValueError("websearch arguments require the service in fleet-spec.yaml")
    if observer := services.get("model_observer"):
        config["model_observer"] = {
            "members": audience(observer),
            "scope": registration,
            "record": observer["record"],
        }

    declared_extra = services.get("extra_services") or {}
    if unknown_extra := set(args.extra_services) - set(declared_extra):
        raise ValueError(
            f"extra_services arguments reference undeclared services: {', '.join(sorted(unknown_extra))}"
        )
    if declared_extra:
        config["extra_services"] = {
            svc_name: {**svc_decl, **args.extra_services.get(svc_name, {})}
            for svc_name, svc_decl in declared_extra.items()
        }

    registry = get_registry()
    if args.run_policy.extensions:
        validated_ext = registry.validate_policy_extensions(args.run_policy.extensions)
        config["run_policy"] = {"extensions": validated_ext}
    return config


def _task_declaration(
    fleet: Row, config: Row, agents: Rows, bindings: ServiceBindings, arguments: Row
) -> Row:
    task = fleet["task"]
    try:
        plugin = get_registry().require_task(task.get("kind", "general"))
    except PluginError as exc:
        raise ValueError(f"fleet-spec.yaml task.kind: {exc}") from None
    policy = config.get("run_policy", {}).get("extensions", {})
    if set(policy) - {plugin.policy_section}:
        raise ValueError("run_policy extension does not belong to the selected task")
    views = {}
    for name, selection in bindings.services.items():
        provider = bindings.provider(name)
        view = (
            config["extra_services"][name]
            if name in config.get("extra_services", {})
            else config[name]
        )
        views[name] = {
            "view": view,
            "kind": provider.kind,
            "endpoint": bindings.effective_endpoint(name)
            if provider.endpoint
            else None,
            "assignment": selection.model_dump(mode="json", exclude_none=True),
        }
    context = TaskBindingContext(
        task=task,
        registration=config["registration"],
        policy=policy,
        services=views,
        members={
            aid: TaskMember(team=row["team"], role=row["role"], class_id=row["class"])
            for aid, row in sorted(agents.items())
        },
    )
    runtime = task_runtime(plugin, context).model_dump(mode="json")
    bound = plugin.bind_task(
        copy.deepcopy(task.get("spec", {})), bindings=copy.deepcopy(arguments)
    )
    if _public_arguments(bound) != bound:
        raise ValueError("task_binding must contain only public data")
    return {
        "task_binding": bound,
        "task_runtime": runtime,
        "task_revision": canonical_revision(
            {
                "context": context.model_dump(mode="json"),
                "binding": bound,
                "runtime": runtime,
                "providers": {
                    name: bindings.provider(name).model_dump(mode="json")
                    for name in views
                },
            }
        ),
    }


def _launch(args: Bindings, run: Path, config: Row, agents: Rows) -> Row:
    chat = {
        member
        for group in config.get("chat", {}).get("groups", {}).values()
        for member in group["members"]
    }
    profiles: Rows = {}
    for index, (name, row) in enumerate(agents.items()):
        port = args.first_port + 2 * index
        profile: Row = {"web_port": port, "gateway_port": port + 1}
        if name in chat:
            profile["plugins_config"] = str(
                Path(config["workspace_root"])
                / row["workdir"]
                / ".heming/cccc-plugins.json"
            )
        if name in args.prompt_overlays:
            profile["prompt_overlay"] = args.prompt_overlays[name]
        profiles[name] = profile
    return {
        "project": str(run / "instantiation/houmao"),
        "registry": str(run / "houmao-registry"),
        "launch_order": list(agents),
        "profiles": profiles,
    }


def _classes(source: Path, agents: Rows) -> Rows:
    return {
        key: read_yaml(source / "agents" / f"{key}.yaml")
        for key in {row["class"] for row in agents.values()}
    }


def _render_file(path: Path, context: Row) -> bytes:
    if path.suffix != ".j2":
        return path.read_bytes()
    try:
        return render(path.read_text(encoding="utf-8"), context).encode()
    except ValueError as exc:
        raise ValueError(f"{context['agent_name']}/{path.name}: {exc}") from None


def _peer_cards_for(agent_id: str, docs: Rows) -> list[PeerPersonaCard]:
    agents = docs["agents"]["agents"]
    comm = docs["teams"].get("communication") or {}
    peers = comm.get("reachable_peers", {}).get(agent_id, [])
    cross_discovery = (comm.get("cross_team") or {}).get("discovery", "full")
    my_team = agents[agent_id]["team"]
    cards: list[PeerPersonaCard] = []
    for peer_id in peers:
        peer_row = agents[peer_id]
        same_team = peer_row["team"] == my_team
        if not same_team and cross_discovery == "none":
            continue
        card_data = peer_row.get("persona_card")
        if isinstance(card_data, dict):
            if not same_team and cross_discovery == "summary":
                cards.append(
                    PeerPersonaCard(
                        name=str(card_data.get("name", peer_id)),
                        agent_id=peer_id,
                        role=peer_row["role"],
                        team=peer_row["team"],
                        occupation_title=card_data.get("occupation_title"),
                        summary=card_data.get("summary"),
                        channels=tuple(card_data.get("channels", ())),
                    )
                )
            else:
                cards.append(
                    PeerPersonaCard(
                        name=str(card_data.get("name", peer_id)),
                        agent_id=peer_id,
                        role=peer_row["role"],
                        team=peer_row["team"],
                        occupation_title=card_data.get("occupation_title"),
                        summary=card_data.get("summary"),
                        skills=tuple(card_data.get("skills", ())),
                        style=card_data.get("style"),
                        communication_norms=tuple(
                            card_data.get("communication_norms", ())
                        ),
                        channels=tuple(card_data.get("channels", ())),
                    )
                )
        else:
            cards.append(
                PeerPersonaCard(
                    name=peer_id,
                    agent_id=peer_id,
                    role=peer_row["role"],
                    team=peer_row["team"],
                )
            )
    return cards


def _instructions(
    source: Path,
    fleet: Row,
    classes: Rows,
    docs: Rows,
    *,
    selected_personas: dict[str, str | None],
    persona_overrides: dict[str, Row],
) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for name, row in docs["agents"]["agents"].items():
        definition = classes[row["class"]]
        prefix = f"instructions/{name}"
        context = {
            "agent_class_name": row["class"],
            "agent_name": name,
            "team_name": row["team"],
            "role": row["role"],
            "agent": row,
            "extra": definition.get("extra", {}),
            "fleet": fleet,
            "config": docs["config"],
            "resources": docs["resources"],
            "team": docs["teams"]["teams"][row["team"]],
        }

        result[f"{prefix}/AGENTS.md"] = (
            source / fleet["instructions"]["workspace_guide"]
        ).read_bytes()
        result[f"{prefix}/reminder.md"] = GATEWAY_PROMPT.encode()
        validate_fleet_guide(result[f"{prefix}/AGENTS.md"].decode())

        persona_rel = selected_personas.get(name)
        base_persona = read_yaml(source / persona_rel) if persona_rel else None
        override = persona_overrides.get(name)
        if base_persona is not None or override is not None:
            effective_doc = (
                _merge_persona_override(base_persona, override)
                if override is not None
                else base_persona
            )
            rendered_persona = render_persona(Persona.from_document(effective_doc))
            if rendered_persona:
                result[f"{prefix}/persona.md"] = rendered_persona.encode("utf-8")

        peer_cards = _peer_cards_for(name, docs)
        if peer_cards:
            directory_md = render_peer_directory(peer_cards)
            if directory_md:
                result[f"{prefix}/peers.md"] = directory_md.encode("utf-8")

        for ref in definition["skills"]:
            skill = (source / "agents" / ref).resolve()
            if any(skill.rglob("*.j2")):
                for path in sorted(skill.rglob("*")):
                    if path.is_file():
                        rel = path.relative_to(skill).as_posix().removesuffix(".j2")
                        dest = f"{prefix}/skills/{skill.name}/{rel}"
                        if dest in result:
                            raise ValueError(f"rendered material collision: {dest}")
                        result[dest] = _render_file(path, context)
    return result


def _verify_membership(source: Path, fleet: Row, docs: Rows) -> None:
    agents = docs["agents"]["agents"]
    teams = docs["teams"]["teams"]
    if Counter(team["definition"] for team in teams.values()) != Counter(
        {key: value["count"] for key, value in fleet["teams"].items()}
    ):
        raise ValueError("teams.yaml: wrong frozen team multiplicity")
    slots: set[str] = set()
    for team_name, team in teams.items():
        kind = team["definition"]
        definition = read_yaml(source / fleet["teams"][kind]["definition"])
        if team_name == _OPERATOR or team["roles"].keys() != definition["roles"].keys():
            raise ValueError(f"teams.{team_name}: invalid team or missing roles")
        for role, names in team["roles"].items():
            spec = definition["roles"][role]
            if len(names) != spec["count"]:
                raise ValueError(f"teams.{team_name}.{role}: invalid role multiplicity")
            for name in names:
                if name == _OPERATOR or name in slots or name not in agents:
                    raise ValueError(
                        f"teams.{team_name}.{role}: unknown or duplicate membership"
                    )
                row = agents[name]
                if (row["team"], row["role"], row["class"]) != (
                    team_name,
                    role,
                    spec["class"],
                ):
                    raise ValueError(f"agents.{name}: invalid team, role or class")
                slots.add(name)
    if slots != set(agents):
        raise ValueError("agents.yaml: worker without a team")
    for route in docs["teams"].get("handoffs", []):
        if route["from"] == route["to"] or not {route["from"], route["to"]} <= slots:
            raise ValueError("teams.yaml: invalid handoff endpoint")
        if ref := route.get("message_schema"):
            path = Path(ref)
            if (
                path.parts[:2] != ("inputs", "message-schemas")
                or ".." in path.parts
                or not source.joinpath(*path.parts[1:]).is_file()
            ):
                raise ValueError("teams.yaml: invalid handoff message_schema")


def _branch_name(name: str) -> bool:
    return (
        len(name) <= 200
        and name != "HEAD"
        and ".." not in name
        and name.split("/")[0] not in {"heming-tests", "refs"}
        and all(
            re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", part)
            and not part.endswith((".", ".lock"))
            for part in name.split("/")
        )
    )


def _verify_repository(config: Row, agents: Rows, fleet: Row) -> None:
    git = config["git"]
    name = git["repository"]
    selection = config["services"]["git"]
    declaration = fleet["services"]["git"]["repositories"].get(name)
    if not declaration or selection.get("repository", name) != name:
        raise ValueError("git.repository differs from the selected repository")
    accounts = git["accounts"]
    ids = {account.casefold() for account in accounts.values()}
    if (
        set(accounts) != agents.keys()
        or len(ids) != len(agents)
        or ids.intersection({_OPERATOR, "heming-test"})
        or any(not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", item) for item in ids)
    ):
        raise ValueError("git.accounts must map each instance to a distinct account")
    if git.get("seed") != declaration.get("seed"):
        raise ValueError("git.seed differs from the frozen seed")
    protected = git["protected_branches"]
    if (
        declaration["default_branch"] not in protected
        or not set(declaration["protected_branches"]) <= set(protected)
        or len(protected) != len(set(protected))
        or any(not _branch_name(branch) for branch in protected)
    ):
        raise ValueError("git.protected_branches must protect the declared branches")
    branches = set(protected)
    for aid, row in agents.items():
        branch = row["git_branch"]
        if not _branch_name(branch) or any(
            branch == other
            or branch.startswith(other + "/")
            or other.startswith(branch + "/")
            for other in branches
        ):
            raise ValueError(f"agents.{aid}.git_branch is invalid, protected or shared")
        branches.add(branch)


def _verify_config(
    config: Row, launch: Row, agents: Rows, fleet: Row, bindings: ServiceBindings
) -> None:
    if config["fleet_id"] != fleet["fleet_id"] or not all(
        config.get(field)
        for field in (
            "workspace_root",
            "registration",
            "operator",
            "task_ref",
            "reminder_interval_seconds",
            "state_store",
            "git",
        )
    ):
        raise ValueError("config.yaml: incomplete or foreign run binding")
    if (
        config["reminder_interval_seconds"]
        != fleet["instructions"]["reminder_interval_seconds"]
    ):
        raise ValueError("reminder interval differs from the frozen selection")
    workspace = Path(config["workspace_root"])
    if workspace.parts[-3:] != ("workspaces", config["fleet_id"], config["run_id"]):
        raise ValueError("config.yaml: wrong workspace_root")
    run = (
        workspace.parents[2] / "fleets" / config["fleet_id"] / "runs" / config["run_id"]
    )
    if (
        Path(launch["project"]) != run / "instantiation/houmao"
        or Path(launch["registry"]) != run / "houmao-registry"
    ):
        raise ValueError("launch.yaml: wrong project or registry for run")
    if config["state_store"]["backend"] == "sqlite" and not Path(
        config["state_store"]["path"]
    ).is_relative_to(run):
        raise ValueError("config.yaml: state_store must belong to the run")
    _check_services(fleet, bindings)
    for service in bindings.services:
        if service in ("git", "chat", "email", "model_observer"):
            if not config.get(service):
                raise ValueError(
                    f"config.yaml: missing {service} for services.{service}"
                )
            if (
                service in ("chat", "email", "git")
                and config[service]["provider"] != bindings.provider(service).kind
            ):
                raise ValueError(f"config.yaml: inconsistent {service}.provider")
        elif service not in (config.get("extra_services") or {}):
            raise ValueError(
                f"config.yaml: missing extra_services.{service} for services.{service}"
            )
    if "service_bindings_version" not in config:
        raise ValueError("config.yaml: missing service_bindings_version")
    roster = set(agents)
    if {aid.casefold() for aid in roster} & {_OPERATOR, "heming-test", "all"} or len(
        {aid.casefold() for aid in roster}
    ) != len(roster):
        raise ValueError("agents: duplicate or reserved principal")
    _verify_repository(config, agents, fleet)
    chat_members: set[str] = set()
    if chat := config.get("chat"):
        if chat["groups"].keys() != fleet["services"]["chat"]["groups"].keys():
            raise ValueError("chat.groups must cover the selected groups")
        namespaces: set[str] = set()
        for key, group in chat["groups"].items():
            _check_subset(set(group["members"]), roster, f"chat.groups.{key}.members")
            if group["namespace"] in namespaces or len(group["members"]) != len(
                set(group["members"])
            ):
                raise ValueError(f"chat.groups.{key}: duplicate namespace or member")
            namespaces.add(group["namespace"])
            chat_members.update(group["members"])
    if mail := config.get("email"):
        addresses = mail["addresses"]
        if (
            _OPERATOR not in addresses
            or len({addr.casefold() for addr in addresses.values()}) != len(addresses)
            or any(
                not re.fullmatch(r"[^\s@]+@[a-zA-Z0-9][a-zA-Z0-9.-]*", addr)
                for addr in addresses.values()
            )
        ):
            raise ValueError(
                "email.addresses needs distinct addresses including admin-operator"
            )
        _check_subset(set(addresses), roster | {_OPERATOR}, "email.addresses")
    if observer := config.get("model_observer"):
        _check_subset(set(observer["members"]), roster, "model_observer.members")
        if observer["scope"] != config["registration"] or len(
            set(observer["members"])
        ) != len(observer["members"]):
            raise ValueError(
                "model_observer: foreign registration or duplicate members"
            )
    if run_policy := config.get("run_policy"):
        extensions = run_policy.get("extensions") or {}
        if extensions:
            get_registry().validate_policy_extensions(extensions)

    if (
        set(launch["profiles"]) != roster
        or len(launch["launch_order"]) != len(roster)
        or set(launch["launch_order"]) != roster
    ):
        raise ValueError(
            "launch.yaml: profiles and launch_order must each cover the roster once"
        )
    ports = {
        route.relay.port for route in bindings.service_providers.values() if route.relay
    }
    profiles: set[str] = set()
    for aid, row in agents.items():
        if row["houmao_profile"] in profiles or row["workdir"] != f"agents/{aid}":
            raise ValueError(f"agents.{aid}: duplicate profile or wrong workdir")
        profiles.add(row["houmao_profile"])
        profile = launch["profiles"][aid]
        if bool(profile.get("plugins_config")) != (aid in chat_members):
            raise ValueError(
                f"profiles.{aid}.plugins_config differs from the chat membership"
            )
        if (plugin := profile.get("plugins_config")) and not Path(
            plugin
        ).is_relative_to(workspace / row["workdir"]):
            raise ValueError(f"profiles.{aid}.plugins_config must belong to the worker")
        for port in (profile["gateway_port"], profile["web_port"]):
            if port in ports:
                raise ValueError(f"profiles.{aid}: duplicate launch port {port}")
            ports.add(port)


def _validate(
    source: Path, fleet: Row, docs: Rows, arguments: Row, *, initialize: bool = False
) -> None:
    for key, data in docs.items():
        BINDING_SCHEMAS[key].model_validate(data)
    config = docs["config"]
    agents = docs["agents"]["agents"]
    _verify_membership(source, fleet, docs)
    bindings = ServiceBindings.from_documents(docs["resources"], config)
    _verify_config(config, docs["launch"], agents, fleet, bindings)
    declaration = _task_declaration(fleet, config, agents, bindings, arguments)
    if initialize:
        config.update(declaration)
    elif any(config.get(key) != value for key, value in declaration.items()):
        raise ValueError(
            "task binding, runtime grants or revision differ from verified inputs"
        )
    resources = Resources.model_validate(docs["resources"])
    classes = _classes(source, agents)
    if config["python_environment"] not in resources.python_environments:
        raise ValueError("config.yaml: unknown python_environment")
    for aid, row in agents.items():
        if (
            row.get("python_environment", config["python_environment"])
            not in resources.python_environments
        ):
            raise ValueError(f"agents.{aid}.python_environment is unknown")
        profile = resources.execution_profiles.get(row["execution"])
        if profile is None:
            raise ValueError(f"agents.{aid}.execution is unknown")
        cls = classes[row["class"]]
        if cls["git"]["repository"] != config["git"]["repository"]:
            raise ValueError(f"agents.{aid}: wrong Git repository")
        if set(cls.get("required_capabilities", [])) - set(profile.capabilities):
            raise ValueError(f"agents.{aid}.execution lacks required_capabilities")
        if row.get("persona"):
            _resolve_frozen_persona(source, row["persona"])
    python = PythonBindings.model_validate(
        {
            "fleet_id": config["fleet_id"],
            "projects": resources.python_projects,
            "default": resources.python_environments[config["python_environment"]],
        }
    )
    python.check_run(config["run_id"], Path(config["workspace_root"]))


def native_revision(root: Path) -> str:
    """Pin public run inputs independently of mutable native preparation records."""
    contents = {}
    for name in (*_FILES.values(), "instructions"):
        path = root / name
        if path.resolve() != path.absolute():
            raise ValueError("redirected native binding")
        contents[name] = (
            inventory(path)
            if name == "instructions"
            else sha256(path.read_bytes()).hexdigest()
        )
    return canonical_revision(
        {
            "documents": contents,
            "inputs": inventory(root.parent / "inputs", frozen=True),
        }
    )


def _public_run(root: Path, *, pin: str | None = None) -> tuple[Row, Rows, str | None]:
    source = root.parent / "inputs"
    if pin is None:
        fleet = verify_snapshot(source, public_only=True)
    else:
        if native_revision(root) != pin:
            raise ValueError("changed native preparation inputs")
        fleet = read_yaml(source / "fleet-spec.yaml")
    manifest = root / "provenance/manifest.yaml"
    if manifest.resolve() != manifest.absolute() or not manifest.is_file():
        raise ValueError("missing or redirected binding provenance")
    record = read_yaml(manifest).get("bind")
    if not isinstance(record, dict) or record.get("sources") != inventory(
        source, frozen=True
    ):
        raise ValueError("frozen input inventory differs from the bound snapshot")
    docs: Rows = {}
    for key, relative in _FILES.items():
        path = root / relative
        if path.resolve() != path.absolute() or not path.is_file():
            raise ValueError(f"missing or redirected {relative}")
        docs[key] = read_yaml(path)
    if pin is None:
        _validate(source, fleet, docs, record["arguments"])
    reference = binding_reference(fleet, record)
    for aid in docs["agents"]["agents"]:
        for name in ("AGENTS.md", "reminder.md"):
            path = root / "instructions" / aid / name
            if path.resolve() != path.absolute() or not path.is_file():
                raise ValueError(
                    f"missing or redirected instructions for {aid}: {name}"
                )
            content = path.read_bytes()
            if name == "AGENTS.md":
                try:
                    validate_fleet_guide(content.decode())
                except ValueError:
                    raise ValueError(f"invalid guide for {aid}") from None
            elif content != GATEWAY_PROMPT.encode():
                raise ValueError(f"invalid reminder for {aid}")
    docs["agents"] = docs["agents"]["agents"]
    return fleet, docs, reference


def verified_binding(root: Path) -> tuple[Row, Rows, BoundGuidance]:
    """Read the operator's complete initial assignment and verify its public pairing.

    Parameters
    ----------
    root : Path
        Instantiation directory adjacent to the frozen inputs and private guidance.

    Returns
    -------
    tuple of (Row, Rows, BoundGuidance)
        Verified frozen fleet spec, effective binding documents, and guidance.
    """
    fleet, docs, reference = _public_run(root)
    guidance = read_binding(root.parent / "inputs", fleet, docs, reference)
    return fleet, docs, guidance


def verified_run(root: Path, *, public_only: bool = False) -> tuple[Row, Rows]:
    """Load the frozen fleet and validated current host documents together.

    Parameters
    ----------
    root : Path
        Instantiation directory adjacent to the frozen inputs.
    public_only : bool, optional
        Limit native preparation to the public inventory and bound instructions.

    Returns
    -------
    tuple of (Row, Rows)
        The verified frozen specialization and effective documents, with
        the agents mapping indexed by instance.
    """
    if public_only:
        from heming.plugins.selection import native_pin

        fleet, docs, _ = _public_run(root, pin=native_pin())
    else:
        fleet, docs, _guidance = verified_binding(root)
    return fleet, docs


def validate_bindings(root: Path, *, public_only: bool = False) -> dict[str, Any]:
    """Validate an edited host handoff against its frozen roster.

    Parameters
    ----------
    root : Path
        Instantiation directory adjacent to the frozen inputs.
    public_only : bool, optional
        Limit native preparation to the public inventory and bound instructions.

    Returns
    -------
    dict of str to Any
        Effective documents, with the agents mapping indexed by instance.
    """
    return verified_run(root, public_only=public_only)[1]


def bind(
    source: Path,
    output: Path,
    arguments: dict[str, Any],
    *,
    force: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Write a run's complete host binding from immutable fleet inputs.

    Parameters
    ----------
    source, output
        Frozen inputs and selected instantiation output directories.
    arguments
        Fully composed public binding arguments for the target host.
    force, dry_run
        Replace only an editable binding or preview the publication.

    Returns
    -------
    dict of str to Any
        Publication plan containing the selected paths.
    """
    args = Bindings.model_validate(arguments)
    fleet = verify_snapshot(source, public_only=True)
    run = Path(args.space) / "fleets" / fleet["fleet_id"] / "runs" / args.run_id
    workspace = Path(args.space) / "workspaces" / fleet["fleet_id"] / args.run_id
    agents, teams, role_personas = _roster(source, fleet, args)
    classes = _classes(source, agents)
    catalog = frozen_catalog(source)
    resources, selections, selected_personas = _select(
        source,
        args,
        agents,
        classes,
        role_personas,
        set(catalog.guides),
        fleet["fleet_id"],
    )
    for row in agents.values():
        if "extra" in classes[row["class"]]:
            row["extra"] = classes[row["class"]]["extra"]
    config = _service(args, fleet, classes, agents, run, workspace)
    teams["communication"] = _resolve_communication(fleet, teams, agents)
    _attach_persona_cards(source, agents, selected_personas, config, teams)
    docs = {
        "config": config,
        "teams": teams,
        "agents": {"agents": agents},
        "resources": resources,
        "launch": _launch(args, run, config, agents),
    }
    _validate(source, fleet, docs, _public_arguments(arguments), initialize=True)
    prepared = prepare_guidance(fleet, config, agents, catalog, selections)
    files = {_FILES[key]: yaml_bytes(value) for key, value in docs.items()}
    files.update(
        _instructions(
            source,
            fleet,
            classes,
            docs,
            selected_personas=selected_personas,
            persona_overrides=args.persona_overrides,
        )
    )

    def publish_binding(*, preview: bool) -> Row:
        return publish(
            output,
            files,
            source=source,
            force=force,
            dry_run=preview,
            stage="bind",
            arguments=arguments,
            guidance_binding_sha256=prepared.digest if prepared else None,
        )

    if prepared:
        plan = publish_binding(preview=True)
        prepared.protect(output, dry_run=dry_run)
        if dry_run:
            return plan
    return publish_binding(preview=dry_run)
