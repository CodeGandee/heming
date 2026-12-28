"""Publish public assignments and verify installed worker discovery on the host."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from threading import Lock
from urllib.parse import quote, urlsplit

from heming.campaign import uds_request
from heming.fleet.binding import validate_bindings, verified_binding
from heming.fleet.selection import validate_fleet_guide
from heming.fleet.system_skills import HARNESS, read_bundle
from heming.mgr.admin_auth import admin_token
from heming.mgr.catalog import command_catalog
from heming.mgr.client import HemingMgrClient, HemingMgrError
from heming.plugins.selection import selected
from heming.python_env import PythonBindings, PythonPair, observe
from heming.support import OPERATOR
from heming.worker_guidance import (
    CATALOG_VERSION,
    GATEWAY_PROMPT,
    GuidanceDocument,
    Task,
    channel_bindings,
    task_blocks,
)

from .deployment import Deployment
from .support_access import (
    WorkerCommand,
    as_member,
    grant,
    native_path,
    worker_launch,
    worker_uid,
)
from .support_inputs import (
    Blocked,
    Object,
    Selection,
    checked_path,
    digest,
    document,
    require,
)
from .support_workers import _check_roster, _git_helper, _manager_probe
from .worker_prompts import KICKOFF, validate_prompt

_PREPARED = {"desired": "prepared", "epoch": 0, "deadline_utc": None}


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _canonical(value: object) -> str:
    return _sha(json.dumps(value, sort_keys=True, separators=(",", ":")))


def _install(path: Path, text: str) -> str:
    checked_path(path)
    if not path.exists():
        with path.open("x", encoding="utf-8") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(text)
    require(digest(path) == _sha(text), "conflicting worker instruction file")
    return _sha(text)


def _guide(prepared: Path, aid: str) -> str:
    path = checked_path(prepared / "instructions" / aid / "AGENTS.md")
    text = path.read_bytes().decode()
    try:
        validate_fleet_guide(text)
    except ValueError as exc:
        raise Blocked(f"invalid fleet guide for {aid}: {exc}") from None
    return text


def _harness(prepared: Path, roster: set[str], docs: Object | None = None) -> Object:
    if docs is None:
        docs = validate_bindings(prepared)
    require(docs["agents"].keys() == roster, "fleet roster mismatch")
    bundle = read_bundle(prepared.parent / "inputs/skills/system" / HARNESS)
    return {"name": HARNESS, "version": bundle.version, "digest": bundle.digest}


def _profile(prepared: Path, docs: Object, aid: str, task_id: str) -> Object:
    row = docs["agents"][aid]
    base = document(
        checked_path(prepared.parent / "inputs/agents" / f"{row['class']}.yaml")
    ).get("system_prompt")
    overlay = docs["launch"]["profiles"][aid].get("prompt_overlay")
    try:
        if base is not None:
            validate_prompt(base, forbidden=(aid, task_id))
        if overlay is not None:
            validate_prompt(overlay, forbidden=(aid, task_id))
    except ValueError as exc:
        raise Blocked(f"invalid profile prompt for {aid}: {exc}") from None
    return {
        "profile": row["houmao_profile"],
        "prompt": _canonical({"base": base, "overlay": overlay}),
        "overlay": "append" if overlay else None,
    }


def _verified_seed(
    prepared: Path, workflow: Object, reference: str | None
) -> GuidanceDocument:
    """Recheck the private pairing against the selected or staged workflow."""
    try:
        fleet, docs, bound = verified_binding(prepared)
    except (OSError, ValueError, TypeError, KeyError):
        raise Blocked("invalid guidance binding or protected materials") from None
    expected_task: Object = {
        "task_id": fleet["task"]["task_id"],
        "guidance_sha256": bound.seed_sha256,
    }
    if "kind" in fleet["task"]:
        expected_task["kind"] = fleet["task"]["kind"]
    require(
        reference == bound.binding_sha256
        and workflow["task"] == expected_task
        and all(
            workflow[key] == docs["config"][key]
            for key in ("fleet_id", "run_id", "registration")
        ),
        "changed guidance binding, restage the fleet",
    )
    return bound.seed


def _public_workflow(assignment: Object, resource_revision: str) -> Object:
    """Publish only the manager's verified roster and assignment contract.

    Task-specific settings remain in the protected runtime. Persona cards are
    projected through each member's allowed peer directory.
    """
    fields = (
        "team",
        "role",
        "class",
        "execution",
        "houmao_profile",
        "git_branch",
        "workdir",
        "python_environment",
    )
    task = assignment["task"]
    public = {
        **{k: assignment[k] for k in ("fleet_id", "run_id", "registration")},
        "resource_revision": resource_revision,
        "task": {
            k: task[k] for k in ("task_id", "kind", "guidance_sha256") if k in task
        },
        "agents": {
            aid: {k: agent[k] for k in fields if k in agent}
            for aid, agent in assignment["agents"].items()
        },
        "teams": {
            tid: {k: team[k] for k in ("definition", "roles", "charter") if k in team}
            for tid, team in assignment["teams"].items()
        },
        "handoffs": assignment["handoffs"],
    }
    if communication := assignment.get("communication"):
        public["communication_topology"] = communication["topology"]
    return public


def instruction_sources(selection: Selection) -> Object:
    """Validate the bound worker assignments without touching destination files.

    Parameters
    ----------
    selection : Selection
        Verified fleet deployment selection.

    Returns
    -------
    dict of str to Any
        Private assignment, material digests, and capability choices.
    """
    fleet = selection.fleet
    if fleet is None:
        raise Blocked("missing fleet assignment")
    prepared = checked_path(selection.runtime["instantiation"])
    harness = _harness(
        prepared, {a.agent_id for a in selection.request.agents}, fleet.docs
    )
    workflow = _public_workflow(fleet.assignment, selection.request.revision)
    assignment = workflow["task"]
    seed = _verified_seed(prepared, workflow, fleet.guidance_binding_sha256)
    require(
        seed.by_instance.keys() <= fleet.docs["agents"].keys(),
        "unknown guidance target",
    )
    task: Object = {
        "task_id": assignment["task_id"],
        "objectives": seed.task.objectives,
        "reporting": [],
        "digest": _canonical(assignment),
    }
    if "kind" in assignment:
        task["kind"] = assignment["kind"]
    interval = fleet.docs["config"]["reminder_interval_seconds"]
    require(type(interval) is int and interval > 0, "invalid reminder interval")
    workers: Object = {}
    for agent in selection.request.agents:
        aid = agent.agent_id
        profile = _profile(prepared, fleet.docs, aid, task["task_id"])
        home = checked_path(agent.worker_dir)
        require(
            not any(
                checked_path(home / name).exists() for name in ("TASK.md", "persona.md")
            ),
            "remove obsolete worker prompt for " + aid,
        )
        reminder = (
            checked_path(prepared / "instructions" / aid / "reminder.md")
            .read_bytes()
            .decode()
        )
        require(reminder == GATEWAY_PROMPT, "invalid reminder for " + aid)
        workers[aid] = {
            **profile,
            "guide": _sha(_guide(prepared, aid)),
            "initial_guidance": _canonical(seed.resolve(aid).wire()),
            "kickoff": _sha(KICKOFF),
            "reminder": _sha(reminder),
            "reporting": [],
        }
    return {
        "workers": workers,
        **(
            {"guidance_binding_sha256": fleet.guidance_binding_sha256}
            if fleet.guidance_binding_sha256
            else {}
        ),
        "harness": harness,
        "description_catalog": CATALOG_VERSION,
        "assignment": task,
        "workflow": workflow,
        "assignment_revision": _canonical(workflow),
        "task_revision": _canonical(task),
        "provider": False,
        "interval": interval,
        "catalog": _canonical(
            command_catalog(selected(selection.runtime.get("task_runtime", {})))
        ),
    }


def stage_instructions(selection: Selection, root: Path) -> Object:
    """Stage already rendered fleet materials without a second template pass.

    Parameters
    ----------
    selection : Selection
        Verified deployment selection.
    root : Path
        Private support directory inside the run root.

    Returns
    -------
    dict of str to Any
        Private assignment, material digests, and capability choices.
    """
    prepared = checked_path(selection.runtime["instantiation"])
    require(prepared == root.parent / "instantiation", "foreign fleet materials")
    plan = instruction_sources(selection)
    prompts = checked_path(root / "prompts")
    reminders = checked_path(root / "reminders")
    for folder in (prompts, reminders):
        folder.mkdir(mode=0o700, exist_ok=True)
    for agent in selection.request.agents:
        aid = agent.agent_id
        home = checked_path(agent.worker_dir)
        home.mkdir(mode=0o700, exist_ok=True, parents=True)
        reminder = (
            checked_path(prepared / "instructions" / aid / "reminder.md")
            .read_bytes()
            .decode()
        )
        expected = plan["workers"][aid]
        require(
            _install(home / "AGENTS.md", _guide(prepared, aid)) == expected["guide"]
            and _install(prompts / f"{aid}.md", KICKOFF) == expected["kickoff"]
            and reminder == GATEWAY_PROMPT
            and _install(reminders / f"{aid}.md", reminder) == expected["reminder"],
            "changed instruction material for " + aid,
        )
    return plan


def _assignment(
    dep: Deployment,
    mounts: list[Object],
    bindings: Object | None = None,
    *,
    allow_partial: bool = False,
) -> Object:
    """Project verified grants and only allowlisted fields into one revision."""
    plan = dep.record["instructions"]
    registry = selected({"extensions": dep.record.get("task_extensions", [])})
    catalog = command_catalog(registry)
    public = plan["assignment"]
    seed = _verified_seed(
        dep.run / "instantiation", plan["workflow"], plan.get("guidance_binding_sha256")
    )
    require(
        plan["description_catalog"] == CATALOG_VERSION
        and public["objectives"] == seed.task.objectives
        and all(
            row["initial_guidance"] == _canonical(seed.resolve(aid).wire())
            for aid, row in plan["workers"].items()
        ),
        "changed guidance seed or catalog, restage the fleet",
    )
    require(
        plan["workflow"]["resource_revision"] == dep.request.revision
        and plan["workflow"]["registration"] == dep.request.registration_id
        and plan["workflow"]["run_id"] == dep.request.run_id
        and plan["assignment_revision"] == _canonical(plan["workflow"]),
        "mixed assignment and resource revisions",
    )
    require(
        _canonical(public) == plan["task_revision"]
        and _canonical(catalog) == plan["catalog"],
        "changed public task or installed catalog",
    )
    if dep.manifest is None:
        raise Blocked("missing run manager")
    websearch = dep.manifest.manager_config().websearch.enabled
    files = {m["target"]: checked_path(m["source"]) for m in mounts}
    services = dep.request.services
    members: Object = {}
    if bindings is not None:
        roster = {a.agent_id for a in dep.request.agents}
        require(
            bool(bindings)
            and bindings.keys() <= roster
            and (allow_partial or bindings.keys() == roster)
            and all(
                isinstance(item, dict)
                and isinstance(item.get("generation"), str)
                and item["generation"].strip()
                and isinstance(item.get("native_id"), str)
                and item["native_id"].strip()
                and isinstance(item.get("native_session_id"), str)
                and item["native_session_id"].strip()
                for item in bindings.values()
            )
            and len({item["native_id"] for item in bindings.values()}) == len(bindings)
            and len({item["native_session_id"] for item in bindings.values()})
            == len(bindings),
            "incomplete, foreign or duplicate native worker identities",
        )
    for agent in dep.request.agents:
        aid = agent.agent_id
        binding = (bindings or {}).get(aid)
        generation = binding["generation"] if binding else None
        home = checked_path(agent.worker_dir)
        topics: list[str] = []
        origins: Object = {}
        git_service = services.get("git") or services.get("forgejo")
        if git_service:
            git = document(files[str(home / ".heming/git.json")])
            url = git["url"]
            parsed = urlsplit(url)
            require(
                (
                    url == git_service.endpoint
                    if git_service.provisioning == "existing"
                    else url.startswith(git_service.endpoint.rstrip("/") + "/")
                )
                and git["branch"] == agent.ref
                and not (
                    (parsed.username and parsed.scheme != "ssh")
                    or parsed.password
                    or parsed.query
                    or parsed.fragment
                ),
                "unverified Git origin for " + aid,
            )
            origins["git"] = url
            topics.append("git")
        if websearch:
            topics.append("research")
        channels: Object = {}
        peers: Object = {}
        if binding:
            contact = document(
                checked_path(dep.run / "worker-control" / f"operator-{aid}.json")
            )
            require(
                contact["agent_id"] == aid
                and contact["run_id"] == dep.request.run_id
                and contact["revision"] == dep.request.revision
                and contact["generation"] == generation
                and contact["operator_replies"] is dep.request.operator_replies
                and contact["operator"] == OPERATOR,
                "unverified operator contact for " + aid,
            )
            channels = contact["channels"]
            peers = binding.get("peer_routes", {})
            require(
                isinstance(peers, dict)
                and peers.keys() <= channels.keys()
                and all(
                    isinstance(routes, dict)
                    and routes.keys() <= set(dep.request.peers_for(agent, channel))
                    and routes.keys() <= (bindings or {}).keys()
                    for channel, routes in peers.items()
                ),
                "unverified peer routes for " + aid,
            )
            if "cccc" in channels:
                origins["cccc"] = services["cccc"].endpoint
            if "stalwart" in channels:
                mail = document(files[str(home / ".heming/mail.json")])
                require(
                    mail["discovery_url"] == services["stalwart"].client_url("jmap")
                    and mail["address"] == agent.mail_address,
                    "unverified JMAP discovery for " + aid,
                )
                origins["jmap"] = mail["discovery_url"]
            if channels:
                topics.append("communicate")
        if agent.observer and "observer" in services:
            model = document(files[str(home / ".heming/model.json")])
            require(
                model["base_url"] == services["observer"].client_url("observer"),
                "unverified Observer API for " + aid,
            )
            origins["observer"] = model["base_url"]
        for name, topic in registry.for_member(aid).facility_topics().items():
            if (
                (not topic.requires_branch or git_service)
                and (not topic.requires_channels or channels)
                and set(topic.required_origins) <= origins.keys()
            ):
                topics.append(name)
        persona_meta = {
            k: v
            for k, v in (
                ("name", agent.persona_name),
                ("summary", agent.persona_summary),
                ("role", agent.role),
                ("team", agent.team),
                ("skills", list(agent.skills) if agent.skills else None),
                (
                    "communication_norms",
                    list(agent.communication_norms)
                    if agent.communication_norms
                    else None,
                ),
            )
            if v is not None
        }
        peer_directory = [
            card.model_dump(mode="json", exclude_none=True)
            for card in dep.request.peer_directory_for(agent)
        ]
        members[aid] = {
            "generation": generation,
            "workdir": agent.worker_dir,
            "branch": agent.ref if git_service else None,
            "topics": topics,
            "origins": origins,
            "route_proofs": {
                name: _canonical({"member": aid, "identity": contact_data})
                for name, contact_data in {
                    "git": {
                        "branch": agent.ref,
                        "clone": urlsplit(origins.get("git", "")).path,
                    },
                    "cccc": channel_bindings(channels).get("cccc"),
                    "jmap": channels.get("stalwart"),
                    "observer": {"run": dep.request.run_id},
                }.items()
                if name in origins
            },
            "channels": channels,
            "peer_routes": peers,
            "operator_replies": dep.request.operator_replies,
            "reporting": plan["workers"][aid]["reporting"],
            **({"persona": persona_meta} if persona_meta else {}),
            **({"peer_directory": peer_directory} if peer_directory else {}),
        }
    return {
        "version": 2,
        "guidance": seed.wire(),
        "description_catalog": CATALOG_VERSION,
        "run_id": dep.request.run_id,
        "revision": dep.request.revision,
        "task": public,
        "workflow": plan["workflow"],
        "assignment_revision": plan["assignment_revision"],
        "catalog": catalog,
        "members": members,
        "python_bindings": dep.record["python_bindings"],
        "python_evidence": dep.record["python_evidence"],
        "native_ids": {aid: row["native_id"] for aid, row in (bindings or {}).items()},
        "native_sessions": {
            aid: row["native_session_id"] for aid, row in (bindings or {}).items()
        },
        "phase": "attached" if bindings else "prepared",
        "control_files": True,
        "provider": plan["provider"],
    }


def _manager(dep: Deployment, deadline: float, payload: Object | None = None) -> Object:
    if not dep.manifest:
        raise Blocked("guidance requires a manager")
    left = deadline - time.monotonic()
    require(left > 0, "guidance timeout")
    result = uds_request(
        dep.manager_socket("admin"),
        "GET" if payload is None else "PUT",
        "/v1/guidance",
        payload,
        token=admin_token(dep.run),
        timeout_s=min(10.0, left),
    ).body
    require(
        result["run_id"] == dep.request.run_id
        and (result["phase"] == "empty" or result["revision"] == dep.request.revision),
        "foreign assignment",
    )
    return result


def _verify(publication: Object, status: Object, control: Object) -> None:
    require(
        status["verified"] is True
        and status["description_catalog"] == publication["description_catalog"]
        and status["guidance_revisions"].keys() == publication["members"].keys()
        and all(type(v) is int and v > 0 for v in status["guidance_revisions"].values())
        and status["phase"] == publication["phase"]
        and status["control"] == control
        and status["binding_digest"] == _canonical(publication)
        and status["task_revision"] == _canonical(publication["task"])
        and status["assignment_revision"] == publication["assignment_revision"]
        and status["members"]
        == {k: m["generation"] for k, m in publication["members"].items()},
        "unverified or stale guidance revision",
    )


def prepare(dep: Deployment, deadline: float, mounts: list[Object]) -> Object:
    """Publish a prepared assignment only to the run's administrator socket.

    Parameters
    ----------
    dep : Deployment
        Verified host deployment.
    deadline : float
        Monotonic deadline in seconds.
    mounts : list of dict
        Checked worker export mount descriptors.

    Returns
    -------
    dict of str to Any
        Published binding digest and task revision.
    """
    controls = checked_path(dep.run / "worker-control")
    controls.mkdir(mode=0o700, exist_ok=True)
    if dep.record["worker_accounts"]["mode"] == "shared":
        grant(controls, dep.record["worker_uid"], 5)
    for member in dep.request.agents:
        uid = worker_uid(dep, member.agent_id)
        path = checked_path(controls / (member.agent_id + ".json"))
        expected = {
            "agent_id": member.agent_id,
            "run_id": dep.request.run_id,
            **_PREPARED,
        }
        if not path.exists():
            from .deployment import save

            save(path, expected)
        require(document(path) == expected, "worker control already opened")
        grant(path, uid, 4)
    publication = _assignment(dep, mounts)
    prior = _manager(dep, deadline)
    require(
        prior["phase"] in {"empty", "prepared"}, "cannot replace attached assignment"
    )
    require(
        prior["binding_digest"] in (None, _canonical(publication)),
        "mixed prepared revisions",
    )
    status = _manager(
        dep,
        deadline,
        {
            **publication,
            "previous_digest": prior["binding_digest"],
            "control": _PREPARED,
        },
    )
    _verify(publication, status, _PREPARED)
    return {
        "binding_digest": status["binding_digest"],
        "task_revision": status["task_revision"],
    }


def _verify_visible_harness(
    aid: str,
    native_home: str,
    expected: Object,
    run: Callable[..., bytes],
    prepared: Path,
    project: Path,
) -> None:
    """Read the actual skill from the verified native home as the worker."""
    try:
        require(Path(native_home).is_absolute(), "missing native home")
        roots = (
            run("find", native_home, "-name", "skills", "-prune", "-print0")
            .decode()
            .split("\0")
        )
        if not roots[0]:
            raise ValueError
        matches = run(
            "find",
            "-H",
            *roots[:-1],
            "-mindepth",
            "1",
            "-maxdepth",
            "1",
            "-name",
            HARNESS,
            "-print0",
        ).split(b"\0")
        if len(matches) != 2 or not matches[0] or matches[1]:
            raise ValueError
        visible = matches[0].decode()
        canonical = run("realpath", "-e", visible).decode().rstrip("\n")
        if canonical != visible:
            registration = json.loads(
                run(
                    "houmao-mgr",
                    "--print-json",
                    "project",
                    "--project-dir",
                    str(project),
                    "skills",
                    "get",
                    "--name",
                    HARNESS,
                )
            )
            require(
                registration["mode"] == "copy"
                and registration["name"] == HARNESS
                and registration["canonical_path"] == canonical
                and Path(canonical).is_relative_to(project)
                and registration["source_path"]
                == str(prepared.parent / "inputs/skills/system" / HARNESS),
                "foreign native projection",
            )
        observed = json.loads(
            run(
                "heming-fleet-mgr",
                "--json",
                "system-skills",
                "verify",
                "--source",
                canonical,
            )
        )
        if not isinstance(observed, dict) or any(
            observed.get(k) != expected[k] for k in ("name", "version", "digest")
        ):
            raise ValueError
    except (
        KeyError,
        OSError,
        ValueError,
        TypeError,
        RuntimeError,
        subprocess.SubprocessError,
    ):
        raise Blocked("unverified worker harness for " + aid) from None


def _verify_materials(
    dep: Deployment, aid: str, home: Path, *, run: Callable[..., bytes] | None
) -> Object:
    plan = dep.record["instructions"]
    materials = plan["workers"][aid]
    harness = plan["harness"]
    prepared = dep.run / "instantiation"
    files = {
        "guide": home / "AGENTS.md",
        "kickoff": dep.root / "prompts" / (aid + ".md"),
        "reminder": dep.root / "reminders" / (aid + ".md"),
    }
    require(
        not any(
            checked_path(home / name).exists() for name in ("TASK.md", "persona.md")
        )
        and materials["kickoff"] == _sha(KICKOFF)
        and materials["guide"] == _sha(_guide(prepared, aid))
        and materials["reminder"]
        == _sha(GATEWAY_PROMPT)
        == digest(checked_path(prepared / "instructions" / aid / "reminder.md")),
        "stale instruction template for " + aid,
    )
    hashes = {name: digest(checked_path(path)) for name, path in files.items()}
    require(
        hashes == {k: materials[k] for k in files},
        "changed worker materials for " + aid,
    )
    launch = document(checked_path(dep.run / "launch-receipts" / (aid + ".json")))
    require(
        launch.get("profile") == materials["profile"]
        and launch.get("prompt_sha256") == materials["prompt"]
        and launch.get("guide_sha256") == hashes["guide"]
        and "startup_memo" in launch
        and launch["startup_memo"] is None,
        "unverified custom prompt, guide or startup memo for " + aid,
    )
    if run:
        _verify_visible_harness(
            aid,
            launch.get("home", ""),
            harness,
            run,
            prepared,
            Path(native_path(dep, aid, "project")),
        )
        require(
            run("sha256sum", str(files["guide"])).decode().split()[0]
            == hashes["guide"],
            "worker guide visibility for " + aid,
        )
    return {
        **hashes,
        "harness": harness,
        "prompt": materials["prompt"],
        "interval": plan["interval"],
    }


def _worker_cmd(home: Path, *argv: str) -> list[str]:
    return [
        "sh",
        "-ec",
        'cd "$1"; shift; exec "$@"',
        "_",
        str(home),
        "env",
        f"HEMING_MGR_CONFIG={home}/.heming/heming-run-mgr.yaml",
        *argv,
    ]


def _python_probe(
    dep: Deployment, publication: Object, aid: str, run: Callable[..., bytes]
) -> None:
    """Test the installed discovery path as the launched worker, never as host."""
    from .support_gateway import managed_prefix

    member = publication["members"][aid]
    home = checked_path(member["workdir"])
    launch = document(checked_path(dep.run / "launch-receipts" / f"{aid}.json"))
    native_id = publication["native_ids"][aid]
    require(
        launch["native_id"] == native_id
        and launch["generation"] == member["generation"],
        "unverified Python worker identity for " + aid,
    )
    try:
        response = json.loads(
            run(
                *managed_prefix(launch),
                *_worker_cmd(home, "heming-run-mgr", "agent", "python-env", "--json"),
            )
        )
        resources = PythonBindings.model_validate(publication["python_bindings"])
        pair = PythonPair(
            project=response["project"], environment=response["environment"]
        )
        expected = observe(resources, pair)
        require(
            response["run_id"] == dep.request.run_id
            and response["agent_id"] == aid
            and response["houmao_agent_id"] == native_id
            and response["generation"] == member["generation"]
            and response["available"] is True
            and expected["available"]
            and "team_argv" not in response
            and all(
                response[k] == expected[k]
                for k in ("manifest", "interpreter", "python_argv")
            ),
            "stale Python environment for " + aid,
        )
        actual = json.loads(
            run(
                *_worker_cmd(
                    home,
                    *expected["python_argv"],
                    "-IBc",
                    "import json,sys; print(json.dumps([sys.executable,sys.prefix]))",
                )
            )
        )
        path = Path(expected["interpreter"])
        require(
            actual == [str(path), str(path.parent.parent)],
            "worker Python prefix for " + aid,
        )
    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
    ):
        raise Blocked("installed Python discovery failed for " + aid) from None


def _current_task(dep: Deployment, aid: str) -> tuple[int, Task]:
    """Read effective instructions without exposing them in host evidence."""
    try:
        client = HemingMgrClient(
            dep.manager_socket("admin"),
            token=admin_token(dep.run),
            expected_registration=(dep.request.run_id, dep.request.registration_id),
        )
        _, row = client.request(
            "GET", "/v1/guidance/members/" + quote(aid, safe=""), require_object=True
        )
        require(
            row["run_id"] == dep.request.run_id
            and row["registration"] == dep.request.registration_id
            and row["agent_id"] == aid
            and row["description_catalog"] == CATALOG_VERSION,
            "foreign member guidance",
        )
        return row["guidance_revision"], Task.from_wire(row["task"])
    except (HemingMgrError, OSError, KeyError, TypeError, ValueError):
        raise Blocked("cannot verify current assignment for " + aid) from None


def verify_task(
    dep: Deployment, aid: str, home: Path, reply: Object, *, recovering: bool = False
) -> bool:
    """Verify worker-visible task instructions against the manager's current revision.

    Parameters
    ----------
    dep : Deployment
        Registered host deployment.
    aid : str
        Logical worker identifier.
    home : Path
        Verified workspace path.
    reply : dict
        Scoped task response from the installed client.
    recovering : bool, optional
        Allow recovery-mode checks during restart.

    Returns
    -------
    bool
        ``True`` when the task payload matches the authoritative assignment.
    """
    del home, recovering
    revision, task = _current_task(dep, aid)
    blocks = reply.get("blocks", [])
    require(
        reply.get("topic") == "task"
        and reply.get("guidance_revision") == revision
        and reply.get("description_catalog") == CATALOG_VERSION
        and isinstance(blocks, list)
        and blocks
        and blocks[:-1] == task_blocks(task)
        and isinstance(blocks[-1], dict)
        and blocks[-1].get("id") == "assignment"
        and isinstance(blocks[-1].get("content"), dict)
        and "markdown" not in reply,
        "wrong worker assignment for " + aid,
    )
    content = blocks[-1]["content"]
    require(
        content.get("task_id") == dep.record["instructions"]["assignment"]["task_id"],
        "wrong worker task for " + aid,
    )
    return True


def _probe(
    dep: Deployment,
    run: Callable[..., bytes],
    evidence: Object,
    aid: str,
    member: Object,
    topic: str,
    epoch: int,
    *,
    recovering: bool = False,
) -> None:
    """Check one installed discovery result against the sealed worker identity."""
    home = checked_path(member["workdir"])
    args = (
        ["task"]
        if topic == "task"
        else ["how"]
        if topic == "topics"
        else ["how", topic]
    )
    expected = {
        "run_id": dep.request.run_id,
        "agent_id": aid,
        "generation": member["generation"],
        "revision": dep.request.revision,
        "epoch": epoch,
        "topic": topic,
        **{
            k: evidence[k]
            for k in ("task_revision", "binding_digest", "catalog_version")
        },
    }
    command = _worker_cmd(
        home,
        "env",
        "HOUMAO_GLOBAL_REGISTRY_DIR=" + native_path(dep, aid, "registry"),
        "heming-run-mgr",
        "agent",
        *args,
        "--json",
    )
    for delay in (0.0, 0.1, 0.3, 0.6):
        if delay:
            time.sleep(delay)
        try:
            reply = json.loads(as_member(run, aid)(*command))
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            raise Blocked(
                "installed discovery failed for " + aid + " " + topic
            ) from None
        require(
            isinstance(reply, dict)
            and all(reply.get(k) == v for k, v in expected.items())
            and reply.get("description_catalog") == CATALOG_VERSION
            and reply.get("assignment_revision") == evidence["assignment_revision"]
            and reply.get("guidance_revision") == evidence["guidance_revisions"][aid]
            and isinstance(reply.get("blocks"), list)
            and "markdown" not in reply,
            "wrong worker discovery for " + aid + " " + topic,
        )
        if topic != "task" or verify_task(dep, aid, home, reply, recovering=recovering):
            return
    raise Blocked("missing task discovery for " + aid)


def _probe_restart(
    dep: Deployment,
    run: Callable[..., bytes],
    previous: Object,
    publication: Object,
) -> None:
    """Check unchanged sessions before PUT. Probe replacements after attachment."""
    scope = {**previous, "catalog_version": publication["catalog"]["version"]}

    def check(aid: str) -> None:
        member = publication["members"][aid]
        _probe(
            dep,
            run,
            scope,
            aid,
            {**member, "generation": previous["members"][aid]},
            "task",
            previous["control"]["epoch"],
            recovering=True,
        )

    _check_roster(
        [
            aid
            for aid in publication["native_ids"]
            if previous["members"][aid] == publication["members"][aid]["generation"]
        ],
        check,
    )


def _harness_reads(run: Callable[..., bytes]) -> Callable[..., bytes]:
    """Share only immutable project and canonical bundle reads for one pass."""
    seen: dict[tuple[str, ...], bytes] = {}
    lock = Lock()

    def read(*args: str) -> bytes:
        if not (
            args[:3] == ("houmao-mgr", "--print-json", "project")
            and args[-4:] == ("skills", "get", "--name", HARNESS)
            or args[:5]
            == ("heming-fleet-mgr", "--json", "system-skills", "verify", "--source")
        ):
            return run(*args)
        with lock:
            if args not in seen:
                seen[args] = run(*args)
            return seen[args]

    return read


def _proof(
    dep: Deployment,
    publication: Object,
    run: Callable[..., bytes] | None = None,
    *,
    startup: bool = False,
    revisions: Object,
    control: Object | None = None,
) -> Object:
    """Rebuild stable release fields. Only the live variant queries workers."""
    plan = dep.record["instructions"]
    if plan.get("harness"):
        prepared = dep.run / "instantiation"
        docs = validate_bindings(prepared)
        require(
            _harness(prepared, set(publication["members"]), docs) == plan["harness"]
            and docs["config"]["reminder_interval_seconds"] == plan["interval"],
            "changed fleet harness or reminder interval",
        )
        for aid, worker in plan["workers"].items():
            expected = _profile(prepared, docs, aid, plan["assignment"]["task_id"])
            require(
                all(worker[k] == v for k, v in expected.items()),
                "changed profile material for " + aid,
            )
    evidence: Object = {
        "task_revision": _canonical(publication["task"]),
        "binding_digest": _canonical(publication),
        "catalog_version": publication["catalog"]["version"],
        "description_catalog": CATALOG_VERSION,
        "assignment_revision": publication["assignment_revision"],
        "guidance_revisions": revisions,
        "workers": {},
    }

    command = run
    material_reads = (
        _harness_reads(run)
        if startup and run and dep.record["worker_accounts"]["mode"] == "shared"
        else run
    )
    representatives: set[str] = set()
    if startup and (not control or control["desired"] != "hold"):
        grouped: dict[tuple[str, str], str] = {}
        resources = PythonBindings.model_validate(publication["python_bindings"])
        for aid, member in publication["members"].items():
            if member["generation"] is None:
                continue
            pair = resources.selection(aid)
            grouped.setdefault((pair.project, pair.environment), aid)
        representatives.update(grouped.values())

    def check(aid: str) -> Object:
        member = publication["members"][aid]
        view = checked_path(dep.run / "worker-control" / (aid + ".json"))
        require(
            view.is_file()
            and document(view)
            == {
                "agent_id": aid,
                "run_id": dep.request.run_id,
                **(control or _PREPARED),
            },
            "missing or stale setup controls for " + aid,
        )
        if startup and member["generation"] is None:
            kickoff = digest(checked_path(dep.root / "prompts" / f"{aid}.md"))
            require(
                kickoff
                == _sha(KICKOFF)
                == dep.record["instructions"]["workers"][aid]["kickoff"],
                "changed kickoff material for " + aid,
            )
            return {
                "generation": None,
                "materials": {"kickoff": kickoff},
                "discovered": [],
            }
        home = checked_path(member["workdir"])
        run = as_member(command, aid) if command else None
        materials = _verify_materials(
            dep,
            aid,
            home,
            run=as_member(material_reads, aid) if material_reads else None,
        )
        probes = ["task", "topics", *member["topics"]]
        worker: Object = {
            "generation": member["generation"],
            "materials": materials,
            "discovered": ["python-env", *probes],
        }
        if run is None:
            return worker
        if control and control["desired"] == "hold":
            _python_probe(dep, publication, aid, run)
            _probe(
                dep,
                run,
                evidence,
                aid,
                member,
                "task",
                control["epoch"],
                recovering=True,
            )
            worker["discovered"] = ["python-env", "task"]
            return worker
        if startup:
            worker["discovered"] = []
            if aid in representatives:
                _python_probe(dep, publication, aid, run)
                worker["discovered"] = ["python-env"]
            return worker
        _python_probe(dep, publication, aid, run)
        for topic in probes:
            _probe(dep, run, evidence, aid, member, topic, 0)
        if "research" in probes:
            try:
                capabilities = json.loads(
                    run(
                        "heming-run-mgr",
                        "--config",
                        str(home / ".heming/heming-run-mgr.yaml"),
                        "websearch",
                        "capabilities",
                        "--json",
                    )
                )
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                raise Blocked(
                    "installed websearch discovery failed for " + aid
                ) from None
            require(
                isinstance(capabilities, dict)
                and isinstance(capabilities.get("available"), bool)
                and capabilities.get("upstream_verified") is False
                and isinstance(capabilities.get("providers"), dict),
                "invalid installed websearch capabilities for " + aid,
            )
        return worker

    members = list(publication["members"])
    workers = (
        _check_roster(members, check, startup=startup)
        if run is not None
        else map(check, members)
    )
    evidence["workers"] = dict(zip(members, workers, strict=True))
    return evidence


def inspect_discovery(
    dep: Deployment,
    deadline: float,
    bound: Object,
    bindings: Object,
    run: Callable[..., bytes],
    *,
    attach: bool,
    startup: bool = False,
    recovery: Object | None = None,
) -> Object:
    """Finalize verified contacts and check discovery with the installed CLI.

    Parameters
    ----------
    dep : Deployment
        Verified host deployment.
    deadline : float
        Monotonic deadline in seconds.
    bound : dict
        Provision receipt with verified mounts.
    bindings : dict
        Current native worker bindings.
    run : callable
        Command executor scoped to the installed worker environment.
    attach : bool
        Allow publication after native identity and route verification.
    startup : bool, optional
        Permit verified partial attachment with grouped Python checks before kickoff.
    recovery : dict or None, optional
        Verify a held wave under its existing epoch, assignment, and cutoff.

    Returns
    -------
    dict of str to Any
        Discovery proof evidence bound to the current publication.
    """
    publication = _assignment(dep, bound["mounts"], bindings, allow_partial=startup)
    if startup:
        sessions: set[str] = set()
        for aid, identity in bindings.items():
            launch = document(checked_path(dep.run / "launch-receipts" / f"{aid}.json"))
            session = identity.get("native_session_id")
            require(
                isinstance(session, str)
                and session.strip()
                and session not in sessions
                and launch.get("agent_id") == aid
                and all(
                    launch.get(key) == identity[key]
                    for key in ("native_id", "generation", "native_session_id")
                ),
                "stale or duplicate launch identity for " + aid,
            )
            sessions.add(session)
    previous = _manager(dep, deadline)
    control: Object = _PREPARED
    if recovery is not None:
        control = {
            "desired": "hold",
            "epoch": recovery["epoch"],
            "deadline_utc": recovery["deadline"],
        }
        require(
            recovery["held"]
            and startup
            and attach
            and previous["phase"] == "attached"
            and previous["binding_digest"]
            in (recovery["guidance"]["binding_digest"], _canonical(publication))
            and recovery["guidance"]["task_revision"] == previous["task_revision"],
            "changed guidance during hold",
        )
    require(
        previous["phase"] in {"prepared", "attached"}
        and previous["control"] == control
        and bound["guidance"]["task_revision"]
        == previous["task_revision"]
        == _canonical(publication["task"]),
        "stale or missing prepared assignment",
    )
    if previous["phase"] == "prepared":
        require(
            previous["binding_digest"] == bound["guidance"]["binding_digest"],
            "mixed prepared bindings",
        )
    changed_sessions: list[str] = []
    if attach:
        for aid in bindings:
            _verify_materials(
                dep, aid, checked_path(publication["members"][aid]["workdir"]), run=None
            )
        if not previous["verified"]:
            _probe_restart(dep, run, previous, publication)
            changed_sessions = [
                aid
                for aid in publication["native_ids"]
                if previous["members"][aid] != publication["members"][aid]["generation"]
            ]
        previous = _manager(
            dep,
            deadline,
            {
                **publication,
                "previous_digest": previous["binding_digest"],
                "control": control,
            },
        )
    _verify(publication, previous, control)
    if startup and changed_sessions and recovery is None:
        scope = {**previous, "catalog_version": publication["catalog"]["version"]}
        for aid in changed_sessions:
            _probe(
                dep,
                run,
                scope,
                aid,
                publication["members"][aid],
                "task",
                control["epoch"],
                recovering=True,
            )
    evidence = _proof(
        dep,
        publication,
        run,
        startup=startup,
        revisions=previous["guidance_revisions"],
        control=control,
    )
    latest = _manager(dep, deadline)
    _verify(publication, latest, control)
    require(
        latest["guidance_revisions"] == evidence["guidance_revisions"],
        "guidance changed during discovery",
    )
    return evidence


def verify_release(
    dep: Deployment, bound: Object, current: Object, release: Object
) -> None:
    """Check sealed evidence from disk without contacting workers or services.

    Parameters
    ----------
    dep : Deployment
        Staged host deployment.
    bound : dict
        Verified provision receipt.
    current : dict
        Recorded inspection evidence.
    release : dict
        Sealed release assessment payload.
    """
    publication = _assignment(dep, bound["mounts"], current["native_bindings"])
    revisions = (current.get("guidance") or {}).get("guidance_revisions", {})
    require(
        isinstance(revisions, dict)
        and revisions.keys() == publication["members"].keys()
        and all(type(v) is int and v > 0 for v in revisions.values()),
        "missing member revision evidence",
    )
    expected = _proof(dep, publication, revisions=revisions)
    require(
        current.get("guidance") == release.get("guidance") == expected,
        "missing, mixed or stale guidance discovery evidence",
    )


def retire(dep: Deployment, deadline: float) -> Object | None:
    """Retire the original publication before revoking support grants.

    Parameters
    ----------
    dep : Deployment
        Original host deployment.
    deadline : float
        Monotonic teardown deadline.

    Returns
    -------
    dict or None
        Retirement summary when workers were present and guidance was active.
    """
    if not dep.request.agents:
        return None
    prior = _manager(dep, deadline)
    if prior["phase"] == "empty":
        return None
    if prior["phase"] != "retired":
        prior = _manager(
            dep,
            deadline,
            {
                "run_id": dep.request.run_id,
                "previous_digest": prior["binding_digest"],
                "phase": "retired",
            },
        )
    require(prior["phase"] == "retired", "guidance retirement unconfirmed")
    return {"phase": "retired", "binding_digest": prior["binding_digest"]}


def synchronize_control(dep: Deployment, wave: Object, control: Object) -> None:
    """Commit the confirmed controller state without changing the publication.

    Parameters
    ----------
    dep : Deployment
        Original deployment.
    wave : dict
        Sealed wave checkpoint.
    control : dict
        Verified control projection.
    """
    until = time.monotonic() + 30
    previous = _manager(dep, until)
    binding = wave["guidance"]["binding_digest"]
    require(
        previous["phase"] == "attached"
        and previous["binding_digest"] == binding
        and previous["task_revision"] == wave["guidance"]["task_revision"],
        "changed guidance during authoring",
    )
    if not previous["verified"] and control["desired"] != "closed":
        from .support_services import _checked, _invoke, container
        from .support_workers import _native_binding

        assert dep.manifest and dep.manifest.support
        bound = dep.manifest.support.read(dep.request.run_id)
        require(
            all(bound.get(k) == v for k, v in container(dep, until).items()),
            "changed support container",
        )
        publication = _assignment(
            dep, bound["mounts"], wave["native_bindings"], allow_partial=True
        )
        require(_canonical(publication) == binding, "restart guidance mismatch")
        dispatch = WorkerCommand(
            wave["target"]["container_id"], next(iter(wave["native_bindings"])), until
        )
        run = dispatch

        _manager_probe(dep, run)
        for aid, expected in wave["native_bindings"].items():
            run = WorkerCommand(dispatch.container, aid, until)
            target = worker_launch(dispatch.container, member=aid)
            member = publication["members"][aid]
            launch = document(
                checked_path(dep.run / "launch-receipts" / (aid + ".json"))
            )
            cli = [
                *target,
                "houmao-mgr",
                "--print-json",
                "agents",
                "single",
                "--agent-id",
                launch["native_id"],
            ]
            home, state = (
                _checked(_invoke([*cli, cmd], until), "guidance generation")
                for cmd in ("home", "state")
            )
            require(
                state["identity"]["agent_name"] == aid
                and (
                    not dep.record["instructions"].get("harness")
                    or home["home_dir"] == launch["home"]
                )
                and _native_binding(home, state, launch["native_id"])
                == (expected["generation"], expected["native_session_id"]),
                "changed generation during recovery for " + aid,
            )
            workdir = checked_path(member["workdir"])
            if origin := member["origins"].get("git"):
                _git_helper(run, workdir, origin)
            require(
                _verify_materials(
                    dep,
                    aid,
                    workdir,
                    run=run if dep.record["instructions"].get("harness") else None,
                )
                == wave["guidance"]["workers"][aid]["materials"],
                "changed worker materials during recovery for " + aid,
            )
        _probe_restart(dep, run, previous, publication)
        previous = _manager(
            dep,
            until,
            {
                **publication,
                "previous_digest": binding,
                "control": control,
            },
        )
        _verify(publication, previous, control)
        for aid in wave["native_bindings"]:
            _python_probe(dep, publication, aid, run)
    if previous["control"] != control or not previous["verified"]:
        previous = _manager(
            dep,
            until,
            {
                "run_id": dep.request.run_id,
                "previous_digest": binding,
                "control": control,
            },
        )
    require(
        previous["verified"]
        and previous["control"] == control
        and previous["binding_digest"] == binding,
        "unverified guidance control",
    )
