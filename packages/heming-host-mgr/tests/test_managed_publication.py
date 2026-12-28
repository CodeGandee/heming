"""The host and run manager must agree on a real expanded assignment."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from heming.fleet import binding, deployment, materials
from heming.fleet.common import read_yaml
from heming.mgr.config import ServeConfig
from heming.mgr.guidance import Guidance
from heming.mgr.state import RunState, StateError
from heming.mgr.storage import ManagerStore
from heming.plugins.selection import selected
from heming.python_env import resolve_instantiation
from heming.support import Agent, Request, Service
from heming_host_mgr.containers import save
from heming_host_mgr.support_guidance import (
    _PREPARED,
    _assignment,
    _verify,
    instruction_sources,
)


def test_managed_debate_guidance_publication(tmp_path: Path) -> None:
    """Publish five real mixed-role members without task specs or persona internals."""
    source = Path("examples/research-debate-fleet").resolve()
    root = tmp_path / "instantiation"
    args = read_yaml(source / "bindings.yaml")
    args["space"] = str(tmp_path)
    materials.freeze(source, tmp_path / "inputs")
    binding.bind(tmp_path / "inputs", root, args)
    fleet = deployment.resolve_deployment(root)
    roster = fleet.docs["agents"]
    cfg = fleet.docs["config"]
    git_url = "https://git.example.invalid/org/research-notes.git"
    # Only the external provider grants are simulated.
    mounts = []
    actors = []
    for aid, member in roster.items():
        home = tmp_path / "agents" / aid
        home.mkdir(parents=True)
        actor = Agent(
            agent_id=aid,
            worker_dir=str(home),
            branch=member["git_branch"],
            persona_name=member["persona_card"]["name"],
            role=member["role"],
            team=member["team"],
        )
        actors.append(actor)
        grant = home / "grant.json"
        save(
            grant, {"url": git_url, "branch": actor.ref, "token": "private-credential"}
        )
        mounts.append(
            {"source": str(grant), "target": str(home / ".heming" / "git.json")}
        )
    service = Service.model_construct(endpoint=git_url, provisioning="existing")
    request = Request.model_construct(
        schema_version=2,
        fleet_id=cfg["fleet_id"],
        run_id=cfg["run_id"],
        registration_id=cfg["registration"],
        revision="b" * 64,
        agents=actors,
        services={"git": service},
    )
    selection = SimpleNamespace(
        fleet=fleet,
        runtime={"instantiation": str(root), "task_runtime": cfg["task_runtime"]},
        request=request,
    )
    plan = instruction_sources(selection)
    python = resolve_instantiation(root)
    assert python is not None
    dep = SimpleNamespace(
        run=tmp_path,
        request=request,
        record={
            "instructions": plan,
            "python_bindings": python.model_dump(mode="json"),
            "python_evidence": {
                key: {"receipt_sha256": "d" * 64} for key in python.projects
            },
        },
        manifest=SimpleNamespace(
            manager_config=lambda: SimpleNamespace(
                websearch=SimpleNamespace(enabled=True)
            )
        ),
    )
    settings = ServeConfig(
        run_id=request.run_id,
        agent_tokens={aid: f"protected-{i}" for i, aid in enumerate(roster)},
        host_binding={
            "registration": request.registration_id,
            "generation": 1,
            "control_root": str(tmp_path),
        },
    )
    registry = selected(cfg["task_runtime"])
    store = ManagerStore(tmp_path / "manager", settings)
    try:
        guidance = Guidance(
            store,
            RunState(settings, store=store, registry=registry),
            tmp_path,
            registry=registry,
        )
        content = _assignment(dep, mounts)
        workflow = content["workflow"]
        assert workflow["communication_topology"] == "open-fleet"
        assert (
            len(workflow["agents"]) == 5
            and len(workflow["teams"]) == 2
            and workflow["handoffs"] == []
        )
        assert "spec" not in workflow["task"] and all(
            "persona" not in row and "persona_card" not in row
            for row in workflow["agents"].values()
        )
        assert all(
            term not in json.dumps(content)
            for term in (
                "private-credential",
                "persona_overrides",
                "requires_gpu",
                "grant.json",
            )
        )
        result = guidance.publish({**content, "control": _PREPARED})
        _verify(content, result, _PREPARED)
        assert result["phase"] == "prepared"
        bindings = {}
        controls = tmp_path / "worker-control"
        controls.mkdir()
        for aid in roster:
            gen = f"g-{aid}"
            save(
                controls / f"operator-{aid}.json",
                {
                    "run_id": request.run_id,
                    "agent_id": aid,
                    "revision": request.revision,
                    "operator_replies": False,
                    "operator": "admin-operator",
                    "channels": {},
                    "generation": gen,
                },
            )
            bindings[aid] = {
                "native_id": aid,
                "generation": gen,
                "native_session_id": "s-" + aid,
            }
        attached = _assignment(dep, mounts, bindings)
        payload = {
            **attached,
            "control": _PREPARED,
            "previous_digest": result["binding_digest"],
        }
        result = guidance.publish(payload)
        _verify(attached, result, _PREPARED)
        assert result["phase"] == "attached"
        bad = {**workflow, "agents": dict(list(workflow["agents"].items())[1:])}
        with pytest.raises(StateError):
            guidance.publish(
                {
                    **payload,
                    "previous_digest": result["binding_digest"],
                    "workflow": bad,
                }
            )
    finally:
        store.close()
