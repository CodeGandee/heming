"""Validation tests proving ``examples/research-debate-fleet`` validates, freezes, and binds cleanly."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from heming.fleet import binding, deployment, materials
from heming.plugins import reset_registry
from heming_fleet_mgr.cli import main as fleet_cli

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_DIR = REPO_ROOT / "examples" / "research-debate-fleet"


@pytest.fixture(autouse=True)
def _clean_registry() -> Any:
    reset_registry()
    yield
    reset_registry()


def test_research_debate_fleet_cli_validate_freeze_and_bind(tmp_path: Path) -> None:
    """Validate, freeze, and bind the pure-CPU 2-team multi-persona example via heming-fleet-mgr."""
    assert EXAMPLE_DIR.is_dir()
    runner = CliRunner()

    # 1. Validate editable specialization through heming-fleet-mgr CLI.
    val_spec = runner.invoke(
        fleet_cli,
        ["--json", "validate", "--stage", "specialization", str(EXAMPLE_DIR)],
    )
    assert val_spec.exit_code == 0, val_spec.output
    assert json.loads(val_spec.output) == {"valid": True, "stage": "specialization"}

    inspected = materials.validate_specialization(EXAMPLE_DIR)
    assert inspected["fleet_id"] == "research-debate"
    assert inspected["task"]["kind"] == "general"
    assert inspected["task"]["spec"]["requires_gpu"] is False
    assert inspected["communication"]["topology"] == "open-fleet"
    assert set(inspected["teams"]) == {"investigation", "critique"}
    assert inspected.get("cross_team_handoffs", []) == []

    # 2. Freeze into an immutable run snapshot and validate the frozen stage.
    run_dir = tmp_path / "run-01"
    inputs_dir = run_dir / "inputs"
    frozen = runner.invoke(
        fleet_cli,
        [
            "--json",
            "freeze",
            "--source",
            str(EXAMPLE_DIR),
            "--output",
            str(inputs_dir),
        ],
    )
    assert frozen.exit_code == 0, frozen.output
    freeze_plan = json.loads(frozen.output)
    assert freeze_plan["stage"] == "freeze"
    assert "fleet-spec.yaml" in freeze_plan["files"]

    val_frozen = runner.invoke(
        fleet_cli,
        ["--json", "validate", "--stage", "inputs", str(inputs_dir)],
    )
    assert val_frozen.exit_code == 0, val_frozen.output
    assert json.loads(val_frozen.output) == {"valid": True, "stage": "inputs"}

    # 3. Bind offline using the example bindings.yaml and verify open-fleet self-organization.
    inst_dir = run_dir / "instantiation"
    bound = runner.invoke(
        fleet_cli,
        [
            "--json",
            "instantiate",
            "bind",
            "--source",
            str(inputs_dir),
            "--output",
            str(inst_dir),
            "--config-dir",
            str(EXAMPLE_DIR),
            "--config-name",
            "bindings",
            "--override",
            f"space={tmp_path / 'space'}",
            "--override",
            "run_id=debate-test-01",
        ],
    )
    assert bound.exit_code == 0, bound.output

    val_bound = runner.invoke(
        fleet_cli,
        ["--json", "validate", "--stage", "bound", str(inst_dir)],
    )
    assert val_bound.exit_code == 0, val_bound.output
    assert json.loads(val_bound.output) == {"valid": True, "stage": "bound"}

    validated = binding.validate_bindings(inst_dir)
    agents = validated["agents"]
    teams = validated["teams"]
    assert len(agents) == 5
    assert teams["handoffs"] == []
    assert teams["communication"]["topology"] == "open-fleet"

    expected_personas = {
        "investigation-001-proponent-001": "inputs/personas/proponent.yaml",
        "investigation-001-empiricist-001": "inputs/personas/empiricist.yaml",
        "investigation-001-historian-001": "inputs/personas/historian.yaml",
        "critique-001-skeptic-001": "inputs/personas/skeptic.yaml",
        "critique-001-synthesizer-001": "inputs/personas/synthesizer.yaml",
    }
    for agent_id, expected_persona in expected_personas.items():
        assert agents[agent_id]["persona"] == expected_persona
        peers_list = teams["communication"]["reachable_peers"][agent_id]
        assert len(peers_list) == 4
        assert agent_id not in peers_list

    # Every agent sees rich cross-team persona cards in peers.md.
    proponent_peers = (
        inst_dir / "instructions/investigation-001-proponent-001/peers.md"
    ).read_text(encoding="utf-8")
    for peer_name in (
        "Mateo Alvarez",
        "Nadia Okafor",
        "Viktor Lindholm",
        "Mei-Ling Zhou",
    ):
        assert peer_name in proponent_peers

    resolved = deployment.resolve_deployment(inst_dir)
    assert resolved.assignment["communication"]["topology"] == "open-fleet"
    assert len(resolved.assignment_revision) == 64
    assert len(resolved.resource_revision) == 64
