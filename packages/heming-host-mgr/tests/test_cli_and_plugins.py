"""Unit tests for ``heming-host-mgr`` CLI, plugin mounting, persona, and campaign subcommands."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

import click
import pytest
import yaml  # type: ignore[import-untyped]
from click.testing import CliRunner

from heming.plugins import (
    AuditCheckSpec,
    AuditFinding,
    BaseCliPlugin,
    BaseLifecycleAuditHook,
    PluginRegistry,
    get_registry,
    reset_registry,
    set_registry,
)
from heming_host_mgr.campaign import main as campaign_main
from heming_host_mgr.cli import main, mount_plugins


def test_host_cli_version_and_pure_cpu_help() -> None:
    """Core CLI exposes only generic host operations without GPU or domain hardcoding."""
    runner = CliRunner()
    ver = runner.invoke(main, ["--version"])
    assert ver.exit_code == 0, ver.output
    assert "0.1.0" in ver.output

    help_res = runner.invoke(main, ["--help"])
    assert help_res.exit_code == 0, help_res.output
    for expected in ("container", "doctor", "operator", "persona", "run", "support"):
        assert expected in help_res.output
    # Layer 2/3 commands must not be hardcoded into pure-CPU default core
    if not any(p.name == "gpu" for p in get_registry().cli_plugins("host")):
        for forbidden in (
            "\n  gpu ",
            "\n  watchdog ",
            "\n  oj ",
            "\n  serve ",
            "\n  job ",
        ):
            assert forbidden not in help_res.output


@pytest.mark.parametrize(
    "args",
    [
        ["doctor", "--help"],
        ["persona", "--help"],
        ["run", "--help"],
        ["run", "prepare-python", "--help"],
        ["support", "--help"],
        ["support", "stage", "--help"],
        ["operator", "--help"],
        ["container", "--help"],
        ["container", "create", "--help"],
    ],
)
def test_subcommand_help_surfaces(args: list[str]) -> None:
    """Every core host manager command group renders clean help text."""
    runner = CliRunner()
    res = runner.invoke(main, args)
    assert res.exit_code == 0, res.output
    assert "Usage:" in res.output


def test_dynamic_host_cli_plugin_mounting() -> None:
    """``mount_plugins`` dynamically attaches ``heming.cli.host`` plugins onto ``main``."""

    class _DemoHostPlugin(BaseCliPlugin):
        def __init__(self) -> None:
            super().__init__("demo-ext", "host")

        def register(self, group: click.Group) -> None:
            @group.command("demo-ping")
            def _demo_ping() -> None:
                click.echo("demo-pong")

    previous = get_registry()
    try:
        reg = PluginRegistry()
        reg.register_cli(_DemoHostPlugin())
        set_registry(reg)
        mounted = mount_plugins()
        assert "demo-ext" in mounted
        runner = CliRunner()
        res = runner.invoke(main, ["demo-ping"])
        assert res.exit_code == 0, res.output
        assert res.output.strip() == "demo-pong"
    finally:
        main.commands.pop("demo-ping", None)
        set_registry(previous)


def test_persona_cli_crud_render_and_peer_card(tmp_path: Path) -> None:
    """Persona CLI supports full CRUD, Markdown rendering, and peer-card export."""
    runner = CliRunner()
    src_v1 = tmp_path / "src-v1.yaml"
    src_v1.write_text(
        yaml.safe_dump(
            {
                "name": "Systems Analyst",
                "summary": "Focuses on protocol correctness and reproducible benchmarks.",
                "occupation": {"title": "Distributed Systems Researcher"},
                "skills": ["consensus protocols", "experimental design"],
                "personality": {"traits": ["analytical"]},
                "behaviors": {
                    "general": ["Verify hypotheses with small controlled experiments"]
                },
                "style": "Concise and structured",
                "communication_norms": [
                    "Share experiment summaries before proposing major pivots"
                ],
            }
        ),
        encoding="utf-8",
    )
    src_v2 = tmp_path / "src-v2.yaml"
    src_v2.write_text(
        yaml.safe_dump(
            {
                "name": "Systems Analyst",
                "summary": "Focuses on protocol correctness and reproducible benchmarks.",
                "occupation": {"title": "Distributed Systems Researcher"},
                "skills": ["consensus protocols", "experimental design", "peer review"],
                "personality": {"traits": ["analytical"]},
                "behaviors": {
                    "general": ["Verify hypotheses with small controlled experiments"]
                },
                "style": "Concise and structured",
                "communication_norms": [
                    "Share experiment summaries before proposing major pivots",
                    "Flag open blockers early",
                ],
            }
        ),
        encoding="utf-8",
    )
    persona_file = tmp_path / "analyst.json"

    create_res = runner.invoke(
        main,
        ["persona", "create", "--from", str(src_v1), str(persona_file)],
    )
    assert create_res.exit_code == 0, create_res.output
    assert persona_file.is_file()

    read_res = runner.invoke(main, ["persona", "read", str(persona_file)])
    assert read_res.exit_code == 0, read_res.output
    doc = json.loads(read_res.output)
    assert doc["name"] == "Systems Analyst"
    assert (
        doc["summary"] == "Focuses on protocol correctness and reproducible benchmarks."
    )
    assert doc["communication_norms"] == [
        "Share experiment summaries before proposing major pivots"
    ]

    upd_res = runner.invoke(
        main,
        ["persona", "update", "--from", str(src_v2), str(persona_file)],
    )
    assert upd_res.exit_code == 0, upd_res.output

    render_res = runner.invoke(main, ["persona", "render", str(persona_file)])
    assert render_res.exit_code == 0, render_res.output
    assert "Distributed Systems Researcher" in render_res.output
    assert "peer review" in render_res.output
    assert "Flag open blockers early" in render_res.output

    card_res = runner.invoke(
        main,
        [
            "persona",
            "peer-card",
            "--agent-id",
            "core-001-analyst-001",
            "--team",
            "core-001",
            "--role",
            "analyst",
            "--channel",
            "team-core",
            "--json",
            str(persona_file),
        ],
    )
    assert card_res.exit_code == 0, card_res.output
    card = json.loads(card_res.output)
    assert card["name"] == "Systems Analyst"
    assert card["agent_id"] == "core-001-analyst-001"
    assert "peer review" in card["skills"]
    assert len(card["communication_norms"]) == 2

    del_res = runner.invoke(main, ["persona", "delete", str(persona_file)])
    assert del_res.exit_code == 0, del_res.output
    assert not persona_file.exists()


def test_campaign_init_manifest_and_registry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``run init-manifest`` materializes pure-CPU manifests with generic slots and pins."""
    run_dir = tmp_path / "run-01"
    token_file = tmp_path / "admin.token"
    token_file.write_text("a" * 40 + "\n", encoding="utf-8")
    os.chmod(token_file, 0o600)

    with tempfile.TemporaryDirectory(prefix="hs-", dir="/tmp") as short_socks:
        rc = campaign_main(
            [
                "init-manifest",
                "--run-id",
                "run-01",
                "--run-dir",
                str(run_dir),
                "--socks-dir",
                short_socks,
                "--model-url",
                "https://api.example.invalid/v1",
                "--model",
                "test-model",
                "--slot",
                "research_slots=4",
                "--role-priority",
                "reviewer=75",
                "--pin",
                "slot-a=worker:alice",
                "--agent-id",
                "alice",
                "--agent-id",
                "bob",
                "--admin-token-file",
                str(token_file),
            ]
        )
        assert rc == 0
        manifest_out = json.loads(capsys.readouterr().out)
        assert manifest_out["run_id"] == "run-01"
        assert manifest_out["slots"] == {"research_slots": 4}
        assert sorted(manifest_out["agents"]) == ["alice", "bob"]
        assert (run_dir / "run-manifest.json").is_file()
        assert (run_dir / "heming-run-mgr-serve.yaml").is_file()
        assert (run_dir / "agent-configs/alice/heming-run-mgr.yaml").is_file()

    # Registry includes custom LifecycleAuditHook checks dynamically
    class _ExtraAuditHook(BaseLifecycleAuditHook):
        def __init__(self) -> None:
            super().__init__("extra-audit")

        def release_gate_checks(self) -> tuple[AuditCheckSpec, ...]:
            return (
                AuditCheckSpec(
                    check_id="custom.peer_review",
                    guide="agent-fleet-checklist.md",
                    section="Service readiness before a run",
                    description="Custom peer review evidence.",
                    required=False,
                ),
            )

        def run_release_gate(self, context: Any) -> list[AuditFinding]:
            del context
            return []

    previous = get_registry()
    try:
        reg = PluginRegistry()
        reg.register_hook(_ExtraAuditHook())
        set_registry(reg)
        rc2 = campaign_main(["registry"])
        assert rc2 == 0
        payload = json.loads(capsys.readouterr().out)
        ids = {row["check_id"] for row in payload["checks"]}
        assert "canary.preflight_acceptance" in ids
        assert "custom.peer_review" in ids
    finally:
        set_registry(previous)
        reset_registry()


def test_campaign_canary_preflight_pure_cpu(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``run canary`` completes an isolated 1-worker throwaway canary without GPUs."""
    run_dir = tmp_path / "prod-run"
    run_dir.mkdir()
    rc = campaign_main(
        [
            "canary",
            "--run-id",
            "prod-run",
            "--run-dir",
            str(run_dir),
            "--model-url",
            "https://api.example.invalid/v1",
            "--model",
            "test-model",
            "--tmp-parent",
            str(tmp_path),
            "--attempt-id",
            "attempt-1",
        ]
    )
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["passed"] is True
    assert report["teardown_clean"] is True
    assert report["run_id"] == "prod-run"
    assert report["attempt_id"] == "attempt-1"
    stage_names = {s["name"] for s in report["stages"]}
    assert {
        "service_health_and_isolation",
        "slot_lease_supervision",
        "storage_durability",
    } <= stage_names
