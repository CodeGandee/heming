"""Unit and CLI integration tests for the heming-run-mgr package."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import click
import pytest
from click.testing import CliRunner

from heming.commands import mount_cli_plugins
from heming.mgr.admin_auth import admin_token, provision_admin
from heming.mgr.config import ServeConfig
from heming.mgr.server import HemingMgrService
from heming.mgr.web_policy import WebPolicy
from heming.plugins import (
    BaseCliPlugin,
    PluginRegistry,
    get_registry,
    reset_registry,
    set_registry,
)
from heming.worker import mail_loop
from heming_run_mgr import cli as run_cli
from heming_run_mgr import websearch_handoff


@contextmanager
def _short_socks_dir() -> Iterator[Path]:
    with tempfile.TemporaryDirectory(prefix="hm-cli-") as raw:
        yield Path(raw)


def test_cli_help_and_version_surface() -> None:
    """Verify heming-run-mgr exposes only generic core commands and clean version info."""
    runner = CliRunner()
    res = runner.invoke(run_cli.main, ["--version"])
    assert res.exit_code == 0
    assert "0.1.0" in res.output

    help_res = runner.invoke(run_cli.main, ["--help"])
    assert help_res.exit_code == 0
    for cmd in (
        "status",
        "queue",
        "reserve",
        "release",
        "run",
        "admin",
        "agent",
        "service",
        "websearch",
        "chat",
        "git",
    ):
        assert cmd in help_res.output
    for forbidden in ("kernelbot", "judge", "candidate", "rsikern"):
        assert forbidden not in help_res.output.casefold()
    has_gpu_cli = any(p.name == "gpu" for p in get_registry().cli_plugins("run"))
    if has_gpu_cli:
        assert "\n  gpu " in help_res.output
    else:
        assert "gpu" not in help_res.output.casefold()

    agent_help = runner.invoke(run_cli.main, ["agent", "--help"])
    assert agent_help.exit_code == 0
    for sub in (
        "python-env",
        "task",
        "how",
        "reminders",
        "deadline",
        "operator",
        "peers",
        "render",
        "skills",
    ):
        assert sub in agent_help.output
    for forbidden in ("eval", "judge", "candidate", "gpu", "sol"):
        assert f"\n  {forbidden} " not in agent_help.output


def test_dynamic_cli_plugin_mounting_for_run_target() -> None:
    """Verify CliPlugin targeting 'run' mounts subcommands cleanly onto a Click group."""

    class _DemoRunCliPlugin(BaseCliPlugin):
        def __init__(self) -> None:
            super().__init__(name="demo-run-cli", target="run")

        def register(self, group: click.Group) -> None:
            @click.command("demo-ping")
            def _demo_ping() -> None:
                click.echo("demo-pong")

            group.add_command(_demo_ping)

    reg = PluginRegistry()
    reg.register_cli(_DemoRunCliPlugin())

    @click.group("test-run-mgr")
    def _group() -> None:
        pass

    set_registry(reg)
    try:
        mount_cli_plugins(_group, "run")
        assert "demo-ping" in _group.commands
        res = CliRunner().invoke(_group, ["demo-ping"])
        assert res.exit_code == 0
        assert res.output.strip() == "demo-pong"
    finally:
        reset_registry()


def test_cli_live_daemon_status_slots_reserve_run_and_admin(tmp_path: Path) -> None:
    """Exercise status, queue, reserve, release, run, and admin commands against a live daemon."""
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    worker_tok = "cli-worker-token-01"
    admin_hash = provision_admin(run_dir, workers=[worker_tok])
    adm_tok = admin_token(run_dir)

    with _short_socks_dir() as socks_dir:
        cfg = ServeConfig(
            run_id="cli-live-run",
            admin_token_sha256=admin_hash,
            socks_dir=str(socks_dir),
            slots={"eval": 2},
            agent_tokens={"w1": worker_tok},
        )
        svc = HemingMgrService(run_dir, cfg, registry=PluginRegistry())
        svc.start()
        try:
            runner = CliRunner()
            base_agent = [
                "--socket",
                str(svc.layout.agent.host_path),
                "--token",
                worker_tok,
            ]
            base_admin = [
                "--socket",
                str(svc.layout.admin.host_path),
            ]

            # Status + queue
            status_res = runner.invoke(run_cli.main, [*base_agent, "status", "--json"])
            assert status_res.exit_code == 0, status_res.output
            status_data = json.loads(status_res.output)
            assert status_data["run_id"] == "cli-live-run"
            assert status_data["state"] == "active"

            queue_res = runner.invoke(run_cli.main, [*base_agent, "queue", "--json"])
            assert queue_res.exit_code == 0
            assert json.loads(queue_res.output)["queue"] == []

            # Reserve a slot-only lease and release it.
            reserve_res = runner.invoke(
                run_cli.main,
                [
                    *base_agent,
                    "reserve",
                    "--resources",
                    "0",
                    "--slot",
                    "eval=1",
                    "--ttl",
                    "30",
                    "--wait",
                    "0",
                    "--json",
                ],
            )
            assert reserve_res.exit_code == 0, reserve_res.output
            lease = json.loads(reserve_res.output)
            assert lease["status"] == "granted"

            release_res = runner.invoke(
                run_cli.main, [*base_agent, "release", lease["lease_id"], "--json"]
            )
            assert release_res.exit_code == 0, release_res.output
            assert json.loads(release_res.output)["status"] == "released"

            # Supervised run command executing Python under a slot lease.
            run_res = runner.invoke(
                run_cli.main,
                [
                    *base_agent,
                    "run",
                    "--resources",
                    "0",
                    "--slot",
                    "eval=1",
                    "--timeout",
                    "30",
                    "--",
                    sys.executable,
                    "-c",
                    "import os; assert os.environ.get('HEMING_MGR_LEASE_ID')",
                ],
            )
            assert run_res.exit_code == 0, run_res.output

            # Admin refuses --token on argv (must use --token-stdin or --run-dir).
            rejected_admin = runner.invoke(
                run_cli.main,
                [
                    "--socket",
                    str(svc.layout.admin.host_path),
                    "--token",
                    adm_tok,
                    "admin",
                    "health",
                    "--json",
                ],
            )
            assert rejected_admin.exit_code != 0

            # Admin set-slot, pause, resume, health via --token-stdin.
            slot_res = runner.invoke(
                run_cli.main,
                [
                    *base_admin,
                    "admin",
                    "--token-stdin",
                    "set-slot",
                    "batch",
                    "3",
                    "--json",
                ],
                input=adm_tok + "\n",
            )
            assert slot_res.exit_code == 0, slot_res.output
            assert json.loads(slot_res.output)["capacity"] == 3

            pause_res = runner.invoke(
                run_cli.main,
                [*base_admin, "admin", "--token-stdin", "pause", "--json"],
                input=adm_tok + "\n",
            )
            assert pause_res.exit_code == 0, pause_res.output
            assert json.loads(pause_res.output)["state"] == "paused"

            resume_res = runner.invoke(
                run_cli.main,
                [*base_admin, "admin", "--token-stdin", "resume", "--json"],
                input=adm_tok + "\n",
            )
            assert resume_res.exit_code == 0, resume_res.output
            assert json.loads(resume_res.output)["state"] == "active"

            health_res = runner.invoke(
                run_cli.main,
                [*base_admin, "admin", "--token-stdin", "health", "--json"],
                input=adm_tok + "\n",
            )
            assert health_res.exit_code == 0, health_res.output
            assert json.loads(health_res.output)["state"] == "active"
        finally:
            svc.stop()


def test_worker_cli_git_skills_peers_and_render(tmp_path: Path) -> None:
    """Test worker CLI subcommands: git credential, agent skills, peers, and render."""
    runner = CliRunner()

    # git credential (positional CREDENTIAL_FILE [OPERATION])
    grant_path = tmp_path / "grant.json"
    grant_path.write_text(
        json.dumps(
            {
                "protocol": "https",
                "host": "git.example.test",
                "path": "org/repo.git",
                "username": "bot",
                "password": "tok",
            }
        ),
        encoding="utf-8",
    )
    cred_res = runner.invoke(
        run_cli.main,
        ["git", "credential", str(grant_path), "get"],
        input="protocol=https\nhost=git.example.test\npath=org/repo.git\n\n",
    )
    assert cred_res.exit_code == 0, cred_res.output
    assert cred_res.output == "username=bot\npassword=tok\n"

    # agent skills list / export / notifier-appendix
    list_res = runner.invoke(run_cli.main, ["agent", "skills", "list"])
    assert list_res.exit_code == 0, list_res.output
    assert "heming-peer-mail" in json.loads(list_res.output)["skills"]

    export_res = runner.invoke(
        run_cli.main,
        ["agent", "skills", "export", str(tmp_path / "exported")],
    )
    assert export_res.exit_code == 0, export_res.output
    assert (tmp_path / "exported" / "heming-peer-mail" / "SKILL.md").is_file()

    appendix_res = runner.invoke(run_cli.main, ["agent", "skills", "notifier-appendix"])
    assert appendix_res.exit_code == 0, appendix_res.output
    assert "heming-peer-mail" in appendix_res.output

    # agent peers & agent render
    pub_dir = tmp_path / "members"
    mail_loop.publish_membership(
        pub_dir,
        run_id="r-cli",
        task_id="t-cli",
        domain="dom-cli",
        members=[
            mail_loop.Member(
                agent_id="aria",
                address="aria@fleet.test",
                team="research",
                role="lead",
                persona_name="Aria Chen",
            ),
            mail_loop.Member(
                agent_id="mateo",
                address="mateo@fleet.test",
                team="critique",
                role="reviewer",
                persona_name="Mateo Alvarez",
            ),
        ],
    )
    ctx_file = tmp_path / "ctx.json"
    ctx_file.write_text(
        json.dumps(
            {
                "run_id": "r-cli",
                "task_id": "t-cli",
                "isolation_domain": "dom-cli",
                "agent_id": "aria",
                "permissions": {"peer_mail": True},
                "mail": {"address": "aria@fleet.test"},
            }
        ),
        encoding="utf-8",
    )
    peers_res = runner.invoke(
        run_cli.main,
        [
            "agent",
            "peers",
            "--context",
            str(ctx_file),
            "--members-file",
            str(pub_dir / "members.json"),
        ],
    )
    assert peers_res.exit_code == 0, peers_res.output
    peers_payload = json.loads(peers_res.output)
    assert [p["agent_id"] for p in peers_payload["peers"]] == ["mateo"]

    plan_dir = tmp_path / "plan"
    tpl_path = plan_dir / mail_loop.DEFAULT_RENDERER_RELPATH
    tpl_path.parent.mkdir(parents=True, exist_ok=True)
    tpl_path.write_text(
        "[{{ schema_id }}] {{ sender }} -> {{ recipient }}: {{ text }}\n",
        encoding="utf-8",
    )
    render_res = runner.invoke(
        run_cli.main,
        [
            "agent",
            "render",
            "finding",
            "--context",
            str(ctx_file),
            "--members-file",
            str(pub_dir / "members.json"),
            "--plan-dir",
            str(plan_dir),
            "--to",
            "mateo",
            "--handoff-id",
            str(uuid4()),
            "--text",
            "Draft ready for critique.",
        ],
    )
    assert render_res.exit_code == 0, render_res.output
    assert (
        "[heming.finding] aria -> mateo: Draft ready for critique." in render_res.output
    )


def test_websearch_handoff_snapshot_and_descriptor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify websearch handoff decode, envelope validation, and disabled policy isolation."""
    decoded = websearch_handoff.decode(b'{"a": 1, "b": "ok"}')
    assert decoded == {"a": 1, "b": "ok"}

    with pytest.raises(ValueError):
        websearch_handoff.decode(b'{"a": 1, "a": 2}')

    env = websearch_handoff.snapshot(
        {
            "registration": "reg-1",
            "generation": 1,
            "environment": {"HTTP_PROXY": "http://127.0.0.1:8080"},
        }
    )
    assert env == {"HTTP_PROXY": "http://127.0.0.1:8080"}

    # Disabled policy without FD isolates cleanly.
    monkeypatch.delenv(websearch_handoff.FD_ENV, raising=False)
    policy = WebPolicy.parse({"enabled": False})
    websearch_handoff.apply_inputs(policy)

    # Descriptor opens a readable non-empty Unix socketpair fd.
    with websearch_handoff.descriptor({}, {"providers": {}}) as fd:
        assert isinstance(fd, int) and fd >= 0
        assert os.fstat(fd) is not None


def test_disabled_service_not_discoverable_or_invocable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from heming_run_mgr import access

    monkeypatch.setattr(access, "access", lambda: ("worker", frozenset({"agent"})))
    runner = CliRunner()
    result = runner.invoke(run_cli.main, ["--help"])
    assert result.exit_code == 0
    for channel in ("chat", "git", "websearch", "admin", "service"):
        assert f"\n  {channel} " not in result.output
        assert runner.invoke(run_cli.main, [channel, "--help"]).exit_code != 0
