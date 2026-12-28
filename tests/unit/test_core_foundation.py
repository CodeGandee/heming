"""Unit tests for Heming core foundation modules."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import click
import pytest
from click.testing import CliRunner
from pydantic import ValidationError

import heming
from heming.__main__ import main as package_main
from heming._run_credentials import (
    admin_token,
    bound_admin_token,
    read_token_file,
    valid_token,
)
from heming._run_manifest import update_manifest
from heming.commands import (
    AccessDenied,
    ManagerGroup,
    PublicError,
    ReportedFailure,
    commands,
)
from heming.lifecycle import (
    Attempt,
    DeploymentScope,
    Kickoff,
    Readiness,
    Session,
    Startup,
)
from heming.plugins import reset_registry
from heming.python_env import (
    PythonBindings,
    PythonPair,
    PythonProject,
    inventory,
    observe,
    resolve_instantiation,
    resolve_runtime,
    run_project_root,
)
from heming.service_bindings import (
    BUILTIN_SERVICE_KINDS,
    Relay,
    ServiceAssignment,
    ServiceBindings,
    ServiceGroup,
    ServiceProvider,
    checked_endpoint,
    read_service_bindings,
)
from heming.support_installation import (
    CONFIG,
    DATA,
    ENV_PREFIX,
    LOGS,
    OPT,
    allocate,
    claim_installation,
    installation_alias,
    worker_routes,
)
from heming.worker_guidance import (
    GATEWAY_PROMPT,
    GUIDANCE_SECRET,
    GuidanceDocument,
    TaskPatch,
    channel_bindings,
    parse_guidance,
    reminder_blocks,
    render_blocks,
    task_blocks,
    validate_blocks,
)


@pytest.fixture(autouse=True)
def _clean_registry() -> Any:
    reset_registry()
    yield
    reset_registry()


# ---------------------------------------------------------------------------
# Package entrypoint & commands
# ---------------------------------------------------------------------------


def test_package_version_and_main(capsys: pytest.CaptureFixture[str]) -> None:
    assert heming.__version__ == "0.1.0"
    assert package_main() == 0
    assert capsys.readouterr().out.strip() == "heming 0.1.0"


def test_manager_group_json_redacts_errors_and_lazy_commands() -> None:
    group = ManagerGroup(name="heming-run-mgr")

    @group.command("secret-fail")
    @click.option("--json", "as_json", is_flag=True)
    def secret_fail(as_json: bool) -> None:
        del as_json
        raise RuntimeError("leaked /secret/path/token=abc123")

    @group.command("pub-fail")
    @click.option("--json", "as_json", is_flag=True)
    def pub_fail(as_json: bool) -> None:
        del as_json
        raise PublicError(
            "rate_limited",
            "Slow down.",
            retry_after_seconds=12,
            provider="web",
        )

    @group.command("denied")
    @click.option("--json", "as_json", is_flag=True)
    def denied(as_json: bool) -> None:
        del as_json
        raise AccessDenied("nope")

    @group.command("reported")
    @click.option("--json", "as_json", is_flag=True)
    def reported(as_json: bool) -> None:
        del as_json
        click.echo('{"ok":false,"custom":true}')
        raise ReportedFailure()

    seen_args: list[list[str]] = []

    def _record(argv: list[str]) -> int:
        seen_args.append(argv)
        return 0

    commands(group, _record, ("lazy-verb",))

    runner = CliRunner()
    r1 = runner.invoke(group, ["secret-fail", "--json"])
    assert r1.exit_code == 1
    assert "abc123" not in r1.output
    payload1 = json.loads(r1.output)
    assert payload1["ok"] is False
    assert payload1["error"] == "command_failed"

    r2 = runner.invoke(group, ["pub-fail", "--json"])
    assert r2.exit_code == 1
    payload2 = json.loads(r2.output)
    assert payload2["error"] == "rate_limited"
    assert payload2["retry_after_seconds"] == 12
    assert payload2["provider"] == "web"

    r3 = runner.invoke(group, ["denied", "--json"])
    assert r3.exit_code == 1
    assert json.loads(r3.output)["error"] == "access_denied"

    r4 = runner.invoke(group, ["reported", "--json"])
    assert r4.exit_code == 1
    assert json.loads(r4.output) == {"ok": False, "custom": True}

    r5 = runner.invoke(group, ["lazy-verb", "--flag", "val"])
    assert r5.exit_code == 0
    assert seen_args == [["lazy-verb", "--flag", "val"]]


# ---------------------------------------------------------------------------
# Lifecycle records
# ---------------------------------------------------------------------------


def test_lifecycle_records_validation() -> None:
    scope = DeploymentScope(
        run_id="run-1",
        revision="rev-1",
        registration_id="reg-1",
        generation=1,
        container_id="cid-1",
        container_started_at="2026-12-25T00:00:00Z",
    )
    startup = Startup(
        version="v1",
        scope=scope,
        owner="ops",
        roster=["alice", "bob"],
        started=100.0,
        setup_deadline=200.0,
    )
    readiness = Readiness(
        version="v1",
        scope=scope,
        sessions={
            "alice": Session(native_id="n1", generation="g1", native_session_id="s1"),
        },
        services={"git": "healthy"},
        issues={"bob": "starting"},
        observed_at=150.0,
        durations_s={"alice": 1.5},
    )
    readiness.check(startup)

    bad_readiness = readiness.model_copy(
        update={
            "sessions": {
                "alice": Session(
                    native_id="n1", generation="g1", native_session_id="s1"
                ),
                "bob": Session(native_id="n1", generation="g2", native_session_id="s2"),
            },
            "issues": {},
        }
    )
    with pytest.raises(ValueError, match="duplicate session identity"):
        bad_readiness.check(startup)

    attempt = Attempt(
        version="v1",
        scope=scope,
        attempt_id="att-1",
        owner="ops",
        worker="alice",
        started=100.0,
        expires=200.0,
        outcome="passed",
        coverage=["git"],
        untested=[],
        finished=150.0,
    )
    assert attempt.outcome == "passed"

    kickoff = Kickoff(
        version="v1",
        run_id="run-1",
        registration_id="reg-1",
        revision="rev-1",
        generation=1,
        roster=["alice", "bob"],
        owner="ops",
        wave_id="wave-1",
        deadline_utc=500.0,
    )
    kickoff.verify(startup)

    with pytest.raises(ValueError, match="conflicting kickoff scope"):
        kickoff.model_copy(update={"owner": "other"}).verify(startup)


# ---------------------------------------------------------------------------
# Run credentials & manifest locking
# ---------------------------------------------------------------------------


def test_run_credentials_and_manifest(tmp_path: Path) -> None:
    token_str = "A" * 48
    assert valid_token(token_str)
    assert not valid_token("short")

    run_dir = tmp_path / "run-1"
    priv = run_dir / "support" / "private"
    priv.mkdir(parents=True)
    priv.chmod(0o700)
    token_path = priv / "admin.token"
    token_path.write_text(token_str + "\n", encoding="ascii")
    token_path.chmod(0o600)

    assert read_token_file(token_path) == token_str
    assert admin_token(run_dir) == token_str

    sock = tmp_path / "admin.sock"
    sock.touch()
    manifest_path = run_dir / "run-manifest.json"
    with update_manifest(manifest_path, "run-1") as data:
        data["sockets"] = {"resource_admin": {"host_path": str(sock)}}
    assert stat.S_IMODE(manifest_path.stat().st_mode) == 0o640
    assert bound_admin_token(run_dir, sock) == token_str

    with (
        pytest.raises(ValueError, match="foreign run manifest"),
        update_manifest(manifest_path, "run-2"),
    ):
        pass

    token_path.chmod(0o644)
    with pytest.raises(ValueError, match="administrator credential"):
        read_token_file(token_path)


# ---------------------------------------------------------------------------
# Python environment bindings & discovery
# ---------------------------------------------------------------------------


def test_python_env_bindings_and_inventory(tmp_path: Path) -> None:
    space = tmp_path / "space"
    project_root = run_project_root(space, "fleet-a", "run-1")
    project_root.mkdir(parents=True)
    manifest = project_root / "pixi.toml"
    manifest.write_text(
        '[workspace]\nname = "worker"\nplatforms = ["linux-64"]\n'
        "[environments]\nanalysis = []\n",
        encoding="utf-8",
    )
    py_bin = project_root / ".pixi" / "envs" / "default" / "bin" / "python"
    py_bin.parent.mkdir(parents=True)
    py_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    py_bin.chmod(0o755)

    project = PythonProject(
        scope="per-run",
        manifest=manifest,
        fleet_id="fleet-a",
        run_id="run-1",
        template="base",
    )
    bindings = PythonBindings(
        fleet_id="fleet-a",
        projects={"worker": project},
        default=PythonPair(project="worker", environment="default"),
        overrides={"alice": PythonPair(project="worker", environment="analysis")},
    )
    assert bindings.selection("alice").environment == "analysis"
    assert bindings.selection("bob").environment == "default"
    bindings.check_run("run-1", space / "workspaces" / "fleet-a" / "run-1")

    obs_default = observe(bindings, bindings.default)
    assert obs_default["available"] is True
    assert obs_default["python_argv"][-1] == "python"

    obs_analysis = observe(bindings, bindings.selection("alice"))
    assert obs_analysis["available"] is False
    assert obs_analysis["reason"] == "missing_interpreter"

    rows = inventory(bindings)
    assert {r["environment"] for r in rows} == {"analysis", "default"}

    inst = tmp_path / "inst"
    (inst / "run-service").mkdir(parents=True)
    (inst / "resources.yaml").write_text(
        f"python_projects:\n  worker:\n    scope: per-run\n    manifest: {manifest}\n"
        "    fleet_id: fleet-a\n    run_id: run-1\n    template: base\n"
        "python_environments:\n  base:\n    project: worker\n    environment: default\n",
        encoding="utf-8",
    )
    (inst / "run-service" / "config.yaml").write_text(
        f"fleet_id: fleet-a\nrun_id: run-1\nworkspace_root: {project_root.parent}\n"
        "python_environment: base\n",
        encoding="utf-8",
    )
    (inst / "run-service" / "agents.yaml").write_text(
        "agents:\n  alice: {}\n",
        encoding="utf-8",
    )
    resolved = resolve_instantiation(inst)
    assert resolved is not None
    assert resolved.default == PythonPair(project="worker", environment="default")
    rt = resolve_runtime(
        {
            "instantiation": str(inst),
            "fleet_id": "fleet-a",
            "run_id": "run-1",
            "workspace_root": str(project_root.parent),
        },
        ["alice"],
        tmp_path / "private-run",
    )
    assert rt == resolved


# ---------------------------------------------------------------------------
# Worker guidance
# ---------------------------------------------------------------------------


def test_worker_guidance_parse_merge_wire_and_render() -> None:
    assert "heming-run-mgr agent reminders" in GATEWAY_PROMPT
    assert GUIDANCE_SECRET.search("token=supersecret")
    assert channel_bindings(
        {"cccc": {"group_id": "g1", "gateway_incarnation": "inc-9"}}
    ) == {"cccc": {"group_id": "g1"}}

    raw = (
        b"schema_version: 1\n"
        b"task:\n"
        b"  objectives:\n"
        b"    - Collaborate cleanly\n"
        b"  constraints:\n"
        b"    allows:\n"
        b"      - Use Git branches\n"
        b"  custom:\n"
        b"    z_first:\n"
        b"      title: First Section\n"
        b"      description: Context\n"
        b"      content: Hello world\n"
        b"    a_second:\n"
        b"      title: Second Section\n"
        b"      description: Notes\n"
        b"      content: Keep iterating\n"
        b"  reminders:\n"
        b"    - Share findings with peers\n"
        b"by_instance:\n"
        b"  alice:\n"
        b"    reminders:\n"
        b"      - Review pull requests\n"
    )
    doc = parse_guidance(raw)
    roundtrip = GuidanceDocument.from_wire(doc.wire())
    assert list(roundtrip.task.custom) == ["z_first", "a_second"]

    alice_task = roundtrip.resolve("alice")
    assert alice_task.reminders == ["Review pull requests"]
    patched = alice_task.merge(TaskPatch(objectives=["New objective"]))
    assert patched.objectives == ["New objective"]

    blocks = task_blocks(alice_task)
    validate_blocks(blocks)
    rendered = render_blocks(blocks)
    assert "## Objectives" in rendered
    assert rendered.index("First Section") < rendered.index("Second Section")

    rem = reminder_blocks(alice_task)
    validate_blocks(rem, reminders=True)
    assert "Review pull requests" in render_blocks(rem)

    with pytest.raises(ValueError, match="duplicate mapping key"):
        parse_guidance(b"schema_version: 1\nschema_version: 1\n")


# ---------------------------------------------------------------------------
# Support installation allocation & naming
# ---------------------------------------------------------------------------


def test_support_installation_constants_and_allocation(tmp_path: Path) -> None:
    assert ENV_PREFIX == "HEMING_"
    assert CONFIG == Path("/etc/heming/config")
    assert DATA == Path("/var/lib/heming")
    assert OPT == Path("/opt/heming")
    assert LOGS == Path("/var/log/heming")

    alias = installation_alias("prod-east")
    assert alias.startswith("heming-")
    assert len(alias) == len("heming-") + 24
    assert worker_routes(["git", "cccc", "postgres"]) == {"forgejo", "cccc"}

    inst_root = tmp_path / "inst"
    support = inst_root / "support"
    config = support / "config"
    wheels = support / "wheels"
    source = support / "source"
    logs = support / "logs"
    for d, mode in (
        (config, 0o700),
        (wheels, 0o700),
        (source, 0o755),
        (logs, 0o700),
    ):
        d.mkdir(parents=True)
        d.chmod(mode)

    wheel = wheels / "heming_support_mgr-0.1.0-py3-none-any.whl"
    wheel.write_bytes(b"wheel")
    wheel.chmod(0o600)
    (config / "pixi.toml").write_text(
        '[pypi-dependencies]\nheming-support-mgr = { path = "../wheels/heming_support_mgr-0.1.0-py3-none-any.whl" }\n',
        encoding="utf-8",
    )
    (config / "pixi.toml").chmod(0o600)
    (config / "pixi.lock").write_text(
        "../wheels/heming_support_mgr-0.1.0-py3-none-any.whl\n",
        encoding="utf-8",
    )
    (config / "pixi.lock").chmod(0o600)
    (config / "installation.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "installation_id": "prod-east",
                "services": {
                    "forgejo": {"mode": "provision"},
                    "cccc": {"mode": "attach"},
                },
            }
        ),
        encoding="utf-8",
    )
    (config / "installation.json").chmod(0o600)

    env_map = {
        "HEMING_PROJECT_NAME": alias,
        "HEMING_INSTALLATION_ID": "prod-east",
        "HEMING_IMAGE": "ghcr.io/example/heming@sha256:" + "a" * 64,
        "HEMING_SETUP_SECONDS": "60",
        "HEMING_INSTALLATION_DIR": str(inst_root),
        "HEMING_CONFIG_DIR": str(config),
        "HEMING_SOURCE_DIR": str(source),
        "HEMING_WHEELS_DIR": str(wheels),
        "HEMING_LOGS_DIR": str(logs),
        "HEMING_ENABLE_FORGEJO": "1",
        "HEMING_ENABLE_CCCC": "0",
        "HEMING_ENABLE_STALWART": "0",
        "HEMING_ENABLE_OBSERVER": "0",
    }
    env_file = support / "support.env"
    env_file.write_text(
        "\n".join(f"{k}={v}" for k, v in env_map.items()) + "\n",
        encoding="utf-8",
    )

    # Isolate XDG_STATE_HOME so host state is never touched.
    old_xdg = os.environ.get("XDG_STATE_HOME")
    state_dir = tmp_path / "xdg-state"
    os.environ["XDG_STATE_HOME"] = str(state_dir)
    try:
        claim_installation(inst_root, env_map, registry=tmp_path / "claims")
        receipt = allocate(env_file)
        assert receipt["schema_version"] == 1
        assert allocate(env_file, verify_only=True) == receipt
    finally:
        if old_xdg is None:
            os.environ.pop("XDG_STATE_HOME", None)
        else:
            os.environ["XDG_STATE_HOME"] = old_xdg


# ---------------------------------------------------------------------------
# Service bindings
# ---------------------------------------------------------------------------


def test_service_bindings_builtins_and_read_from_disk(tmp_path: Path) -> None:
    assert "judge_database" not in BUILTIN_SERVICE_KINDS
    assert set(BUILTIN_SERVICE_KINDS.values()) == {
        "git",
        "cccc",
        "jmap",
        "observer",
        "postgresql",
    }

    assert checked_endpoint("https://git.example.invalid/repo.git", "git")
    assert checked_endpoint("ssh://git@git.example.invalid/org/repo.git", "git")
    assert checked_endpoint("https://chat.example.invalid", "cccc")
    assert checked_endpoint("postgresql://db.example.invalid:5432", "postgresql")

    with pytest.raises(ValueError):
        checked_endpoint("https://chat.example.invalid/", "cccc")
    with pytest.raises(ValueError):
        checked_endpoint("postgresql://db.example.invalid/mydb", "postgresql")
    with pytest.raises(ValueError):
        checked_endpoint("https://user:pass@git.example.invalid/r.git", "git")
    with pytest.raises(ValueError):
        checked_endpoint("https://example.invalid", "nonexistent")

    provider_cccc = ServiceProvider(
        kind="cccc",
        endpoint="https://chat.example.invalid/team",
        relay=Relay(listen="127.0.0.1", port=18849),
    )
    provider_db = ServiceProvider(kind="postgresql", socket_dir="/run/heming/pg")
    bindings = ServiceBindings(
        service_providers={
            "chat_srv": provider_cccc,
            "db_srv": provider_db,
        },
        services={
            "chat": ServiceAssignment(
                provider="chat_srv",
                provisioning="existing",
                grants_ref="chat-grants",
                groups={"core": ServiceGroup(native_id="grp-1")},
            ),
            "database": ServiceAssignment(
                provider="db_srv",
                provisioning="managed",
                database="heming_state",
                credential_ref="pg-cred",
            ),
        },
    )
    assert bindings.effective_endpoint("chat") == "http://127.0.0.1:18849/team"
    with pytest.raises(ValueError, match="socket directory"):
        bindings.effective_endpoint("database")

    with pytest.raises(ValidationError, match="direct cccc requires HTTPS"):
        ServiceProvider(
            kind="cccc",
            endpoint="http://chat.example.invalid",
        )
    with pytest.raises(ValidationError, match="IPv4 loopback"):
        Relay(listen="10.0.0.1", port=8849)

    inst = tmp_path / "inst"
    (inst / "run-service").mkdir(parents=True)
    (inst / "resources.yaml").write_text(
        "service_providers:\n"
        "  repo:\n"
        "    kind: git\n"
        "    endpoint: https://git.example.invalid/org/proj.git\n",
        encoding="utf-8",
    )
    (inst / "run-service" / "config.yaml").write_text(
        "services:\n"
        "  git:\n"
        "    provider: repo\n"
        "    provisioning: existing\n"
        "    grants_ref: git-access\n"
        "git:\n"
        "  url: https://git.example.invalid/org/proj.git\n",
        encoding="utf-8",
    )
    loaded = read_service_bindings(inst)
    assert loaded is not None
    assert (
        loaded.effective_endpoint("git") == "https://git.example.invalid/org/proj.git"
    )
