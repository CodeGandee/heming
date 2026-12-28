"""Unit tests for host target, staging, containers, Pixi templates, prompts, and wave state."""

from __future__ import annotations

import hashlib
import json
import socket
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml  # type: ignore[import-untyped]

from heming.fleet import binding, materials, scaffold
from heming.fleet.binding_models import starter_bindings
from heming.fleet.common import read_yaml, yaml_bytes
from heming.lifecycle import DeploymentScope, Startup
from heming.mgr.config import load_config_file
from heming.python_env import resolve_instantiation
from heming_fleet_mgr.catalog import installed_catalog
from heming_host_mgr.containers import (
    Registration,
    check_proxy_isolation,
    create_args,
    fingerprint,
    read_object,
    validate_container,
)
from heming_host_mgr.deployment import Deployment
from heming_host_mgr.host_target import read_target
from heming_host_mgr.launch_records import Diagnostic, LaunchProgress, LaunchRecord
from heming_host_mgr.python_projects import (
    identity,
    project_mounts,
    receipt_path,
    snapshot,
)
from heming_host_mgr.python_templates import validate_worker_manifest
from heming_host_mgr.staging import deploy
from heming_host_mgr.support_inputs import Blocked
from heming_host_mgr.support_workers import worker_plan
from heming_host_mgr.wave import original_deadline
from heming_host_mgr.websearch_state import (
    inspect_state,
    state_directory,
    verify_state,
)
from heming_host_mgr.worker_prompts import setup_prompt, validate_prompt


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_worker_prompt_validation_and_setup_formatting() -> None:
    """Worker prompts forbid deployment leaks and ``setup_prompt`` formats bounded steps."""
    validate_prompt("You are a disciplined researcher.", forbidden=("alice", "proj-1"))
    with pytest.raises(ValueError):
        validate_prompt("Work on proj-1 as alice.", forbidden=("alice", "proj-1"))
    with pytest.raises(ValueError):
        validate_prompt("Check AGENTS.md before starting.")

    rendered = setup_prompt(
        ["Inspect local workspace.", "Check installed tools."],
        "heming-run-mgr agent task",
    )
    assert "## Setup" in rendered
    assert "1. Inspect local workspace." in rendered
    assert "```bash\nheming-run-mgr agent task\n```" in rendered

    with pytest.raises(ValueError):
        setup_prompt([])
    with pytest.raises(ValueError):
        setup_prompt(["Step with ```fence```"])


def test_host_target_pure_cpu_and_rejects_legacy_gpu_fields(tmp_path: Path) -> None:
    """``read_target`` enforces permissions, pure-CPU schema, and rejects GPU/OJ keys."""
    cfg = tmp_path / "target.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "hostname": socket.gethostname(),
                "worker_image": "heming-agent:test@sha256:" + "a" * 64,
                "slots": {"work_slots": 2},
                "role_priorities": {"reviewer": 70},
                "pins": {"slot-0": {"role": "worker", "owner": "alice"}},
                "extensions": {"domain_note": "ok"},
            }
        ),
        encoding="utf-8",
    )
    cfg.chmod(0o644)
    with pytest.raises(Blocked, match="permissions"):
        read_target(cfg)

    cfg.chmod(0o600)
    target = read_target(cfg)
    assert target.slots == {"work_slots": 2}
    assert target.role_priorities == {"reviewer": 70}
    assert target.extensions == {"domain_note": "ok"}

    for bad_key, bad_val in (
        ("gpus", ["0"]),
        ("competition", {"case_id": "c1"}),
        ("judge", {"inventory": "/tmp/inv.json"}),
    ):
        bad = tmp_path / f"bad-{bad_key}.yaml"
        bad.write_text(
            yaml.safe_dump(
                {
                    "hostname": socket.gethostname(),
                    "worker_image": "heming-agent:test@sha256:" + "a" * 64,
                    bad_key: bad_val,
                }
            ),
            encoding="utf-8",
        )
        bad.chmod(0o600)
        with pytest.raises(Blocked):
            read_target(bad)


def test_python_template_manifest_validation_forbids_manager_wheels() -> None:
    """Worker Pixi templates must pin relative ``heming`` wheels and forbid manager CLIs."""
    wheel_rel = "./wheels/heming-0.1.0-py3-none-any.whl"
    valid = {
        "workspace": {"name": "worker", "platforms": ["linux-64"]},
        "pypi-dependencies": {
            "heming": {"path": wheel_rel},
            "numpy": ">=2.0",
        },
        "environments": {"default": []},
    }
    validate_worker_manifest(valid, wheel_rel)

    forbidden = {
        "workspace": {"name": "worker", "platforms": ["linux-64"]},
        "pypi-dependencies": {
            "heming": {"path": wheel_rel},
            "heming-host-mgr": ">=0.1.0",
        },
        "environments": {"default": []},
    }
    with pytest.raises(Blocked, match="untrusted worker dependency"):
        validate_worker_manifest(forbidden, wheel_rel)


def test_containers_create_args_pure_cpu_hardening_and_validation(
    tmp_path: Path,
) -> None:
    """Isolated container args enforce read-only hardening and contain zero GPU flags."""
    cfg_dir = tmp_path / "cfg"
    exch_dir = tmp_path / "exchange"
    work_dir = tmp_path / "work"
    for d in (cfg_dir, exch_dir, work_dir):
        d.mkdir(mode=0o700)

    reg = Registration(
        version="v2",
        fleet_id="debate-fleet",
        run_id="run-01",
        worker_uid=20002,
        service_uid=20001,
        network="heming-reg-01",
        support_digest=fingerprint([]),
        exchange=str(exch_dir),
        task_revision="test",
        worker_accounts={"mode": "shared", "members": {}},
        task_runtime={},
        roles={
            "agent": {
                "uid": 20001,
                "image": "heming-agent:test@sha256:" + "b" * 64,
                "mounts": {
                    "/opt/heming/config": (str(cfg_dir), True),
                    "/run/heming/exchange": (str(exch_dir), False),
                    str(work_dir): (str(work_dir), False),
                },
            }
        },
    )
    argv = create_args(reg, "reg-01", 1)
    assert argv[0] == "create"
    assert argv[-1] == reg.roles["agent"].image
    assert "--read-only" in argv
    assert "--cap-drop=ALL" in argv
    assert "--security-opt=no-new-privileges" in argv
    assert "heming.registration=reg-01" in argv
    assert "heming.generation=1" in argv
    assert "heming.role=agent" in argv
    assert all("NVIDIA" not in tok and "--gpus" not in tok for tok in argv)

    fake_inspect = {
        "Config": {
            "Image": reg.roles["agent"].image,
            "Labels": {
                "heming.role": "agent",
                "heming.registration": "reg-01",
                "heming.generation": "1",
                "heming.run": "run-01",
                "heming.fleet": "debate-fleet",
            },
            "Env": ["PATH=/usr/bin"],
        },
        "HostConfig": {
            "ReadonlyRootfs": True,
            "Privileged": False,
            "SecurityOpt": ["no-new-privileges"],
            "CapAdd": ["SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "KILL"],
            "CapDrop": ["ALL"],
            "Memory": 8192 * 1024 * 1024,
            "NanoCpus": 4 * 10**9,
            "PidsLimit": 4096,
            "Tmpfs": {
                "/tmp": "rw,nosuid,nodev",
                "/run/heming-init": "rw,nosuid,nodev,mode=0710,uid=0,gid=20001",
            },
            "NetworkMode": reg.network,
        },
        "Mounts": [
            {
                "Type": "bind",
                "Source": str(cfg_dir),
                "Destination": "/opt/heming/config",
                "RW": False,
            },
            {
                "Type": "bind",
                "Source": str(exch_dir),
                "Destination": "/run/heming/exchange",
                "RW": True,
            },
            {
                "Type": "bind",
                "Source": str(work_dir),
                "Destination": str(work_dir),
                "RW": True,
            },
        ],
    }
    validate_container(fake_inspect, reg, "reg-01", 1)

    with pytest.raises(ValueError, match="ambient proxy"):
        check_proxy_isolation({"Env": ["HTTP_PROXY=http://127.0.0.1:8080"]})

    (work_dir / "scripts").mkdir()
    with pytest.raises(ValueError, match="unsafe host bind"):
        create_args(reg, "reg-01", 1)

    with pytest.raises(ValueError, match="duplicate JSON key"):
        read_object('{"a": 1, "a": 2}')
    with pytest.raises(TypeError, match="expected JSON object"):
        read_object("[1, 2, 3]")


def test_websearch_state_lifecycle(tmp_path: Path) -> None:
    """Websearch state directory initializes once and rejects silent replacement."""
    run_dir = tmp_path / "run-ws"
    run_dir.mkdir(mode=0o700)
    ws_dir = state_directory(run_dir, {})
    assert ws_dir == run_dir / "run-service/websearch"
    assert inspect_state(ws_dir, create=False) is None

    binding_info = inspect_state(ws_dir, create=True)
    assert binding_info is not None
    assert verify_state(ws_dir, binding_info) == binding_info

    with pytest.raises(Blocked, match="changed websearch binding"):
        verify_state(ws_dir, None)


def test_launch_records_and_wave_helpers(tmp_path: Path) -> None:
    """Launch diagnostics enforce redaction allowlist and LaunchProgress writes snapshots."""
    diag = Diagnostic(
        operation="launch",
        outcome="rejected",
        elapsed_s=0.12,
        exit_status=2,
        reason="native profile missing",
    )
    assert diag.reason == "native profile missing"
    with pytest.raises(ValueError):
        Diagnostic(
            operation="launch",
            outcome="rejected",
            elapsed_s=0.12,
            exit_status=2,
            reason="leaked secret token=xyz",
        )

    scope = DeploymentScope(
        run_id="r1",
        revision="a" * 64,
        registration_id="reg-1",
        generation=1,
        container_id="c" * 64,
        container_started_at="2026-12-26T00:00:00Z",
    )
    now = time.time()
    start = Startup(
        version="v1",
        scope=scope,
        owner="alice",
        roster=["alice"],
        started=now,
        setup_deadline=now + 300.0,
    )
    folder = tmp_path / "launch-receipts"
    folder.mkdir(mode=0o700)
    rec = LaunchRecord.load(folder, start, "alice", "p1", str(tmp_path / "alice"))
    assert rec.accepted(folder) is False

    progress_file = tmp_path / "startup-progress.json"
    progress = LaunchProgress(progress_file, start, retries=0)
    progress.records["alice"] = rec
    progress.publish("launch")
    snap = json.loads(progress_file.read_bytes())
    assert snap["phase"] == "launch"
    assert snap["roster"] == 1
    assert snap["workers"]["alice"]["state"] == "waiting"
    assert original_deadline({"deadline": 1234.5}) == 1234.5
    assert (
        original_deadline({"deadline": 100.0, "kickoff": {"deadline_utc": 999.0}})
        == 999.0
    )


def test_pure_cpu_fleet_stage_with_personas_and_open_comms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Preview, publish and recheck a managed fleet without contacting providers."""
    templates = tmp_path / "templates"
    scaffold.scaffold("template", templates)

    (templates / "personas/skeptic.yaml").write_bytes(
        yaml_bytes(
            {
                "name": "Skeptic",
                "summary": "Challenges assumptions and hunts for edge cases.",
                "occupation": {"title": "Adversarial verifier"},
                "skills": ["Edge-case analysis", "Fuzzing"],
                "behaviors": {"general": ["Verify every benchmark claim."]},
                "style": "Direct and questioning.",
                "communication_norms": ["Always include a minimal reproducer."],
            }
        )
    )
    args = read_yaml(templates / "specialization-args.yaml")
    args["teams"]["core"]["role_counts"] = {"researcher": 2}
    args["communication"] = {"topology": "open-fleet"}

    spec_dir = tmp_path / "specialization"
    materials.specialize(templates, spec_dir, args, catalog=installed_catalog())

    space = tmp_path / "heming-space"
    run_id = "run-cpu-01"
    run_dir = space / "fleets" / "example" / "runs" / run_id
    inputs_dir = run_dir / "inputs"
    materials.freeze(spec_dir, inputs_dir)

    bind_args = starter_bindings()
    bind_args["space"] = str(space)
    bind_args["run_id"] = run_id
    bind_args["assignments"]["by_instance"] = {
        "core-001-researcher-002": {"persona": "skeptic"}
    }
    bind_args["services"] = {
        "git": {
            "provider": "project",
            "provisioning": "existing",
            "grants_ref": "git-cred",
        },
        "chat": {
            "provider": "discussion",
            "provisioning": "existing",
            "grants_ref": "chat-cred",
            "groups": {"discussion": {"native_id": "discussion-ns"}},
        },
    }
    bound_dir = run_dir / "instantiation"
    binding.bind(inputs_dir, bound_dir, bind_args)

    # Create a matching prepared per-run Pixi project + receipt
    bindings = resolve_instantiation(bound_dir)
    assert bindings is not None
    proj = bindings.projects[bindings.default.project]
    pixi_root = proj.root
    (pixi_root / ".pixi/envs/default/bin").mkdir(parents=True)
    py_exe = pixi_root / ".pixi/envs/default/bin/python"
    py_exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
    py_exe.chmod(0o755)
    (pixi_root / "wheels").mkdir(parents=True)
    wheel = pixi_root / "wheels/heming-0.1.0-py3-none-any.whl"
    wheel.write_bytes(b"wheel-bytes")
    manifest_toml = (
        '[workspace]\nname = "run-env"\nplatforms = ["linux-64"]\n\n'
        '[pypi-dependencies]\nheming = { path = "./wheels/heming-0.1.0-py3-none-any.whl" }\n\n'
        "[environments]\ndefault = []\n"
    )
    (pixi_root / "pixi.toml").write_text(manifest_toml, encoding="utf-8")
    (pixi_root / "pixi.lock").write_text("version: 6\n", encoding="utf-8")
    receipt = {
        "version": 1,
        "layout": "dedicated",
        "project": proj.model_dump(mode="json"),
        "identity": identity(pixi_root),
        "environments": ["default"],
        "template_sha256": "a" * 64,
        "manifest_sha256": _sha256(pixi_root / "pixi.toml"),
        "lock_sha256": _sha256(pixi_root / "pixi.lock"),
        "wheels": {"heming-0.1.0-py3-none-any.whl": _sha256(wheel)},
    }
    rp = receipt_path(pixi_root)
    rp.write_text(json.dumps(receipt, sort_keys=True), encoding="utf-8")
    rp.chmod(0o600)

    creds_dir = tmp_path / "creds"
    creds_dir.mkdir(mode=0o700)
    git_cred = creds_dir / "git.json"
    git_cred.write_text('{"token":"tok"}\n', encoding="utf-8")
    git_cred.chmod(0o600)
    chat_cred = creds_dir / "chat.json"
    chat_cred.write_text('{"token":"tok2"}\n', encoding="utf-8")
    chat_cred.chmod(0o600)

    host_cfg = tmp_path / "host-target.yaml"
    host_cfg.write_text(
        yaml.safe_dump(
            {
                "hostname": socket.gethostname(),
                "worker_image": "heming-agent:test@sha256:" + "c" * 64,
                "slots": {"work_slots": 2},
                "support": {
                    "credentials": {
                        "git-cred": str(git_cred),
                        "chat-cred": str(chat_cred),
                    },
                    "providers": {
                        "project": {
                            "native_id": "git-ext",
                            "owner": "org",
                        },
                        "discussion": {
                            "native_id": "chat-ext",
                            "owner": "org",
                            "service_id": "svc-1",
                            "service_public_key": "pub-1",
                        },
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    host_cfg.chmod(0o600)

    with (
        tempfile.TemporaryDirectory(prefix="hs-", dir="/tmp") as short_socks,
        patch("heming_host_mgr.staging.reject_checkout", return_value=True),
    ):
        monkeypatch.setenv("HEMING_MGR_SOCKS_DIR", short_socks)
        preview = deploy(run_dir, host_cfg, dry_run=True)
        assert not (run_dir / "run-manifest.json").exists()
        published = deploy(run_dir, host_cfg, dry_run=False)
        assert published["status"] == "staged"
        dep = Deployment.load(run_dir)
        assert dep.manifest
        original = {k: _sha256(m.config_path) for k, m in dep.manifest.agents.items()}
        assert deploy(run_dir, host_cfg, dry_run=False) == published
        manager = dep.manifest.manager_config()
        for actor in dep.request.agents:
            aid = actor.agent_id
            member = dep.manifest.agents[aid]
            path = Path(actor.worker_dir) / ".heming" / "heming-run-mgr.yaml"
            assert _sha256(path) == original[aid]
            client = load_config_file(path)
            assert client["agent_id"] == aid
            assert client["token"] == manager.agent_tokens[aid]
            assert client["socket"] == member.socket == "/run/heming-mgr/agent.sock"
        live = {"container_id": None, "installations": []}
        dep.publish("ready-to-provision", live)
        dep = Deployment.load(run_dir)
        with patch("heming_host_mgr.support_workers.container", return_value=live):
            plan = worker_plan(dep, time.monotonic() + 30)
            assert (
                worker_plan(dep, time.monotonic() + 30, create=False)["plan"]
                == plan["plan"]
            )
        projected = json.loads(
            (run_dir / "run-service/config/private/manager.json").read_bytes()
        )
        assert projected["agent_socket_path"] == client["socket"]
        mounted = json.loads(Path(plan["plan"]).read_bytes())["config"]["roles"][
            "agent"
        ]["mounts"]
        assert mounted["/run/heming-mgr"] == [
            str(dep.manager_socket("agent").parent),
            False,
        ]
        altered = load_config_file(member.config_path)
        altered["socket"] = manager.admin_socket_path
        member.config_path.write_bytes(yaml_bytes(altered))
        with pytest.raises(Blocked):
            Deployment.load(run_dir)

    assert preview["status"] == "preview"
    assert preview["fleet_id"] == bindings.fleet_id
    assert preview["run_id"] == run_id
    assert preview["schedule"]["slots"] == {"work_slots": 2}
    assert "scoring" not in preview
    assert len(preview["members"]) == 2
    by_id = {m["agent_id"]: m for m in preview["members"]}
    m1 = by_id["core-001-researcher-001"]
    m2 = by_id["core-001-researcher-002"]
    assert m2["persona_name"] == "Skeptic"
    assert m2["communication_norms"] == ["Always include a minimal reproducer."]
    assert m1["peers"] == ["core-001-researcher-002"]
    assert m2["peers"] == ["core-001-researcher-001"]

    ev = snapshot(bindings, initial=True)
    mounts = project_mounts(bindings, ev)
    assert any(p == pixi_root and ro is False for p, ro in mounts)
    assert any(p == pixi_root / "wheels" and ro is True for p, ro in mounts)
