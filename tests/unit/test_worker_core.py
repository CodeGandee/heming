"""Unit tests for Heming generic worker helpers (git, skills, mail_loop, guidance, chat)."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from heming.mgr.catalog import CATALOG_VERSION
from heming.mgr.guidance_render import live_block_meta
from heming.plugins import BaseFacilityPlugin, FacilityTopic, PluginRegistry
from heming.worker import chat, git_cred, mail_loop, skills
from heming.worker.guidance import render_response, validate_response
from heming.worker_guidance import (
    CATALOG_VERSION as DESCRIPTION_CATALOG,
)
from heming.worker_guidance import (
    Task,
    task_blocks,
)


def test_git_credential_matching_and_rejection(tmp_path: Path) -> None:
    """Verify exact repository-scoped HTTP(S) Git credential resolution."""
    grant_path = tmp_path / "git-grant.json"
    grant_path.write_text(
        json.dumps(
            {
                "protocol": "https",
                "host": "git.example.test:8443",
                "path": "team/project.git",
                "username": "worker-1",
                "password": "secret-pat-value",
            }
        ),
        encoding="utf-8",
    )

    parsed = git_cred.parse_credential_query(
        [
            "protocol=https\n",
            "host=git.example.test:8443\n",
            "path=team/project.git\n",
            "\n",
        ]
    )
    assert parsed == {
        "protocol": "https",
        "host": "git.example.test:8443",
        "path": "team/project.git",
    }

    ambiguous = git_cred.parse_credential_query(
        ["host=a\n", "host=b\n", "protocol=https\n"]
    )
    assert ambiguous == {}

    creds = git_cred.resolve_git_credential(grant_path, "get", parsed)
    assert creds == ("worker-1", "secret-pat-value")
    assert (
        git_cred.format_git_credential(*creds)
        == "username=worker-1\npassword=secret-pat-value\n"
    )

    assert git_cred.resolve_git_credential(grant_path, "store", parsed) is None
    assert (
        git_cred.resolve_git_credential(
            grant_path, "get", {**parsed, "path": "team/other.git"}
        )
        is None
    )

    with pytest.raises(ValueError, match="invalid SSH grant"):
        git_cred.git_ssh(grant_path, ["git@git.example.test", "git-upload-pack '/x'"])


def test_bundled_skills_and_notifier_appendix_export(tmp_path: Path) -> None:
    """Verify bundled heming-peer-mail skill and notifier appendix contain zero domain leaks."""
    bundled = skills.list_bundled_skills()
    assert skills.MAIL_HANDLER_SKILL_NAME in bundled

    skill_md = skills.read_skill_markdown()
    appendix_md = skills.load_mail_notifier_appendix()
    for text in (skill_md, appendix_md):
        lower = text.casefold()
        assert "heming-peer-mail" in lower
        assert "kernelbot" not in lower
        assert "rsikern" not in lower
        assert "cuda" not in lower
        assert "sol_candidate" not in lower

    exported_dir = skills.export_skill(tmp_path / "skills")
    assert (exported_dir / "SKILL.md").is_file()
    with pytest.raises(FileExistsError):
        skills.export_skill(tmp_path / "skills")
    skills.export_skill(tmp_path / "skills", overwrite=True)

    appendix_file = skills.export_notifier_appendix(tmp_path / "appendix.md")
    assert appendix_file.read_text(encoding="utf-8").strip() == appendix_md
    with pytest.raises(FileExistsError):
        skills.export_notifier_appendix(tmp_path / "appendix.md")
    skills.export_notifier_appendix(tmp_path / "appendix.md", overwrite=True)


def test_mail_loop_membership_discovery_and_template_render(tmp_path: Path) -> None:
    """Verify persona-enriched peer discovery, env resolution, and Jinja2 mail rendering."""
    members = [
        mail_loop.Member(
            agent_id="aria",
            address="aria@fleet.test",
            branch="agent/aria",
            team="investigation",
            role="lead-researcher",
            persona_name="Aria Chen",
            persona_summary="Synthesizes empirical sources with strict citations.",
            skills=["literature-review", "synthesis"],
        ),
        mail_loop.Member(
            agent_id="mateo",
            address="mateo@fleet.test",
            branch="agent/mateo",
            team="critique",
            role="skeptic",
            persona_name="Mateo Alvarez",
            persona_summary="Challenges methodology and weak assumptions.",
            skills=["critique", "fact-checking"],
        ),
    ]

    with pytest.raises(ValueError, match="Duplicate team member ID"):
        mail_loop.Membership(
            run_id="r1",
            task_id="t1",
            isolation_domain="dom",
            members=[
                members[0],
                mail_loop.Member(agent_id="aria", address="other@fleet.test"),
            ],
        )
    with pytest.raises(ValueError, match="Duplicate team mail address"):
        mail_loop.Membership(
            run_id="r1",
            task_id="t1",
            isolation_domain="dom",
            members=[
                members[0],
                mail_loop.Member(agent_id="other", address="ARIA@fleet.test"),
            ],
        )

    pub_dir = tmp_path / "published"
    mail_loop.publish_membership(
        pub_dir,
        run_id="r1",
        task_id="t1",
        domain="fleet-alpha",
        members=members,
    )
    members_file = pub_dir / "members.json"
    assert members_file.is_file()

    assert (
        mail_loop.resolve_members_file(
            None, env={mail_loop.MEMBERS_FILE_ENV_VAR: str(members_file)}
        )
        == members_file
    )
    assert (
        mail_loop.resolve_plan_dir(
            None, env={mail_loop.PLAN_DIR_ENV_VAR: str(tmp_path)}
        )
        == tmp_path
    )

    ctx_file = tmp_path / "context.json"
    ctx_file.write_text(
        json.dumps(
            {
                "run_id": "r1",
                "task_id": "t1",
                "isolation_domain": "fleet-alpha",
                "agent_id": "aria",
                "permissions": {"peer_mail": True},
                "mail": {"address": "aria@fleet.test"},
            }
        ),
        encoding="utf-8",
    )
    roster, own, peers = mail_loop.discover(ctx_file, members_file)
    assert roster.run_id == "r1"
    assert own.agent_id == "aria"
    assert own.persona_name == "Aria Chen"
    assert [p.agent_id for p in peers] == ["mateo"]
    assert peers[0].team == "critique"

    tpl = tmp_path / "peer-mail.md.j2"
    tpl.write_text(
        "From: {{ sender }}\nTo: {{ recipient }}\nFamily: {{ schema_id }}\n\n{{ text }}\n",
        encoding="utf-8",
    )
    rendered = mail_loop.render_message(
        mail_loop.PeerMail(
            schema_id="heming.finding",
            run_id="r1",
            task_id="t1",
            handoff_id=uuid4(),
            sender="aria",
            recipient="mateo",
            text="Please review section 2 assumptions.",
        ),
        tpl,
    )
    assert "From: aria" in rendered
    assert "Family: heming.finding" in rendered
    assert "Please review section 2 assumptions." in rendered


def test_worker_guidance_validation_with_peer_directory_and_plugin_topic() -> None:
    """Verify worker guidance validation/rendering for communicate peer cards and plugin topics."""

    class _ExtraFacility(BaseFacilityPlugin):
        def __init__(self) -> None:
            super().__init__(name="sim-lab")

        def topics(self) -> Sequence[FacilityTopic]:
            return (
                FacilityTopic(
                    name="sim",
                    title="Simulation Tools",
                    summary="Execute pure-CPU simulation runs.",
                ),
            )

        def command_templates(self) -> Mapping[str, list[str]]:
            return {"sim_check": ["heming-run-mgr", "sim", "check", "{case}"]}

    reg = PluginRegistry()
    reg.register_facility(_ExtraFacility())

    digest = "a" * 64
    base_resp: dict[str, Any] = {
        "run_id": "run-1",
        "agent_id": "w1",
        "generation": "gen-1",
        "revision": "rev-1",
        "task_revision": digest,
        "assignment_revision": digest,
        "binding_digest": digest,
        "guidance_revision": 1,
        "epoch": 2,
        "observed_at": 1_700_000_000.0,
        "catalog_version": CATALOG_VERSION,
        "description_catalog": DESCRIPTION_CATALOG,
        "phase": "active",
        "deadline": {
            "phase": "active",
            "deadline_utc": 1_700_003_600.0,
            "original_deadline_utc": 1_700_003_600.0,
            "enforced_deadline_utc": 1_700_003_600.0,
            "revision": 0,
            "remaining_seconds": 3600,
            "recovery_required": False,
        },
    }

    # Communicate topic with persona peer_directory
    comm_title, comm_desc = live_block_meta("communicate", registry=reg)
    comm_resp = {
        **base_resp,
        "topic": "communicate",
        "harness_topic": "communicate",
        "blocks": [
            {
                "id": "communicate",
                "title": comm_title,
                "description": comm_desc,
                "content": {
                    "workdir": "/work/w1",
                    "contact": "/work/w1/.heming/contact.json",
                    "operator_replies": False,
                    "audience": "reachable",
                    "channels": {
                        "cccc": {
                            "visibility": "shared",
                            "instance": "chat-main",
                            "gateway_incarnation": "inc-1",
                            "group_id": "grp-1",
                            "peers": {"w2": "w2"},
                            "operations": ["read", "send", "report"],
                        }
                    },
                    "missing_inputs": [],
                    "peer_directory": [
                        {
                            "agent_id": "w2",
                            "name": "Nadia Okafor",
                            "role": "analyst",
                            "team": "investigation",
                            "summary": "Tracks quantitative benchmarks.",
                        }
                    ],
                    "warnings": [],
                },
            }
        ],
    }
    validate_response(comm_resp, registry=reg)
    comm_md = render_response(comm_resp)
    assert "Nadia Okafor" in comm_md
    assert "Peer directory" in comm_md

    # Task topic with Task blocks
    task_obj = Task(objectives=["Investigate scaling laws and produce a cited critique."])
    assign_title, assign_desc = live_block_meta("assignment", registry=reg)
    task_resp = {
        **base_resp,
        "topic": "task",
        "collaboration": {
            "audience": "reachable",
            "peer_count": 1,
            "channels": ["cccc"],
            "checkout": "/work/w1",
            "branch": "agent/w1",
            "shared_repository": True,
        },
        "blocks": [
            *task_blocks(task_obj),
            {
                "id": "assignment",
                "title": assign_title,
                "description": assign_desc,
                "content": {
                    "task_id": "debate-01",
                    "task_kind": "research",
                    "commands": [],
                    "reporting": ["Push final summary to branch"],
                    "warnings": [],
                },
            },
        ],
    }
    validate_response(task_resp, registry=reg)
    assert "Investigate scaling laws" in render_response(task_resp)

    # Plugin topic validation & rendering
    sim_title, sim_desc = live_block_meta("sim", registry=reg)
    sim_resp = {
        **base_resp,
        "topic": "sim",
        "harness_topic": "sim",
        "blocks": [
            {
                "id": "sim",
                "title": sim_title,
                "description": sim_desc,
                "content": {
                    "commands": [
                        {
                            "name": "sim_check",
                            "argv": ["heming-run-mgr", "sim", "check", "baseline"],
                        }
                    ],
                    "markdown": "Use baseline configuration first.",
                    "warnings": [],
                },
            }
        ],
    }
    validate_response(sim_resp, registry=reg)
    sim_md = render_response(sim_resp)
    assert "heming-run-mgr sim check baseline" in sim_md
    assert "Use baseline configuration first." in sim_md


def test_worker_chat_exchange_and_uncertain_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify worker chat validation, mocked houmao-mgr history/send, and UncertainSend."""
    monkeypatch.setenv("HOUMAO_GLOBAL_REGISTRY_DIR", "/tmp/hm-reg")
    route = chat.ChatRoute(
        agent_id="w1",
        gateway_incarnation="inc-42",
        instance="chat-main",
        peers=("w2", "w3"),
    )

    cap_reply = json.dumps(
        {
            "gateway_mode": "managed",
            "target": {"incarnation": "inc-42", "owner": {"agent_id": "w1"}},
            "operations": [
                {
                    "path": "/v1/plugins/chat-main/chat/history",
                    "instance": "chat-main",
                    "binding_id": "b1",
                    "readiness": "ready",
                },
                {
                    "path": "/v1/plugins/chat-main/chat/messages",
                    "instance": "chat-main",
                    "binding_id": "b1",
                    "readiness": "ready",
                },
            ],
        }
    ).encode("utf-8")

    def _fake_run(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        if "capabilities" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=cap_reply, stderr=b"")
        if "history" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"messages": [{"id": "m1", "text": "hi"}]}).encode(),
                stderr=b"",
            )
        if "send" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout=b'{"operation_id":"op-999"}',
                stderr=b"timeout",
            )
        raise AssertionError(f"Unexpected command: {cmd}")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    history = chat.exchange(route, "read", limit=10)
    assert history["previews"] is True
    assert history["messages"][0]["id"] == "m1"

    with pytest.raises(ValueError, match="authorized operator"):
        chat.exchange(route, "send", recipients=["stranger"], text="hello")

    with pytest.raises(chat.UncertainSend, match="op-999"):
        chat.exchange(route, "send", recipients=["w2"], text="hello peer")
