"""Run an installed, disposable report service without a fleet or model."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import time
from pathlib import Path
from typing import Any

type Row = dict[str, Any]
EXAMPLE = Path("examples/report-debate")


def invoke(*args: str) -> Row:
    """Require a successful installed manager invocation."""
    return dict(
        json.loads(subprocess.check_output(["heming-host-mgr", *args], timeout=90))
    )


class Example:
    """Retain a disposable operator root and post-retirement evidence."""

    def __init__(self, root: Path, image: str, *, share: bool = False):
        root.mkdir(mode=0o700)
        self.root = root
        self.state = root / "state"
        self.grant = root / "grant.yaml"
        self.client = root / "reviewer.json"
        self.instance = "demo-" + secrets.token_hex(5)
        target = (
            (EXAMPLE / "service-target.yaml")
            .read_text()
            .replace("report-demo", self.instance)
            .replace("REPLACE_WITH_LOCAL_IMAGE_DIGEST", image)
        )
        if share:
            target = target.replace(
                "multiple_organizations: false", "multiple_organizations: true"
            )
            target += f"\nparticipant_dir: {root}/participant\nhuman_uids: [42001]\n"
        (root / "target.yaml").write_text(target)
        self.grant.write_text(
            (EXAMPLE / "human.yaml")
            .read_text()
            .replace("REPLACE_WITH_CLIENT_UID", str(os.geteuid()))
            .replace("REPLACE_WITH_ABSOLUTE_UNIX_TIME", str(int(time.time()) + 3600))
        )

    def operator(self, action: str, *args: str) -> Row:
        return invoke("task-service", action, "--state-dir", str(self.state), *args)

    def launch(self) -> None:
        args = [
            "--definition",
            str(EXAMPLE / "service.yaml"),
            "--target",
            str(self.root / "target.yaml"),
        ]
        assert self.operator("plan", *args)["roles"] == ["report"]
        assert not self.state.exists()
        self.operator("stage", *args)
        assert self.operator("start")["ready"]
        assert set(self.operator("status")["roles"]) == {"report"}
        assert not self.operator("participants")["participants"]
        self.enroll()
        assert self.operator("open")["phase"] == "open"

    def enroll(self) -> None:
        self.operator(
            "enroll", "--grant", str(self.grant), "--client-out", str(self.client)
        )

    def audit_account(self, image: str) -> None:
        """Check a distinct human UID with no access to the service state."""
        grant = self.root / "observer.yaml"
        client = self.root / "observer.json"
        grant.write_text(
            json.dumps(
                {
                    "id": "observer",
                    "kind": "human",
                    "uid": 42001,
                    "subject": "observer",
                    "expires": int(time.time()) + 1800,
                    "grants": {"report.read": {"observer": ["board"]}},
                }
            )
        )
        self.operator("enroll", "--grant", str(grant), "--client-out", str(client))
        entry = self.root / "participant"
        script = """
import os,sys
from pathlib import Path
from heming.service_protocol import call,client_file
assert os.geteuid()==42001 and not Path(sys.argv[1]).exists()
cfg=client_file(Path("/participant.json"))
assert call(cfg,"authorize")["authorized"]
try:
    call(cfg,"close")
except PermissionError:
    pass
else:
    raise AssertionError("participant control accepted")
"""
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--read-only",
                "--user",
                "42001:42001",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--mount",
                f"type=bind,source={entry},target={entry},readonly",
                "--mount",
                f"type=bind,source={client},target=/participant.json,readonly",
                "--entrypoint",
                "/opt/uv-tools/heming-run-mgr/bin/python",
                image,
                "-I",
                "-c",
                script,
                str(self.state),
            ],
            check=True,
            timeout=30,
        )
        self.operator("revoke", "--id", "observer")

    def publish(self, key: str) -> str:
        args = ["--client", str(self.client), "--key", key]
        handle = invoke(
            "participant",
            "request",
            *args,
            "--operation",
            "report.publish",
            "--target",
            "review",
            "--input",
            str(EXAMPLE / "report.json"),
        )["handle"]
        for _ in range(30):
            if invoke("participant", "status", *args)["state"] == "done":
                break
            time.sleep(0.1)
        result = invoke("participant", "result", *args)
        assert result["handle"] == handle and result["result"] == {
            "status": "published",
            "digest": "a" * 64,
        }
        return str(handle)

    def retire(self) -> Row:
        self.operator("close")
        assert self.operator("drain")["phase"] == "drained"
        assert self.operator("retire")["retired"]
        assert self.operator("retire")["retired"]
        assert not any(
            (self.state / key).exists()
            for key in ("launch-receipts", "workspaces", "agents")
        )
        return dict(json.loads((self.state / "evidence.json").read_bytes()))


def integrated(example: Example, agent: str) -> None:
    """Combine a human and two real isolated facades using the attached-roster fixture."""
    import runpy

    from heming_host_mgr.service_enrollment import detach

    Run = runpy.run_path(str(Path(__file__).with_name("report_docker.py")))["Run"]
    cutoff = example.operator("status")["admission"]["cutoff"]
    a, b = (
        Run(example.root, mode, agent, None, service=example.state)
        for mode in ("shared", "per-agent")
    )
    try:
        (a.root / "fixture/drop-reply").touch()
        a.start()
        b.start()
        assert a.network != b.network
        assert a.call("writer", "request", "early") == 403
        for run in (a, b):
            run.window()
            assert run.call("reader", "request") == 403
            ack = run.call("writer", "request")
            assert isinstance(ack, dict) and ack["state"] == (
                "uncertain" if run is a else "pending"
            ), ack
        assert a.call("writer", "request")["result"]["status"] == "published"
        a.window(1)
        assert a.call("writer", "request", "held") == 403
        old = example.client.read_bytes()
        assert example.operator("replace", "--role", "report", "--generation", "2")[
            "ready"
        ]
        assert old == example.client.read_bytes()
        from heming.service_protocol import call, client_file

        try:
            call(client_file(example.client), "authorize")
        except OSError:
            pass
        else:
            raise AssertionError("stale client accepted")
        stale = b.call("writer", "status")
        assert stale == 403 or (
            stale["state"] == "uncertain" and "result" not in stale
        ), stale
        example.enroll()
        for run in (a, b):
            run.refresh()
            assert run.call("writer", "status")["result"]["status"] == "published"
        assert detach(a.pin)["revoked"]
        a.close()
        example.publish("between")
        b.window()
        assert b.call("writer", "request", "more")["state"] == "pending"
        assert b.call("writer", "status", "more")["result"]["status"] == "published"
        assert detach(b.pin)["revoked"]
        b.close()
        assert example.operator("status")["admission"]["cutoff"] == cutoff
        example.publish("after")
        cfg = client_file(example.client)
        call(
            cfg,
            "request",
            key="board",
            operation="report.read",
            target="board",
            input={},
        )
        for _ in range(50):
            reading = call(cfg, "result", key="board")
            if reading["state"] == "done":
                break
            time.sleep(0.1)
        assert len(reading["result"]["reports"]) == 6
    finally:
        a.close()
        b.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--agent")
    args = parser.parse_args()
    instance = Example(args.root, args.report, share=bool(args.agent))
    instance.launch()
    handle = instance.publish("manual")
    assert handle == instance.publish("manual")
    if args.agent:
        instance.audit_account(args.agent)
        integrated(instance, args.agent)
    result = instance.retire()
    assert len(result["jobs"]) == (7 if args.agent else 1) and handle in {
        job["handle"] for job in result["jobs"]
    }
    print(
        json.dumps(
            {
                "outcome": "ok",
                "registration": result["registration"],
                "roles": result["roles"],
                "accepted": len(result["jobs"]),
            }
        )
    )


if __name__ == "__main__":
    main()
