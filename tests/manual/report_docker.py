"""Exercise released agent and task wheels with disposable CPU-only Docker roles.

The fixture supplies an attached roster and control window instead of launching
models. Worker traffic uses real Linux credentials, sockets, TLS and databases.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from heming_task_report.plugin import ReportTask

from heming.mgr.sockets import operator_acl
from heming.plugins import TaskBindingContext, TaskMember, TaskRuntimeSpec
from heming.task_client import provision_clients

PYTHON = "/opt/uv-tools/heming-run-mgr/bin/python"
START = r"""
import json,time,threading
from pathlib import Path
from heming.mgr.config import ServeConfig
from heming.mgr.server import HemingMgrService

cfg=ServeConfig.from_mapping(json.loads(Path('/fixture/config').read_bytes()))
svc=HemingMgrService(Path('/tmp/run'),cfg)
if Path('/etc/heming/tasks/participant.json').exists():
    from heming.task_client import observe
    assert observe(Path('/etc/heming/tasks/participant.json'))['authorized']
if Path('/fixture/drop-reply').exists():
    import heming.service_protocol as protocol
    send = protocol.call
    def interrupt(client, action, **payload):
        reply = send(client, action, **payload)
        if action == 'request':
            protocol.call = send
            raise ConnectionError('fixture dropped the reply after acceptance')
        return reply
    protocol.call = interrupt
cutoff=time.time()+300
svc.store.put_documents({('guidance','active'):{
    'phase':'attached','members':{k:{'generation':'session'} for k in cfg.agent_tokens},
    'control':{'desired':'active','epoch':2,'deadline_utc':cutoff}}},'fixture')
svc.guidance.supervision=lambda:{'healthy':True,'authoring':True,'cutoff':cutoff,'generation':1}
svc.guidance._verified=True
svc.start()
threading.Event().wait()
"""
WORKER = r"""
from pathlib import Path
from heming.mgr.client import HemingMgrClient,HemingMgrError
import json,sys,http.client,os
member,action,key,target=sys.argv[1:]
assert not os.access("/etc/heming/tasks/participant.json",os.R_OK)
assert not os.access("/run/heming/participant/p.sock",os.W_OK)
assert not os.access('/etc/heming/tasks/report.json',os.R_OK)
assert not os.access('/private/admin.sock',os.W_OK)
token=Path('/fixtures/'+member).read_text()
client=HemingMgrClient('/agents/agent.sock',token=token,max_retries=0)
if action in ('read','post'):
    conn=http.client.HTTPConnection('heming-report',8080,timeout=5)
    conn.request('GET','/v1/reports') if action=='read' else conn.request('POST','/v1/task',b'{}')
    r=conn.getresponse()
    print(len(json.loads(r.read())['reports']) if action=='read' else r.status)
else:
    body={'request_key':key}
    if action=='request':
        body.update(name='report.publish',target=target,input={'title':'test','digest':'a'*64})
    try:
        result=client.request('GET' if action=='list' else 'POST','/v1/operations/'+action,body=None if action=='list' else body)[1]
        print(json.dumps(result))
    except HemingMgrError as e:
        print(e.status_code)
"""


def _docker(*args: str) -> str:
    result = subprocess.run(
        ["docker", *args], check=False, capture_output=True, text=True, timeout=40
    )
    if result.returncode:
        raise RuntimeError(result.stderr[-800:])
    return result.stdout.strip()


def _acl(path: Path, grants: dict[int, int]) -> None:
    os.setxattr(
        path, "system.posix_acl_access", operator_acl(7 if path.is_dir() else 6, grants)
    )


class Run:
    """Own only the resources of a new disposable registration."""

    def __init__(
        self,
        root: Path,
        mode: str,
        agent: str,
        report: str | None,
        *,
        service: Path | None = None,
    ) -> None:
        self.service = service
        self.pin: dict[str, Any] = {}
        self.end = time.time() + 600
        self.name = "hm-test-" + secrets.token_hex(6)
        self.root = root / self.name
        self.root.mkdir(mode=0o700)
        self.ids: dict[str, str] = {}
        self.network = ""
        self.agent = agent
        self.report = report
        self.uids = (
            {"writer": 41021, "reader": 41022}
            if mode == "per-agent"
            else {"writer": 20002, "reader": 20002}
        )
        self.runtime = TaskRuntimeSpec()
        if report or service:
            self.runtime = ReportTask().declare_runtime(
                TaskBindingContext(
                    registration=self.name,
                    task={
                        "spec": {"mode": "competitive"},
                        "external": {"reference": "live"},
                    }
                    if service
                    else {"spec": {"mode": "cooperative"}},
                    policy={},
                    services={},
                    members={
                        key: TaskMember(
                            team="review",
                            role="synthesizer" if key == "writer" else "skeptic",
                            class_id="reviewer",
                        )
                        for key in self.uids
                    },
                )
            )
        for sub, access in [
            ("state", {20003: 7}),
            ("private", {20001: 7}),
            ("agents", {20001: 7, **dict.fromkeys(self.uids.values(), 5)}),
            ("fixtures", dict.fromkeys(self.uids.values(), 5)),
            ("fixture", {20001: 5}),
        ]:
            (self.root / sub).mkdir()
            _acl(self.root / sub, access)
        tokens = {member: secrets.token_hex(32) for member in self.uids}
        for member, uid in self.uids.items():
            file = self.root / "fixtures" / member
            file.write_text(tokens[member])
            _acl(file, {uid: 4})
        members = (
            {k: {"uid": u} for k, u in self.uids.items()} if mode == "per-agent" else {}
        )
        host = {
            "registration": self.name,
            "generation": 1,
            "operator_uid": os.getuid(),
            "worker_uid": 20002,
            "worker_accounts": {"mode": mode, "members": members},
            "task_runtime": self.runtime.model_dump(mode="json"),
            "task_revision": "fixture",
            "task_clients": {"report": "/etc/heming/tasks/report.json"}
            if report
            else {},
        }
        if service:
            from heming_host_mgr.host_target import ServiceSelection
            from heming_host_mgr.service_enrollment import pin
            from heming_host_mgr.service_plan import load

            plan = load(service)
            options = ServiceSelection(
                reference="live",
                state_dir=str(service),
                registration=plan.name,
                plan_digest=plan.summary()["plan"],
                expires=self.end,
            )
            self.pin = pin(
                options, self.runtime, self.name, "fixture", sorted(self.uids)
            )
            host.update(
                service_client="/etc/heming/tasks/participant.json",
                service_registration=plan.name,
                service_participation=self.pin["id"],
            )
            (self.root / "client").mkdir(mode=0o700)
            _acl(self.root / "client", {20001: 5})
            self.refresh()
        cfg = self.root / "fixture/config"
        cfg.write_text(
            json.dumps(
                {
                    "agent_tokens": tokens,
                    "run_id": self.name,
                    "host_binding": host,
                    "agent_socket_path": "/agents/agent.sock",
                    "admin_socket_path": "/private/admin.sock",
                }
            )
        )
        _acl(cfg, {20001: 4})

    def refresh(self) -> None:
        """Reattach to the same service under its current generation."""
        from heming_host_mgr.service_enrollment import project

        project(self.pin, self.runtime, self.name, 20001, 1, self.root / "client")

    def window(self, epoch: int = 0) -> None:
        """Fixture equivalent of the verified host supervisor's current wave."""
        from heming_host_mgr.service_enrollment import window

        state = {
            "scope": {"registration_id": self.name},
            "prompts": self.uids,
            "generation": 1,
            "epoch": epoch,
            "job_id": "wave",
            "deadline": self.end,
            "held": bool(epoch % 2),
            "opened": True,
            "closed": False,
        }
        dispatch = {"accepted": 2, "requested": 2, "deadline": self.end, "pending": {}}
        watch = {
            "registration": self.name,
            "generation": 1,
            "healthy": True,
            "armed": True,
            "authoring": True,
            "cohort": "wave",
            "cutoff": self.end,
        }
        window(self.pin, 1, state, dispatch, watch)

    def _launch(self, role: str, uid: int, *args: str) -> None:
        self.ids[role] = _docker(
            "run",
            "-d",
            "--network",
            self.network,
            "--network-alias",
            "heming-" + role,
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user",
            f"{uid}:{uid}",
            "--tmpfs",
            "/tmp:mode=1777",
            "--pids-limit",
            "128",
            "--memory",
            "512m",
            "--cpus",
            "1",
            *args,
        )

    def start_report(self, generation: int) -> None:
        """Create the selected report generation against its original store."""
        assert self.report
        provision_clients(
            self.root / "access",
            self.runtime,
            self.name,
            {"agent": 1, "report": generation},
            {"report": "heming-report"},
            {"agent": 20001, "report": 20003},
        )
        self._launch(
            "report",
            20003,
            "-v",
            f"{self.root}/access/report:/etc/heming/tasks:ro",
            "-v",
            f"{self.root}/state:/var/lib/heming/task",
            self.report,
        )

    def start(self) -> None:
        """Attach the selected roles to a new private network."""
        self.network = _docker("network", "create", "--internal", self.name)
        mounts = []
        if self.service:
            mounts.extend(
                [
                    "-v",
                    f"{self.root}/client:/etc/heming/tasks:ro",
                    "-v",
                    f"{self.pin['entry']}:/run/heming/participant:ro",
                ]
            )
        if self.report:
            self.start_report(1)
            mounts.extend(["-v", f"{self.root}/access/agent:/etc/heming/tasks:ro"])
        for path in ("agents", "private", "fixtures", "fixture"):
            mounts.extend(
                [
                    "-v",
                    f"{self.root}/{path}:/{path}"
                    + (":ro" if path.startswith("fixture") else ""),
                ]
            )
        self._launch(
            "agent",
            20001,
            *mounts,
            "--entrypoint",
            PYTHON,
            self.agent,
            "-I",
            "-c",
            START,
        )
        for _ in range(100):
            if (self.root / "agents/agent.sock").exists():
                return
            time.sleep(0.1)
        raise RuntimeError("manager did not bind")

    def call(self, member: str, action: str, key: str = "one") -> Any:
        """Run a real worker request with the selected effective UID."""
        uid = self.uids[member]
        return json.loads(
            _docker(
                "exec",
                "--user",
                f"{uid}:{uid}",
                self.ids["agent"],
                PYTHON,
                "-I",
                "-c",
                WORKER,
                member,
                action,
                key,
                "review" if self.service else "organization",
            )
        )

    def remove(self, role: str) -> None:
        """Remove one container by the ID returned by its creation."""
        _docker("rm", "-f", self.ids[role])
        del self.ids[role]

    def close(self) -> None:
        """Drop verified resources for this registration only."""
        for role in list(self.ids):
            self.remove(role)
        if self.network:
            _docker("network", "rm", self.network)
            self.network = ""


def main() -> None:
    """Test both Linux account layouts and print a redacted evidence record."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent", required=True)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()
    agent, report = [
        _docker("image", "inspect", "--format", "{{.Id}}", tag)
        for tag in (args.agent, args.report)
    ]
    for mode in ("shared", "per-agent"):
        with tempfile.TemporaryDirectory() as temp:
            general = Run(Path(temp), mode, agent, None)
            demo = Run(Path(temp), mode, agent, report)
            try:
                general.start()
                demo.start()
                assert general.call("reader", "list") == {"operations": {}}
                assert demo.call("reader", "read") == 0
                assert demo.call("reader", "post") in (403, 404, 405, 501)
                assert demo.call("reader", "request") == 403
                assert demo.call("writer", "request")["result"]["status"] == "published"
                assert demo.call("reader", "status") == 404
                demo.remove("report")
                demo.start_report(2)
                assert general.call("reader", "list") == {"operations": {}}
                assert demo.call("writer", "request")["result"]["status"] == "published"
                assert demo.call("reader", "read") == 1
                general.close()
                assert demo.call("reader", "read") == 1
                print(
                    json.dumps(
                        {
                            "mode": mode,
                            "agent": agent,
                            "report": report,
                            "task_generation": 2,
                            "direct_write": "denied",
                            "published": 1,
                            "other_run_retired": True,
                        }
                    )
                )
            except Exception:
                for run in (general, demo):
                    for cid in run.ids.values():
                        print(_docker("logs", "--tail", "6", cid))
                raise
            finally:
                general.close()
                demo.close()


if __name__ == "__main__":
    main()
