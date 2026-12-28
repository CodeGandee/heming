"""Qualify a single worker using its public model, harness, and real services."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import subprocess
import time
from pathlib import Path
from uuid import uuid4

from heming.lifecycle import Session
from heming.support import OPERATOR, Agent

from .deployment import save
from .qualification import _Trial
from .support_access import native_path, worker_launch
from .support_gateway import managed_prefix
from .support_guidance import verify_task
from .support_inputs import Object, document, require
from .support_notices import _inbox
from .support_services import _checked, _invoke, _remaining
from .support_workers import _native_binding


def _report_command(route: Object) -> str:
    if route["channel"] == "cccc":
        require(route["operator"] == OPERATOR, "wrong chat recipient")
        argv = [
            "heming-run-mgr",
            "chat",
            "send",
            "--to",
            OPERATOR,
            "--text",
        ]
    else:
        channel = {"filesystem": "offline", "stalwart": "online"}[route["channel"]]
        argv = [
            "houmao-mgr",
            "--print-json",
            "agents",
            "self",
            "email",
            "send",
            "--channel",
            channel,
            "--expected-binding-id",
            route["binding_id"],
            "--to",
            route["operator"],
            "--subject",
            "Qualification result",
            "--body-content",
        ]
    return shlex.join(argv) + ' "$report"'


class _Journey:
    def __init__(
        self, trial: _Trial, agent: Agent, session: Session, host: Object
    ) -> None:
        self.t, self.dep, self.agent = trial, trial.dep, agent
        self.session, self.host = session, host
        self.aid = agent.agent_id
        routes = [
            r
            for r in (host.get("operator_binding") or {}).get("routes", [])
            if r["worker"] == self.aid
        ]
        expected = {
            (route.channel, route.namespace)
            for route in self.dep.request.operator_routes
            if route.agent_id == self.aid
        }
        require(
            {(r["channel"], r["namespace"]) for r in routes} == expected
            and len(routes) == len(expected),
            "missing or foreign operator route",
        )
        self.route = min(routes, key=lambda r: r["channel"] != "cccc", default=None)
        if self.route:
            require(
                self.route["generation"] == session.generation, "stale operator route"
            )
        self.scope = {
            "agent_id": self.aid,
            "generation": session.generation,
            "run_id": trial.report.scope.run_id,
        }
        nonce = trial.folder / "assignment.json"
        if not nonce.exists():
            save(nonce, {"nonce": uuid4().hex, "session": session.model_dump()})
        intent = document(nonce)
        require(
            intent["session"] == session.model_dump()
            and re.fullmatch("[a-f0-9]{32}", intent["nonce"]),
            "stale assignment",
        )
        self.key = "qual-" + intent["nonce"]
        self.scratch = "scratch/" + self.key
        self.label = f"[TEST {trial.report.attempt_id}] {self.key}"
        self.prefix = worker_launch(
            trial.report.scope.container_id, member=self.aid, probe=True, stdin=True
        )
        self.prefix[-1:] = [
            "--cwd",
            agent.worker_dir,
            "--env",
            "HOUMAO_GLOBAL_REGISTRY_DIR=" + native_path(self.dep, self.aid, "registry"),
            "--env",
            "HEMING_MGR_CONFIG=" + agent.worker_dir + "/.heming/heming-run-mgr.yaml",
            "--",
        ]
        self.cli = [
            "houmao-mgr",
            "--print-json",
            "agents",
            "single",
            "--agent-id",
            session.native_id,
        ]

    def _exec(
        self, *argv: str, payload: bytes | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        self.t.check()
        return _invoke([*self.prefix, *argv], self.t.deadline, payload=payload)

    def _read(self, *argv: str) -> bytes:
        result = self._exec(*argv)
        require(result.returncode == 0, "worker observation")
        return result.stdout

    def _artifact(self, name: str) -> Object:
        raw = self._read("head", "-c", "1048576", self.scratch + "/" + name + ".json")
        require(len(raw) < 1048576, "oversized worker receipt")
        row = json.loads(raw)
        require(isinstance(row, dict), "invalid worker receipt")
        return dict(row)

    def idle(self) -> bool:
        home = _checked(self._exec(*self.cli, "home"), "worker home")
        state = _checked(self._exec(*self.cli, "state"), "worker state")
        require(
            _native_binding(home, state, self.session.native_id)
            == (self.session.generation, self.session.native_session_id)
            and state["identity"]["agent_name"] == self.aid,
            "stale session",
        )
        return bool(
            state["availability"] == "available"
            and state["turn"]["phase"] in ("idle", "ready")
            and not state["turn"]["active_turn_id"]
        )

    def _prompt(self) -> str:
        control = self.dep.run / "worker-control" / (self.aid + ".json")
        lines = [
            "set -eu",
            f"d={self.scratch}",
            f"control={shlex.quote(str(control))}",
            f"expires={int(self.t.report.expires)}",
            "setup_open() {",
            '  test "$(date +%s)" -lt "$expires" &&',
            """  grep -Eq '"desired"[[:space:]]*:[[:space:]]*"prepared"' "$control" """,
            "}",
            "mkdir -p scratch",
            'mkdir "$d"',
            "phase=python-env",
            """trap 'if [ "$?" -ne 0 ]; then echo "ERROR $phase" > "$d/result"; fi' EXIT""",
            "setup_open",
            'heming-run-mgr agent python-env --json > "$d/python.json"',
            "phase=task",
            "heming-run-mgr agent task",
            "heming-run-mgr agent how",
            f'report="{self.label} task retrieved"',
        ]
        if self.route:
            lines += ["phase=report", "setup_open", _report_command(self.route)]
        lines.append('echo "$report" > "$d/result"')
        return (
            f"## Setup {self.label}\n\n"
            f"- Run this one assignment in your worker directory before Unix time {int(self.t.report.expires)} only. Stop if kickoff has begun.\n"
            "- Use heming-agent-harness->start() with the commands below. Run this block once in Bash. Stop on any error.\n"
            "- No extra messages or retries. Return to idle immediately without waiting for a reply.\n"
            "\n```bash\n" + "\n".join(lines) + "\n```\n"
        )

    def _turn(self) -> str:
        intent = self.t.folder / "prompt.json"
        if not intent.exists():
            require(self.idle(), "representative busy")
            seconds = max(1, int(_remaining(self.t.deadline)))
            prompt = self._prompt().encode()
            save(
                intent,
                {"sha256": hashlib.sha256(prompt).hexdigest(), "sent": time.time()},
            )
            result = self._exec(
                *self.cli,
                "control",
                "prompt",
                "--turn-timeout-seconds",
                str(seconds),
                payload=prompt,
            )
            if not result.returncode:
                ack = json.loads(result.stdout)
                require(ack.get("operation_id"), "missing prompt acceptance")
                save(
                    self.t.folder / "accepted.json",
                    {
                        "operation_id": ack["operation_id"],
                        "turn_id": ack.get("turn_id"),
                    },
                )
        while True:
            self.t.check()
            data = self._exec("head", "-c", "512", self.scratch + "/result")
            if data.returncode == 0 and data.stdout.strip() and self.idle():
                return data.stdout.decode().strip()
            time.sleep(min(1.0, _remaining(self.t.deadline)))

    def _discovery(self) -> None:
        python = self._artifact("python")
        task = json.loads(self._read("heming-run-mgr", "agent", "task", "--json"))
        require(
            all(
                row.get(k) == v for row in (python, task) for k, v in self.scope.items()
            )
            and python["houmao_agent_id"] == self.session.native_id
            and python["available"] is True
            and python["python_argv"]
            and task["revision"] == self.dep.request.revision
            and task["epoch"] == 0
            and task["topic"] == "task"
            and verify_task(self.dep, self.aid, Path(self.agent.worker_dir), task)
            and all(
                task[k] == self.host["guidance"][k]
                for k in (
                    "task_revision",
                    "binding_digest",
                    "assignment_revision",
                    "catalog_version",
                )
            ),
            "foreign discovery",
        )
        self.t.stage(
            "scratch result",
            "python-env",
            "task",
            task_revision=task["task_revision"],
            guidance_revision=task["guidance_revision"],
            description_catalog=task["description_catalog"],
            environment=python["environment"],
        )

    def _receipt(self, report: str) -> None:
        route = self.route
        if not route:
            return
        while True:
            self.t.check()
            messages = _inbox(self.dep, self.t.deadline, [route])
            matches = [m for m in messages if m["text"].strip() == report]
            if matches:
                (message,) = matches
                require(
                    message["by"] == self.aid
                    and message["to"] == [OPERATOR]
                    and all(message[k] == route[k] for k in ("channel", "namespace")),
                    "wrong operator receipt",
                )
                self.t.stage(
                    "handoff",
                    route["channel"],
                    message_id=message["id"],
                    recipient=OPERATOR,
                )
                return
            time.sleep(min(1.0, _remaining(self.t.deadline)))

    def perform(self) -> None:
        self.t.stage("representative session")
        self.t.stage("model assignment or missing result")
        report = self._turn()
        if report.startswith("ERROR "):
            stage = report.removeprefix("ERROR ")
            if stage in {"python-env", "task", "report"}:
                self.t.stage("worker command " + stage)
        require(report.startswith(self.label + " "), "foreign assignment")
        self.t.stage(
            "authenticated discovery", "model", session=self.session.model_dump()
        )
        self._discovery()
        require(report == self.label + " task retrieved", "missing task receipt")
        self.t.stage("operator receipt", "scratch", result=report)
        self._receipt(report)

    def _web(self, *args: str) -> Object:
        launch = document(self.dep.run / "launch-receipts" / (self.aid + ".json"))
        require(
            all(launch[k] == v for k, v in self.session.model_dump().items()),
            "stale search identity",
        )
        data = _checked(
            self._exec(
                *managed_prefix(launch), "heming-run-mgr", "websearch", *args, "--json"
            ),
            "websearch",
        )
        return dict(data)

    def authorize_search(self) -> None:
        info = self._web("capabilities", "--generic")
        require(
            info["available"] and {"search", "fetch"} <= info["operations"].keys(),
            "generic provider unavailable",
        )

    def search(self) -> None:
        self.t.stage("authorized search and fetch")
        if "websearch" in self.t.report.coverage:
            return
        save(self.t.folder / "search-intent.json", {"time": time.time()})
        hit = self._web("search", "Python packaging guide", "--count", "1")
        url = hit["results"][0]["url"]
        require(
            url.startswith(("https://", "http://"))
            and hit["operation"] == "search"
            and all(hit[k] == v for k, v in self.scope.items()),
            "wrong search result",
        )
        fetch = self._web("fetch", url, "--provider", hit["provider"])
        require(
            fetch["operation"] == "fetch"
            and fetch["provider"] == hit["provider"]
            and all(fetch[k] == v for k, v in self.scope.items())
            and fetch["data"]["url"] == url
            and fetch["data"]["content"].strip()
            and hit["request_id"] != fetch["request_id"],
            "wrong fetch result",
        )
        self.t.stage(
            "handoff",
            "websearch",
            provider=hit["provider"],
            request_ids=[hit["request_id"], fetch["request_id"]],
        )
