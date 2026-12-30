"""One serialized, restartable operator transaction log for each v2 registration."""

from __future__ import annotations

import fcntl
import json
import os
import re
import time
from pathlib import Path
from uuid import uuid4

from heming.accounts import worker_uids
from heming.host_resources import ResourceError
from heming.mgr.sockets import operator_acl
from heming.task_client import provision_clients

from . import containers as c
from . import resource_plans as resources
from .role_plan import ACCESS, RESOURCE_PATH, TASK_PATH, startup_order
from .support_inputs import Object, checked_path, digest, require
from .support_peers import RunNetwork

_PYTHON = "/opt/uv-tools/heming-run-mgr/bin/python"
_ACTIONS = {"create", "start", "replace", "stop", "kill", "inspect", "remove", "drain"}


def _private(path: Path) -> Object:
    stat = checked_path(path).stat()
    require(
        stat.st_uid == os.geteuid() and not stat.st_mode & 0o077 and stat.st_nlink == 1,
        "untrusted receipt or plan",
    )
    return c.read_object(path.read_bytes())


def _state(name: str, role: str, generation: int, plan: c.RolePlan) -> Object:
    return {
        "registration": name,
        "role": role,
        "generation": generation,
        "image": plan.image,
        "mounts": plan.model_dump(mode="json")["mounts"],
        "container_id": None,
        "started_at": None,
        "intent": None,
        "ready": False,
        "stopped": False,
        "websearch_proxy_handoff": False,
        "websearch_proxy_delivered": False,
        "attachment": "pending",
        "cleanup": {"host": plan.resource is None, "container": False, "grants": False},
    }


def _credential_root(reg: c.Registration) -> Path:
    return Path(reg.mounts[TASK_PATH][0]).parent


def _issue(reg: c.Registration, record: Object) -> None:
    if reg.participation:
        from .service_enrollment import project

        project(
            reg.participation,
            reg.task_runtime,
            record["registration"],
            reg.service_uid,
            record["roles"]["agent"]["generation"],
            Path(reg.mounts[TASK_PATH][0]),
        )
        return
    if not reg.task_runtime.services:
        return
    scope = {key: value["generation"] for key, value in record["roles"].items()}
    root = _credential_root(reg)
    for name, plan in reg.roles.items():
        require(
            plan.mounts[TASK_PATH][0] == str(root / name),
            "conflicting credential directory",
        )
    provision_clients(
        root,
        reg.task_runtime,
        record["registration"],
        scope,
        {name: "heming-" + name for name in scope},
        {name: plan.uid for name, plan in reg.roles.items()},
    )
    for role, plan in reg.roles.items():
        if plan.resource and role != "agent":
            output = root / role / "resource.json"
            c.save(
                output,
                {
                    "registration": record["registration"],
                    "role": role,
                    "generation": scope[role],
                    "socket": RESOURCE_PATH + "/host.sock",
                },
            )
            os.setxattr(output, ACCESS, operator_acl(6, {plan.uid: 4}))


def _credentials(reg: c.Registration) -> dict[str, str]:
    result: dict[str, str] = {}
    if not (reg.task_runtime.services or reg.participation):
        return result
    root = _credential_root(reg)
    for role, plan in reg.roles.items():
        folder = checked_path(root / role)
        require(
            folder == Path(plan.mounts[TASK_PATH][0])
            and folder.stat().st_uid == os.geteuid()
            and os.getxattr(folder, ACCESS) == operator_acl(7, {plan.uid: 5}),
            "changed role access",
        )
        for item in folder.iterdir():
            stat = checked_path(item).stat()
            require(
                item.is_file()
                and stat.st_uid == os.geteuid()
                and stat.st_nlink == 1
                and os.getxattr(item, ACCESS) == operator_acl(6, {plan.uid: 4}),
                "unsafe task credential",
            )
            result[role + "/" + item.name] = digest(item)
    return result


def _check_direct(reg: c.Registration, agent: str, role: str) -> None:
    service = next(s for s in reg.task_runtime.services if s.role == role)
    # Use a fixed program, a bound DNS name and a relative GET path. No worker
    # input or bearer credential enters this probe or the Docker command line.
    script = """import http.client, os, sys
for path in ('/etc/heming/tasks','/run/heming/private','/run/heming/resources'):
    if os.access(path,os.X_OK):
        raise SystemExit(1)
if sys.argv[2]:
    conn=http.client.HTTPConnection(sys.argv[1],int(sys.argv[2]),timeout=4)
    conn.request('GET',sys.argv[3])
    if conn.getresponse().status!=200:
        raise SystemExit(1)
"""
    for uid in worker_uids(
        {"worker_accounts": reg.worker_accounts, "worker_uid": reg.worker_uid}
    ):
        c.docker(
            "exec",
            "--user",
            str(uid),
            agent,
            "python3",
            "-I",
            "-c",
            script,
            "heming-" + role,
            str(service.public_port or ""),
            service.public_probe,
        )


def _role_owners(registration: str, role: str) -> list[str]:
    return c.docker(
        "ps",
        "--all",
        "--quiet",
        "--no-trunc",
        "--filter",
        "label=heming.registration=" + registration,
        "--filter",
        "label=heming.role=" + role,
    ).split()


def _candidates(intent: str) -> list[str]:
    return c.docker(
        "ps",
        "--all",
        "--quiet",
        "--no-trunc",
        "--filter",
        "label=heming.intent=" + intent,
    ).split()


def _image(plan: c.RolePlan) -> Object:
    (image,) = json.loads(c.docker("image", "inspect", plan.image))
    if plan.image.startswith("sha256:"):
        require(image["Id"] == plan.image, "image identity changed")
    else:
        require(plan.image in image.get("RepoDigests", []), "unverified image digest")
    require(not image["Config"].get("Volumes"), "unapproved image volume")
    return dict(image)


def _check_instance(reg: c.Registration, role: str, state: Object) -> Object:
    obj = c.verified(state, state["generation"])
    c.validate_container(
        obj, reg, state["registration"], state["generation"], role=role
    )
    cfg = obj["Config"]
    require(
        obj["Image"] == state["image_id"]
        and cfg["Labels"]["heming.intent"] == state["effect_id"]
        and state["entrypoint"] == [cfg.get("Entrypoint"), cfg.get("Cmd")],
        "unexpected image or entrypoint",
    )
    return obj


class _Operation:
    def __init__(
        self,
        path: Path,
        plan: Path,
        record: Object,
        spec: Object,
        generation: int,
        support: str | None,
    ) -> None:
        require(spec.get("version") == "v2", "v2 plan required")
        self.path = path
        self.reg = c.parse_contract(c.Registration, spec["config"])
        self.name = spec["registration"]
        require(
            isinstance(self.name, str)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", self.name),
            "invalid registration",
        )
        require(spec.get("receipt", str(path)) == str(path), "foreign receipt path")
        for role, role_plan in self.reg.roles.items():
            if role_plan.resource:
                require(
                    role_plan.resource["registration"] == self.name,
                    "foreign host registration",
                )
            if role != "agent":
                require(
                    Path(role_plan.mounts[TASK_PATH][0])
                    == plan.parent / "tasks" / "access" / role
                    and Path(role_plan.mounts["/var/lib/heming/task"][0])
                    == plan.parent / "tasks" / "state" / role,
                    "foreign task paths",
                )
        if self.reg.participation:
            require(
                self.reg.participation["run"] == self.name
                and Path(self.reg.mounts[TASK_PATH][0])
                == plan.parent / "tasks/access/agent",
                "foreign participation",
            )
        self.order = startup_order(self.reg.roles)
        network = RunNetwork(c.docker, spec)
        pinned = network.peers[0].container_id if len(network.peers) == 1 else None
        require(support is None or support == pinned, "unexpected support assertion")
        digest = c.fingerprint(spec)
        if record:
            require(
                record.get("version") == "v2"
                and record["registration"] == self.name
                and record["plan_digest"] == digest
                and record["plan"] == str(plan)
                and record["roles"].keys() == self.reg.roles.keys()
                and record["support_peers"] == spec["support_peers"]
                and record["network"] == self.reg.network,
                "foreign or stale lifecycle record",
            )
        else:
            require(generation == 1, "initial generation must be one")
            record.update(
                version="v2",
                registration=self.name,
                network=self.reg.network,
                plan=str(plan),
                plan_digest=digest,
                support=pinned,
                support_peers=spec["support_peers"],
                network_id=None,
                network_removed=False,
                admission="closed",
                worker_accounts=self.reg.worker_accounts,
                roles={
                    role: _state(self.name, role, 1, p)
                    for role, p in self.reg.roles.items()
                },
            )
        self.record = record
        self.closeout = spec.get("closeout")
        self.roles = record["roles"]
        self.network = RunNetwork(c.docker, record)

    def save(self) -> None:
        agent = self.roles["agent"]
        self.record.update(
            {k: agent[k] for k in ("generation", "container_id", "started_at")}
        )
        self.record["removed"] = all(r.get("removed") for r in self.roles.values())
        self.record["retired"] = bool(
            self.record["network_removed"]
            and all(all(r["cleanup"].values()) for r in self.roles.values())
        )
        c.save(self.path, self.record)

    def _intent(self, state: Object, action: str) -> None:
        require(
            state.get("intent") in (None, action),
            "resolve the previous lifecycle intent first",
        )
        state["intent"] = action
        self.save()

    def _revoke(self, state: Object, plan: c.RolePlan) -> None:
        if plan.resource and state.get("attachment") == "attached":
            resources.revoke_resource(plan.resource, state["generation"])
        state.update(attachment="revoked", ready=False)
        self.save()

    def _remove_container(self, state: Object) -> None:
        if state["cleanup"]["container"]:
            return
        # An unanswered rm is confirmed only by a successful complete inventory.
        ids = c.docker("ps", "--all", "--quiet", "--no-trunc").split()
        if state["container_id"] in ids:
            obj = _check_instance(self.reg, state["role"], state)
            require(not obj["State"]["Running"], "stop before removal")
            self.network.verify()
            c.docker("rm", state["container_id"])
            require(
                state["container_id"]
                not in c.docker("ps", "--all", "--quiet", "--no-trunc").split(),
                "unconfirmed removal",
            )
        state["removed"] = True
        state["cleanup"]["container"] = True
        self.save()
        self.network.verify()

    def _owners(self, role: str) -> list[str]:
        return _role_owners(self.name, role)

    def _replace(self, role: str, generation: int) -> None:
        old = self.roles[role]
        plan = self.reg.roles[role]
        if old.get("replace") and old["generation"] == generation:
            return
        require(not self.record.get("drained"), "registration is draining")
        if role == "agent" and self.closeout:
            controller = self.path.parent / "support" / "controller.json"
            if controller.exists():
                wave = _private(controller)
                require(
                    wave["held"]
                    and not wave["closed"]
                    and wave["target"]["container_id"] == old["container_id"]
                    and wave["generation"] == old["generation"],
                    "hold the wave before replacing its agent",
                )
        require(
            old["generation"] + 1 == generation
            and old["container_id"]
            and (not old.get("removed") or old["intent"] == "replace"),
            "stale replacement generation",
        )
        require(
            _credentials(self.reg) == self.record["credentials"],
            "changed credential store",
        )
        _image(plan)
        c.create_args(self.reg, self.name, generation, role=role)
        if not old["cleanup"]["container"]:
            # A vanished container can be replaced only after a successful inventory
            # proves there is no other owner for this generation.
            actual = self._owners(role)
            require(
                not actual or actual == [old["container_id"]], "conflicting role owner"
            )
            if actual:
                obj = _check_instance(self.reg, role, old)
                require(not obj["State"]["Running"], "stop before replacement")
        self._intent(old, "replace")
        self._revoke(old, plan)
        self._remove_container(old)
        self.record.setdefault("history", []).append(old.copy())
        self.roles[role] = {
            **_state(self.name, role, generation, plan),
            "replace": True,
        }
        self.record["admission"] = "held"
        self.save()

    def _create(self, role: str, state: Object) -> None:
        if state["container_id"] and not state.get("intent"):
            _check_instance(self.reg, role, state)
            self.network.verify()
            return
        plan = self.reg.roles[role]
        image = _image(plan)
        state.setdefault("effect_id", uuid4().hex)
        state["image_id"] = image["Id"]
        state["entrypoint"] = [
            image["Config"].get("Entrypoint"),
            image["Config"].get("Cmd"),
        ]
        self._intent(state, "create")
        if plan.resource:
            resources.prepare_resource(plan.resource)
        gen = state["generation"]
        args = c.create_args(self.reg, self.name, gen, role=role)
        args[-1:-1] = ["--label", "heming.intent=" + state["effect_id"]]
        if not self.record["network_id"]:
            self.network.connect()
            self.record["network_id"] = self.network.network_id
            self.save()
        self.network.verify()
        if self.record.get("issued") != {
            name: v["generation"] for name, v in self.roles.items()
        }:
            _issue(self.reg, self.record)
            self.record["credentials"] = _credentials(self.reg)
            self.record["issued"] = {
                name: v["generation"] for name, v in self.roles.items()
            }
            self.save()
        else:
            require(
                _credentials(self.reg) == self.record["credentials"],
                "changed credentials",
            )
        if role == "agent":
            state["websearch_proxy_handoff"] = c._attachment(self.reg, self.name, gen)
        ids = _candidates(state["effect_id"])
        require(
            len(ids) <= 1 and self._owners(role) == ids,
            "duplicate or foreign create effect",
        )
        state["container_id"] = ids[0] if ids else c.docker(*args)
        require(
            re.fullmatch("[0-9a-f]{64}", state["container_id"]),
            "invalid Docker response",
        )
        self.save()
        obj = _check_instance(self.reg, role, state)
        require(not obj["State"]["Running"], "unexpected running generation")
        state["intent"] = None
        self.save()

    def _start(self, role: str, state: Object) -> None:
        plan = self.reg.roles[role]
        require(
            _credentials(self.reg) == self.record["credentials"],
            "changed credential store",
        )
        c.create_args(self.reg, self.name, state["generation"], role=role)
        require(
            self._owners(role) == [state["container_id"]],
            "foreign or missing role owner",
        )
        for dep in plan.dependencies:
            obj = _check_instance(self.reg, dep, self.roles[dep])
            require(
                obj["State"]["Running"] and self.roles[dep]["attachment"] == "attached",
                "start dependencies first",
            )
        obj = _check_instance(self.reg, role, state)
        self.network.verify()
        envelope = c._websearch_input(state)
        require(not state["stopped"], "replace stopped generation")
        self._intent(state, "start")
        if not obj["State"]["Running"]:
            require(not state["started_at"], "replace stopped generation")
            c.docker("start", state["container_id"])
            obj = _check_instance(self.reg, role, state)
        require(obj["State"]["Running"], "unconfirmed start")
        self.network.verify()
        state["started_at"] = obj["State"]["StartedAt"]
        state["endpoint_id"] = obj["NetworkSettings"]["Networks"][self.reg.network][
            "EndpointID"
        ]
        self.save()
        if envelope is not None:
            c._deliver_websearch(state, envelope)
            state["websearch_proxy_delivered"] = True
            self.save()
        if plan.resource:
            c.verify_visible(self.reg, role, state["container_id"])
            resources.attach_resource(
                plan.resource, state["generation"], state["container_id"], plan.uid
            )
        state.update(attachment="attached", intent=None)
        self.save()

    def _stop(self, role: str, state: Object, action: str) -> None:
        obj = _check_instance(self.reg, role, state)
        self.network.verify()
        self._intent(state, action)
        self._revoke(state, self.reg.roles[role])
        if obj["State"]["Running"]:
            c.docker(action, state["container_id"])
        require(
            not _check_instance(self.reg, role, state)["State"]["Running"],
            "unconfirmed stop",
        )
        state.update(stopped=True, running=False, healthy=False, authorized=False)
        state["intent"] = None
        self.record["admission"] = "held"
        self.save()

    def _remove(self, role: str, state: Object) -> None:
        plan = self.reg.roles[role]
        if self.roles["agent"]["started_at"]:
            require(self.record.get("drained"), "drain required")
            if self.closeout:
                proof = _private(Path(self.closeout))
                require(
                    proof["registration_id"] == self.name
                    and proof["generation"] == self.roles["agent"]["generation"]
                    and proof["logical_stop"]["state"] == "stopped"
                    and proof["registration_retirement"]
                    and digest(checked_path(proof["result"]["closeout"]))
                    == proof["result"]["sha256"],
                    "unverified logical closeout",
                )
        require(
            all(
                not x.get("container_id") or x.get("removed")
                for k, x in self.roles.items()
                if role in self.reg.roles[k].dependencies
            ),
            "remove dependents first",
        )
        if not state.get("container_id") and not state.get("intent"):
            require(not self._owners(role), "unrecorded role")
            state["removed"] = True
            state["cleanup"]["container"] = True
            state["cleanup"]["host"] = True
        if not state.get("removed"):
            obj = (
                _check_instance(self.reg, role, state)
                if state.get("intent") != "remove"
                else None
            )
            require(obj is None or not obj["State"]["Running"], "stop before removal")
            self._intent(state, "remove")
            self._revoke(state, plan)
            self._remove_container(state)
        if TASK_PATH in plan.mounts:
            mount = Path(plan.mounts[TASK_PATH][0])
            role_directory_acl = operator_acl(7, {plan.uid: 5})
            require(
                os.getxattr(checked_path(mount), ACCESS) == role_directory_acl,
                "foreign grant directory",
            )
            for path in mount.iterdir():
                require(
                    path.is_file()
                    and not path.is_symlink()
                    and digest(path)
                    == self.record["credentials"].get(role + "/" + path.name),
                    "unverified credential file",
                )
                path.unlink()
        state["cleanup"]["grants"] = True
        if plan.resource and not state["cleanup"]["host"]:
            state["cleanup"]["host"] = resources.retire_resource(plan.resource)
        state["intent"] = None
        self.save()
        if self.record["removed"] and not self.record["network_removed"]:
            self.network.disconnect()
            self.record["network_removed"] = True
            self.save()

    def probe(self, *, drain: bool = False, deadline: float | None = None) -> None:
        """Observe routes using the actual consumer account inside the running agent."""
        if not self.record["network_id"] or self.record["network_removed"]:
            return
        self.network.verify()
        agent = self.roles["agent"]
        if not self.record.get("drained") and "credentials" in self.record:
            require(
                _credentials(self.reg) == self.record["credentials"],
                "changed credential store",
            )
        if agent.get("container_id") and not agent.get("removed"):
            _check_instance(self.reg, "agent", agent)
        for role in self.order:
            state = self.roles[role]
            plan = self.reg.roles[role]
            state.update(ready=False, running=False, healthy=False, authorized=False)
            if drain:
                state["drained"] = False
            if state.get("removed") or not state["container_id"]:
                continue
            obj = _check_instance(self.reg, role, state)
            running = obj["State"]["Running"]
            state["running"] = running
            if not running:
                continue
            state["healthy"] = (
                obj["State"].get("Health", {}).get("Status", "healthy") == "healthy"
            )
            state["authorized"] = state["attachment"] == "attached"
            try:
                if plan.resource:
                    c.verify_visible(self.reg, role, state["container_id"])
                    health = resources.verify_resource(
                        plan.resource, state["generation"]
                    )
                    client = c.read_object(
                        c.docker(
                            "exec",
                            "--user",
                            str(plan.uid),
                            state["container_id"],
                            _PYTHON if role == "agent" else "python",
                            "-I",
                            "-m",
                            "heming.host_resources",
                            self.name,
                            role,
                            str(state["generation"]),
                        )
                    )
                    require(
                        client.get("authorized") is True
                        and client["generation"] == state["generation"],
                        "host consumer unavailable",
                    )
                    state["resource"] = {
                        "authorized": health["authorized"],
                        "busy": client["busy"],
                    }
                    state["authorized"] &= health["authorized"] is True
                if (
                    role == "agent"
                    and self.reg.participation
                    and not drain
                    and not self.record.get("drained")
                ):
                    data = self.reg.participation
                    folder = Path(plan.mounts[TASK_PATH][0])
                    current = c.read_object((folder / "participant.json").read_bytes())[
                        "scope"
                    ]
                    operator = _private(
                        checked_path(data["state_dir"]) / "operator.json"
                    )
                    if current["generation"] != operator["scope"]["generation"]:
                        _issue(self.reg, self.record)
                        self.record["credentials"] = _credentials(self.reg)
                        self.save()
                    probe = c.read_object(
                        c.docker(
                            "exec",
                            "--user",
                            str(plan.uid),
                            state["container_id"],
                            _PYTHON,
                            "-I",
                            "-m",
                            "heming.task_client",
                            "probe",
                            TASK_PATH + "/participant.json",
                        )
                    )
                    require(probe.get("authorized") is True, "unavailable enrollment")
                    for uid in worker_uids(
                        {
                            "worker_accounts": self.reg.worker_accounts,
                            "worker_uid": self.reg.worker_uid,
                        }
                    ):
                        c.docker(
                            "exec",
                            "--user",
                            str(uid),
                            state["container_id"],
                            _PYTHON,
                            "-I",
                            "-c",
                            "import os,sys;sys.exit(int(os.access('/etc/heming/tasks/participant.json',os.R_OK) or os.access('/run/heming/participant/p.sock',os.W_OK)))",
                        )
                if role != "agent":
                    state["authorized"] = False
                    if (
                        agent["started_at"]
                        and not agent["stopped"]
                        and not agent.get("removed")
                    ):
                        if deadline is not None:
                            require(time.monotonic() < deadline, "drain deadline")
                        service = next(
                            s for s in self.reg.task_runtime.services if s.role == role
                        )
                        _check_direct(self.reg, agent["container_id"], role)
                        result = (
                            {"healthy": True, "authorized": True, "drained": True}
                            if not service.private_port
                            else c.read_object(
                                c.docker(
                                    "exec",
                                    "--user",
                                    str(self.reg.service_uid),
                                    agent["container_id"],
                                    _PYTHON,
                                    "-I",
                                    "-m",
                                    "heming.task_client",
                                    "drain" if drain else "probe",
                                    TASK_PATH + "/" + role + ".json",
                                )
                            )
                        )
                        state["healthy"] &= result["healthy"] is True
                        state["authorized"] = (
                            state["attachment"] == "attached"
                            and result["authorized"] is True
                            and state.get("resource", {}).get("authorized", True)
                        )
                        if drain:
                            state["drained"] = result["drained"] is True
            except (ResourceError, OSError, ValueError, KeyError):
                state["authorized"] = False
            state["ready"] = (
                state["healthy"]
                and state["authorized"]
                and all(self.roles[d]["ready"] for d in plan.dependencies)
            )
            if drain:
                self.save()
        if drain:
            require(
                all(
                    self.roles[role].get("drained") and self.roles[role]["authorized"]
                    for role in self.order
                    if role != "agent"
                ),
                "task drain incomplete",
            )
            if self.reg.participation:
                from .service_enrollment import detach

                self.record["detachment"] = {
                    "id": self.reg.participation["id"],
                    "revoked": False,
                }
                self.save()
                self.record["detachment"] = detach(self.reg.participation)
            self.record["drained"] = True
            self.record["admission"] = "closed"
        self.save()

    def run(
        self, action: str, generation: int, role: str | None, deadline: float | None
    ) -> Object:
        require(role is None or role in self.roles, "unselected role")
        require(
            role
            or len(self.roles) == 1
            or action in {"create", "start", "inspect", "drain"},
            "explicit role required",
        )
        if action == "inspect":
            if self.closeout:
                controller = self.path.parent / "support" / "controller.json"
                if controller.exists() and not self.record.get("drained"):
                    wave = _private(controller)
                    require(
                        wave["run_id"] == self.reg.run_id
                        and wave["scope"]["registration_id"] == self.name,
                        "foreign admission record",
                    )
                    self.record["admission"] = (
                        "closed"
                        if wave["closed"]
                        or not wave["opened"]
                        or wave["deadline"] <= time.time()
                        else "held"
                        if wave["held"]
                        or self.roles["agent"]["generation"] != wave["generation"]
                        else "active"
                    )
            require(
                self.roles[role or "agent"]["generation"] == generation,
                "stale generation",
            )
            self.probe()
            return self.record
        if action == "drain":
            require(
                role is None and generation == self.roles["agent"]["generation"],
                "drain registration scope",
            )
            require(
                not any(item["intent"] for item in self.roles.values()),
                "pending lifecycle intent",
            )
            self.record["admission"] = "draining"
            self.save()
            if not self.record.get("drained"):
                self.probe(drain=True, deadline=deadline or time.monotonic() + 60)
            return self.record
        if role is None and action in {"start", "create"}:
            require(
                all(s["generation"] == generation for s in self.roles.values()),
                "select a role when generations differ",
            )
        for selected in [role] if role else self.order:
            state = self.roles[selected]
            if action == "replace":
                self._replace(selected, generation)
                state = self.roles[selected]
            require(state["generation"] == generation, "stale generation")
            if action == "remove":
                self._remove(selected, state)
                continue
            require(
                not state.get("removed")
                and (not self.record.get("drained") or action in {"stop", "kill"}),
                "retired role",
            )
            if action in {"create", "replace"}:
                self._create(selected, state)
            elif action == "start":
                self._start(selected, state)
            else:
                self._stop(selected, state, action)
        if action == "start":
            self.probe()
        return self.record


def operate(
    action: str,
    path: Path,
    generation: int,
    *,
    plan: Path | None,
    support: str | None,
    role: str | None,
    deadline: float | None = None,
) -> Object:
    """Reconcile explicit role actions while holding the private receipt lock."""
    require(
        action in _ACTIONS and type(generation) is int and generation > 0,
        "invalid action or generation",
    )
    path = checked_path(path.absolute())
    lock = path.with_name("." + path.name + ".lock")
    fd = os.open(lock, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        record = _private(path) if path.exists() else {}
        require(record or (action == "create" and plan), "missing receipt")
        plan = plan.absolute() if plan else Path(record["plan"])
        operation = _Operation(path, plan, record, _private(plan), generation, support)
        return operation.run(action, generation, role, deadline)
    finally:
        os.close(fd)
