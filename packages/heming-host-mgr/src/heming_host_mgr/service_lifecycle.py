"""Recoverable host lifecycle for independent task roles."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import containers as c
from . import resource_plans as resources
from .role_lifecycle import _candidates, _image, _private, _role_owners
from .role_plan import STATE_PATH, startup_order
from .service_access import control, provision
from .service_plan import ServicePlan, load, locked, withdraw_providers
from .support_inputs import Object, checked_path, digest, require
from .support_peers import RunNetwork


class Deployment:
    """Verify Docker objects against one sealed service plan and recorded intent."""

    def __init__(self, plan: ServicePlan):
        self.plan = plan
        self.root = Path(plan.root)
        self.path = self.root / "receipt.json"
        self.layout = plan.layout
        self.order = startup_order(self.layout.roles, service=True)
        self.doc = (
            _private(self.path)
            if self.path.exists()
            else {
                **plan.summary(),
                "network": self.layout.network,
                "support_peers": plan.target.support_peers,
                "roles": {
                    name: {
                        "registration": plan.name,
                        "role": name,
                        "generation": 1,
                        "intent": uuid4().hex,
                    }
                    for name in self.order
                },
            }
        )
        require(self.doc["plan"] == plan.summary()["plan"], "service receipt mismatch")
        self.network = RunNetwork(c.docker, self.doc)

    def save(self) -> None:
        c.save(self.path, self.doc)

    def _verify(self, name: str) -> Object:
        state = self.doc["roles"][name]
        obj = c.verified(state, state["generation"])
        c.validate_container(
            obj, self.layout, self.plan.name, state["generation"], role=name
        )
        require(
            obj["Config"]["Labels"]["heming.intent"] == state["intent"]
            and obj["Image"] == state["image_id"]
            and [obj["Config"].get("Entrypoint"), obj["Config"].get("Cmd")]
            == state["entrypoint"]
            and _role_owners(self.plan.name, name) == [state["container_id"]],
            "foreign service owner",
        )
        return obj

    def _config(self, name: str) -> dict[str, str]:
        folder = self.root / "config" / name
        return {entry.name: digest(entry) for entry in folder.iterdir()}

    def _start(self, name: str) -> None:
        role = self.layout.roles[name]
        state = self.doc["roles"][name]
        gen = state["generation"]
        if role.resource:
            resources.prepare_resource(role.resource)
        info = checked_path(role.mounts[STATE_PATH][0]).stat()
        current = [info.st_dev, info.st_ino]
        require(state.setdefault("store", current) == current, "service state changed")
        if "files" not in state:
            provision(self.plan, name, gen)
            state["files"] = self._config(name)
            self.save()
        require(state["files"] == self._config(name), "changed service configuration")
        if not state.get("container_id"):
            args = c.create_args(self.layout, self.plan.name, gen, role=name)
            candidates = _candidates(state["intent"])
            require(
                _role_owners(self.plan.name, name) == candidates,
                "foreign service container",
            )
            if not candidates:
                args[-1:-1] = ["--label", "heming.intent=" + state["intent"]]
                candidates = [c.docker(*args)]
            require(len(candidates) == 1, "ambiguous service container")
            state["container_id"] = candidates[0]
            self._verify(name)
            self.save()
        obj = self._verify(name)
        self.network.verify()
        if not obj["State"]["Running"]:
            require(not state.get("started_at"), "replace stopped role")
            c.docker("start", state["container_id"])
            obj = self._verify(name)
        require(obj["State"]["Running"], "service failed")
        state["started_at"] = obj["State"]["StartedAt"]
        state["endpoint_id"] = obj["NetworkSettings"]["Networks"][self.layout.network][
            "EndpointID"
        ]
        self.network.verify()
        if role.resource:
            resources.attach_resource(
                role.resource, gen, state["container_id"], role.uid
            )
        state["attached"] = True
        self.save()

    def start(self) -> Object:
        require(not self.doc.get("retiring"), "retired service")
        for name, spec in self.layout.roles.items():
            image = _image(spec)
            state = self.doc["roles"][name]
            entrypoint = [image["Config"].get("Entrypoint"), image["Config"].get("Cmd")]
            require(
                state.setdefault("image_id", image["Id"]) == image["Id"]
                and state.setdefault("entrypoint", entrypoint) == entrypoint,
                "changed service image",
            )
        self.save()
        if not self.doc.get("network_id"):
            self.network.connect()
            self.doc["network_id"] = self.network.network_id
            self.save()
        for name in self.order:
            self._start(name)
        return self.inspect()

    def inspect(self) -> Object:
        record = self.doc
        result: Object = {
            **self.plan.summary(),
            "roles": {},
            "ready": False,
            "retiring": record.get("retiring", False),
            "retired": record.get("retired", False),
        }
        if record.get("retired"):
            return result
        if record.get("network_id") and not record.get("retiring"):
            self.network.verify()
        for name in self.order:
            role = self.layout.roles[name]
            state = record["roles"][name]
            view: Object = {
                "generation": state["generation"],
                "healthy": False,
                "authorized": False,
                "busy": None,
                "pending": not state.get("attached"),
                "removed": state.get("removed", False),
            }
            result["roles"][name] = view
            if not state.get("container_id") or view["removed"]:
                continue
            obj = self._verify(name)
            view["healthy"] = bool(
                obj["State"]["Running"]
                and obj["State"].get("Health", {}).get("Status", "healthy") == "healthy"
            )
            if not view["healthy"] or not state.get("attached") or result["retiring"]:
                continue
            require(state["files"] == self._config(name), "service credentials changed")
            args = [
                "exec",
                "--user",
                str(role.uid),
                state["container_id"],
                "python",
                "-I",
                "-m",
            ]
            try:
                if role.resource:
                    resources.verify_resource(role.resource, state["generation"])
                    probe = c.read_object(
                        c.docker(
                            *args,
                            "heming.host_resources",
                            self.plan.name,
                            name,
                            str(state["generation"]),
                        )
                    )
                    require(
                        probe["authorized"]
                        and probe["generation"] == state["generation"],
                        "resource unavailable",
                    )
                    view["busy"] = probe["busy"]
                if name in self.plan.providers:
                    probe = c.read_object(
                        c.docker(*args, "heming.service_protocol", "probe")
                    )
                    require(probe.get("authorized") is True, "unverified provider")
                if name == self.layout.admission:
                    result["admission"] = control(self.root, "status")
                    require(result["admission"]["ready"], "admission unavailable")
                view["authorized"] = True
            except (OSError, ValueError, resources.ResourceError):
                view["pending"] = True
        result["ready"] = all(x["authorized"] for x in result["roles"].values())
        return result

    def _remove(self, name: str) -> None:
        role = self.layout.roles[name]
        state = self.doc["roles"][name]
        if state.get("removed"):
            return
        state["removing"] = True
        self.save()
        if state.get("attached") and role.resource:
            resources.revoke_resource(role.resource, state["generation"])
        state["attached"] = False
        if state.get("container_id") and state["container_id"] in _candidates(
            state["intent"]
        ):
            obj = self._verify(name)
            if obj["State"]["Running"]:
                c.docker("stop", state["container_id"])
            self._verify(name)
            c.docker("rm", state["container_id"])
        require(
            not _candidates(state["intent"]) and not _role_owners(self.plan.name, name),
            "unverified role removal",
        )
        state["removed"] = True
        self.save()

    def replace(self, role: str, generation: int) -> Object:
        require(not self.doc.get("retiring"), "retiring")
        state = self.doc["roles"][role]
        if generation != state["generation"]:
            require(
                generation == state["generation"] + 1 and state.get("store"),
                "invalid generation",
            )
            self._remove(role)
            self.doc["roles"][role] = {
                "role": role,
                "registration": self.plan.name,
                "generation": generation,
                "intent": uuid4().hex,
                "store": state["store"],
            }
            self.save()
        return self.start()

    def retire(self) -> Object:
        if self.doc.get("retired"):
            return self.inspect()
        if not self.doc.get("retiring"):
            require(
                control(self.root, "status")["phase"] == "drained", "drain required"
            )
            jobs = []
            after = ""
            while True:
                item = control(self.root, "export", after=after)
                if item.get("end"):
                    break
                jobs.append(item)
                after = item["handle"]
            c.save(
                self.root / "evidence.json",
                {
                    **self.plan.summary(),
                    "jobs": jobs,
                    "retain_until": time.time()
                    + self.plan.target.policy.retain_seconds,
                },
            )
            self.doc.update(retiring=True, evidence=digest(self.root / "evidence.json"))
            self.save()
        require(
            digest(self.root / "evidence.json") == self.doc["evidence"],
            "missing evidence",
        )
        if not self.doc.get("revoked"):
            control(self.root, "retire")
            self.doc["revoked"] = True
            self.save()
        for name in reversed(self.order):
            self._remove(name)
        self.network.disconnect()
        withdraw_providers(self.plan, self.root)
        for role in self.layout.roles.values():
            if role.resource:
                require(
                    resources.retire_resource(role.resource), "resource cleanup pending"
                )
        self.doc["retired"] = True
        self.save()
        return self.inspect()


def operate(root: Path, action: str, **params: Any) -> Object:
    """Reconcile an operator action with the durable service receipt."""
    with locked(root):
        controller = Deployment(load(root))
        if action == "status":
            return controller.inspect()
        if action == "retire":
            return controller.retire()
        if action in {"start", "replace"}:
            result = (
                controller.start()
                if action == "start"
                else controller.replace(**params)
            )
            for _ in range(50):
                if result["ready"]:
                    break
                time.sleep(0.1)
                result = controller.inspect()
            return result
        if action in {"open", "resume"}:
            require(controller.inspect()["ready"], "service unready")
        if action == "drain":
            end = time.monotonic() + controller.plan.target.policy.drain_seconds
            while (result := control(root, "drain"))[
                "pending"
            ] and time.monotonic() < end:
                time.sleep(0.1)
            return result
        return control(root, action, **params)
