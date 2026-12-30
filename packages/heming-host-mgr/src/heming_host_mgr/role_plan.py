"""Project an approved task declaration into private, versioned role plans."""

from __future__ import annotations

import os
import re
from graphlib import TopologicalSorter
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Self

if TYPE_CHECKING:
    from .deployment import Deployment

from pydantic import BaseModel, ConfigDict, Field, model_validator

from heming.mgr.sockets import operator_acl
from heming.plugins.tasks import TaskRuntimeSpec

from .host_target import HostTarget, Image, ResourcePlacement
from .support_inputs import Object, Selection, checked_path, digest, document, require

type Role = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,54}$")]
type Bind = tuple[str, bool] | list[Any]
TASK_PATH = "/etc/heming/tasks"
STATE_PATH = "/var/lib/heming/task"
RESOURCE_PATH = "/run/heming/resources"
ACCESS = "system.posix_acl_access"


class RolePlan(BaseModel):
    """Immutable operator projection of one image, identity and mount set."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    image: Image
    uid: int = Field(gt=0)
    mounts: dict[str, Bind]
    dependencies: list[Role] = Field(default_factory=list)
    cpus: int = Field(default=4, ge=1, le=4096)
    memory_mb: int = Field(default=8192, ge=64, le=1 << 24)
    pids: int = Field(default=4096, ge=8, le=1 << 20)
    state_identity: list[int] | None = None
    account_files: dict[str, str] = Field(default_factory=dict)
    resource: Object | None = None

    @model_validator(mode="after")
    def validate_mounts(self) -> Self:
        """Disallow mount syntax injection and unapproved control paths."""
        for destination, pair in self.mounts.items():
            require(
                len(pair) == 2 and type(pair[0]) is str and type(pair[1]) is bool,
                "invalid bind",
            )
            for text in (pair[0], destination):
                path = Path(text)
                require(
                    path.is_absolute()
                    and str(path) == text
                    and len(path.parts) > 2
                    and ".." not in path.parts
                    and re.fullmatch(r"[a-zA-Z0-9/._+-]+", text)
                    and path.parts[1] not in {"dev", "proc", "sys", "root", "boot"}
                    and path.name
                    not in {"admin.sock", "docker.sock", "containerd.sock"}
                    and not path.is_relative_to("/var/run")
                    and not path.is_relative_to("/var/lib/docker"),
                    "unsafe mount path",
                )
            if destination.startswith("/etc/"):
                require(
                    destination in {"/etc/passwd", "/etc/group", TASK_PATH} and pair[1],
                    "unsafe account mount",
                )
        return self


def startup_order(roles: dict[str, RolePlan], *, service: bool = False) -> list[str]:
    """Return the dependency order, rejecting unknown roles and cycles."""
    if service:
        require(
            bool(roles) and "agent" not in roles, "service requires only task roles"
        )
    else:
        require("agent" in roles, "missing agent")
    for role, plan in roles.items():
        require(
            len(set(plan.dependencies)) == len(plan.dependencies)
            and set(plan.dependencies) <= roles.keys() - {"agent", role},
            "invalid dependencies",
        )
    return list(
        TopologicalSorter(
            {r: p.dependencies for r, p in sorted(roles.items())}
        ).static_order()
    )


ENTRY_PATH = "/run/heming/participant"
CONTROL_PATH = "/run/heming/service-control"


class ServiceLayout(BaseModel):
    """Only independently deployed service roles, with dedicated private mounts."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    network: str = Field(pattern=r"^heming-s-[a-z0-9.-]+$")
    roles: dict[Role, RolePlan]
    admission: Role

    @model_validator(mode="after")
    def verify(self) -> Self:
        startup_order(self.roles, service=True)
        require(self.admission in self.roles, "missing admission role")
        reserved = {os.geteuid(), 20001, 20002}
        paths: list[Path] = []
        for role, plan in self.roles.items():
            require(
                role not in {"support", "host", "admin"} and plan.uid not in reserved,
                "conflicting service account",
            )
            reserved.add(plan.uid)
            expected = {STATE_PATH: False, TASK_PATH: True}
            if role == self.admission:
                expected.update({ENTRY_PATH: False, CONTROL_PATH: False})
            if plan.resource:
                require(
                    plan.resource["role"] == role
                    and not plan.resource.get("placement", {}).get("device_ids"),
                    "invalid resource binding",
                )
                expected[RESOURCE_PATH] = True
            require(
                {k: v[1] for k, v in plan.mounts.items()} == expected,
                "service mount mismatch",
            )
            for value, _ in plan.mounts.values():
                path = checked_path(value)
                require(
                    not any(
                        path.is_relative_to(other) or other.is_relative_to(path)
                        for other in paths
                    ),
                    "shared service mount",
                )
                paths.append(path)
        return self


def check_roles(
    roles: dict[str, RolePlan], task: TaskRuntimeSpec, worker_uid: int, accounts: Object
) -> None:
    """Reject inconsistent task declarations and shared private host paths."""
    from heming.accounts import worker_uids

    services = {s.role: s for s in task.services}
    worker_uids({"worker_uid": worker_uid, "worker_accounts": accounts})
    require(
        roles.keys() == services.keys() | {"agent"}
        and set(roles["agent"].dependencies) == services.keys(),
        "inconsistent role map",
    )
    startup_order(roles)
    overlays = {"/etc/passwd", "/etc/group"}
    expected_overlays = overlays if accounts["mode"] == "per-agent" else set()
    require(
        roles["agent"].account_files.keys()
        == overlays.intersection(roles["agent"].mounts)
        == expected_overlays,
        "account inventory mismatch",
    )
    reserved = {
        worker_uid,
        os.geteuid(),
        *[v["uid"] for v in accounts.get("members", {}).values()],
    }
    private: list[tuple[str, str, Path]] = []
    for name, plan in roles.items():
        require(plan.uid not in reserved, "conflicting role account")
        reserved.add(plan.uid)
        if name != "agent":
            require(
                set(plan.dependencies) == set(services[name].dependencies)
                and set(plan.mounts)
                == {TASK_PATH, STATE_PATH}
                | ({RESOURCE_PATH} if plan.resource else set())
                and not plan.mounts[STATE_PATH][1]
                and plan.state_identity is not None
                and len(plan.state_identity) == 2,
                "invalid task mounts or dependencies",
            )
        if services:
            require(
                TASK_PATH in plan.mounts and plan.mounts[TASK_PATH][1],
                "missing task client",
            )
        needs = [r for r in task.resources if r.role == name]
        raw = (plan.resource or {}).get("placement")
        placement = ResourcePlacement.model_validate(raw) if raw else None
        if placement:
            require(
                any(r.kind == placement.kind and r.sizing != "fixed" for r in needs),
                "unexpected placement",
            )
            ids = placement.device_ids
            require(
                not ids
                or (
                    name == "agent" and len(set(ids)) == len(ids) == placement.quantity
                ),
                "invalid worker devices",
            )
        expected = set()
        for need in needs:
            width = need.quantity
            if need.sizing != "fixed":
                if placement is None and need.sizing == "optional-placement":
                    continue
                if (
                    not placement
                    or placement.kind != need.kind
                    or placement.quantity < width
                ):
                    raise ValueError("missing resource placement")
                width = placement.quantity
            expected.add((need.kind, need.purpose, width))
        require(
            bool(plan.resource) == bool(expected), "missing or unexpected host demand"
        )
        if plan.resource:
            require(
                len(plan.resource["limits"]) == len(expected)
                and {
                    (r["kind"], r["purpose"], r["quantity"])
                    for r in plan.resource["limits"]
                    if r["role"] == name
                }
                == expected,
                "logical role limit mismatch",
            )
            require(
                plan.resource["role"] == name
                and tuple(plan.mounts[RESOURCE_PATH])
                == (plan.resource["directory"], True),
                "invalid host attachment",
            )
        else:
            require(RESOURCE_PATH not in plan.mounts, "unexpected host attachment")
        for dest, (source, _) in plan.mounts.items():
            path = Path(source)
            for other, previous, existing in private:
                if (
                    name != other
                    or name != "agent"
                    or dest in {RESOURCE_PATH, TASK_PATH, ENTRY_PATH}
                    or previous in {RESOURCE_PATH, TASK_PATH, ENTRY_PATH}
                ):
                    require(
                        not path.is_relative_to(existing)
                        and not existing.is_relative_to(path),
                        "overlapping private roles",
                    )
            private.append((name, dest, path))


def resolve_roles(
    target: HostTarget,
    cfg: Object,
    services: Object,
    credentials: dict[str, Path],
    raw: Object,
    routes: dict[str, str] | None = None,
) -> Object:
    """Validate logical authorization and image choices without contacting services."""
    task = TaskRuntimeSpec.model_validate(cfg["task_runtime"])
    require(
        bool(task.external) == bool(target.participation),
        "missing or unexpected external service",
    )
    participation: Object = {}
    if target.participation and task.external:
        from .service_enrollment import pin

        participation["participation"] = pin(
            target.participation,
            task,
            cfg["registration"],
            cfg["task_revision"],
            [a["agent_id"] for a in raw["agents"]],
        )
    needs = {s.image_key: s.protocol for s in task.services}
    for service in task.services:
        require(
            re.fullmatch(r"[a-z][a-z0-9-]{0,54}", service.role)
            and service.role != "agent",
            "invalid task role",
        )
        require(
            service.image_key in target.task_images
            and target.task_images[service.image_key].protocol == service.protocol,
            "incompatible task image",
        )
    require(
        all(target.worker_clients.get(k) == v for k, v in task.clients.items()),
        "missing worker client",
    )
    require(needs.keys() <= target.task_images.keys(), "missing task image")
    grants = {
        op.name: op.targets for op in task.operations if op.access != "administrator"
    }
    require(
        grants == target.operation_grants,
        "operation grants differ from operator approval",
    )
    selected = {s.role: set(s.grants) for s in task.services if s.grants}
    supplied = {role: set(refs) for role, refs in target.task_provider_grants.items()}
    require(selected == supplied, "task provider grants differ from operator approval")
    descriptors: Object = {}
    for role, refs in target.task_provider_grants.items():
        for provider_name, source in refs.items():
            service_key = (routes or {}).get(provider_name, provider_name)
            require(service_key in services, "unknown task provider")
            path = checked_path(source)
            require(path not in credentials.values(), "reused task provider grant")
            ref = f"task-{len(descriptors)}-{len(credentials)}.json"
            require(ref not in credentials, "task grant collision")
            credentials[ref] = path
            descriptors.setdefault(role, {})[provider_name] = {
                "ref": ref,
                "route": service_key,
            }
    if descriptors:
        raw.setdefault("extensions", {})["task_providers"] = descriptors
    for limit in target.host_resources:
        if delegation := limit.delegation:
            from .support_access import WORKER_UID

            users = target.worker_accounts.members
            selected = participation.get("participation", {})
            require(
                limit.role == "agent"
                and delegation.owner == selected.get("registration")
                and delegation.participation == selected.get("id")
                and delegation.expires <= selected["expires"]
                and all(
                    member in selected["members"]
                    and actual == (users[member].uid if users else WORKER_UID)
                    for member, actual in delegation.worker_uids.items()
                ),
                "unauthorized resource delegation",
            )
    resources: Object = {}
    if task.resources:
        from .resource_plans import bind_resources

        resources = bind_resources(target, cfg["registration"], task.resources)
    return {
        "plan_version": "v2",
        "task_runtime": task.model_dump(mode="json"),
        "task_revision": cfg["task_revision"],
        "resource_bindings": resources,
        **participation,
    }


def check_provider_grants(selection: Selection) -> None:
    """Check actual grant envelopes after preview and before publication."""
    from .containers import read_object

    for role, refs in selection.request.extensions.get("task_providers", {}).items():
        for service, ref in refs.items():
            path = selection.credentials[ref["ref"]]
            stat = checked_path(path).stat()
            require(
                stat.st_nlink == 1
                and stat.st_uid == os.geteuid()
                and not stat.st_mode & 0o077,
                "unsafe task provider grant",
            )
            grant = read_object(path.read_bytes())
            require(
                set(grant) == {"registration", "role", "service", "token"}
                and grant["registration"] == selection.request.registration_id
                and grant["role"] == role
                and grant["service"] == service
                and isinstance(grant["token"], str)
                and grant["token"],
                "wrong task provider grant",
            )


def role_directory(path: Path, uid: int, mode: int, *, create: bool) -> None:
    """Provision a dedicated ACL on a host-owned role directory or verify it in place."""
    checked_path(path)
    if create and not path.exists():
        path.mkdir(mode=0o700, parents=True)
        os.setxattr(path, ACCESS, operator_acl(7, {uid: mode}))
    require(
        path.is_dir()
        and path.stat().st_uid == os.geteuid()
        and os.getxattr(path, ACCESS) == operator_acl(7, {uid: mode}),
        "changed role state ownership",
    )


def project_roles(
    root: Path,
    runtime: Object,
    mounts: Object,
    accounts: Object,
    uid: int,
    *,
    create: bool,
) -> Object:
    """Pin original task stores, mounts and consumer identities before Docker starts."""
    task = TaskRuntimeSpec.model_validate(runtime["task_runtime"])
    require(runtime["plan_version"] == "v2", "unsupported role plan version")
    services = {s.role: s for s in task.services}
    roles: Object = {
        "agent": {
            "image": runtime["worker_image"],
            "uid": uid,
            "mounts": mounts,
            "dependencies": sorted(services),
        }
    }
    roles["agent"]["account_files"] = {
        key: digest(checked_path(mounts[key][0]))
        for key in ("/etc/passwd", "/etc/group")
        if key in mounts
    }
    if "/run/heming" in mounts:
        info = checked_path(mounts["/run/heming"][0]).stat()
        roles["agent"]["state_identity"] = [info.st_dev, info.st_ino]
    reserved = {os.geteuid(), *[v["uid"] for v in accounts.get("members", {}).values()]}
    task_uid = 20003
    for name, spec in sorted(services.items()):
        while task_uid in reserved:
            task_uid += 1
        settings = runtime["task_images"][spec.image_key]
        state = root / "tasks" / "state" / name
        role_directory(state, task_uid, 7, create=create)
        info = state.stat()
        roles[name] = {
            "uid": task_uid,
            "mounts": {STATE_PATH: [str(state), False]},
            "dependencies": list(spec.dependencies),
            "state_identity": [info.st_dev, info.st_ino],
            **{k: settings[k] for k in ("image", "memory_mb", "cpus", "pids")},
        }
        task_uid += 1
    for name, plan in roles.items():
        if task.external:
            plan["mounts"][ENTRY_PATH] = [
                str(checked_path(runtime["participation"]["entry"])),
                True,
            ]
        if services or task.external:
            path = root / "tasks" / "access" / name
            role_directory(path, plan["uid"], 5, create=create)
            plan["mounts"][TASK_PATH] = [str(path), True]
        if binding := runtime.get("resource_bindings", {}).get(name):
            plan["resource"] = binding
            plan["mounts"][RESOURCE_PATH] = [binding["directory"], True]
    return roles


def project_provider_grants(
    dep: Deployment, roles: dict[str, RolePlan], *, create: bool
) -> None:
    """Transfer a support-manager export only into its protected role mount."""
    from .containers import read_object, save

    for role, refs in dep.request.extensions.get("task_providers", {}).items():
        plan = roles[role]
        for name, ref in refs.items():
            (part,) = [p for p in dep.partitions() if ref["route"] in p.service_names]
            src = checked_path(
                part.registration / "env-mgr" / "task-grants" / role / f"{name}.json"
            )
            require(
                not src.stat().st_mode & 0o077
                and src.stat().st_nlink == 1
                and digest(src)
                == document(checked_path(part.registration / "registration.json"))[
                    "credentials"
                ][ref["ref"]],
                "missing task grant",
            )
            data = read_object(src.read_bytes())
            require(
                data["registration"] == dep.request.registration_id
                and data["role"] == role
                and data["service"] == name,
                "wrong task consumer",
            )
            dest = checked_path(
                Path(plan.mounts[TASK_PATH][0]) / f"provider-{name}.json"
            )
            if create and not dest.exists():
                save(dest, data)
                os.setxattr(dest, ACCESS, operator_acl(6, {plan.uid: 4}))
            require(
                dest.stat().st_uid == os.geteuid()
                and dest.stat().st_nlink == 1
                and read_object(dest.read_bytes()) == data
                and os.getxattr(dest, ACCESS) == operator_acl(6, {plan.uid: 4}),
                "task provider grant drift",
            )
