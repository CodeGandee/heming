"""Seal a roster-free task deployment in a protected operator directory."""

from __future__ import annotations

import fcntl
import json
import os
import socket
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from pydantic import Field

from heming.fleet.common import read_yaml
from heming.host_resources import ResourceLimit
from heming.plugins import (
    EP_TASKS,
    ExtensionRef,
    ServiceDeclaration,
    ServiceDefinition,
    managed_registry,
    service_declaration,
)
from heming.plugins.tasks import Name, _Contract
from heming.providers.task_grants import ServiceGrant, service_grant, service_receipt
from heming.service_protocol import ServicePolicy
from heming.task_client import _put

from . import containers as c
from .host_target import HostTarget, ResourcePlacement, TaskImage
from .resource_plans import bind_resources
from .role_plan import (
    CONTROL_PATH,
    ENTRY_PATH,
    RESOURCE_PATH,
    STATE_PATH,
    TASK_PATH,
    RolePlan,
    ServiceLayout,
    role_directory,
)
from .support_inputs import Object, checked_path, require
from .support_peers import RunNetwork


class ServiceTarget(_Contract):
    """Trusted operator selections for deploying an independent task."""

    instance: Name
    approved_extensions: list[ExtensionRef]
    images: dict[Name, TaskImage]
    uids: dict[Name, int]
    policy: ServicePolicy
    participant_dir: str | None = None
    human_uids: list[int] = Field(default_factory=list)
    grants: dict[Name, dict[Name, str]] = Field(default_factory=dict)
    support_peers: list[Object] = Field(default_factory=list)
    host_admin_socket: str | None = None
    host_resources: list[ResourceLimit] = Field(default_factory=list)
    resource_placements: dict[Name, ResourcePlacement] = Field(default_factory=dict)


class ServicePlan(_Contract):
    """Private service pins stored independently of all client plans."""

    version: Literal["service-v1"] = "service-v1"
    root: str
    target: ServiceTarget
    declaration: ServiceDeclaration
    layout: ServiceLayout
    providers: dict[str, dict[str, Object]]

    @property
    def name(self) -> str:
        return "svc-" + self.target.instance

    @property
    def entry(self) -> Path:
        """Return the participant directory without exposing any control files."""
        return Path(self.layout.roles[self.layout.admission].mounts[ENTRY_PATH][0])

    def summary(self) -> Object:
        return {
            "registration": self.name,
            "version": self.version,
            "revision": self.declaration.revision,
            "roles": sorted(self.layout.roles),
            "plan": c.fingerprint(self.model_dump(mode="json")),
        }


def _root(root: Path) -> None:
    checked_path(root)
    require(
        len(os.fsencode(root / "control" / "c.sock")) < 108
        and not any((d / ".git").exists() for d in (root, *root.parents)),
        "unsafe service root",
    )
    if root.exists():
        require(
            root.is_dir()
            and root.stat().st_uid == os.geteuid()
            and not root.stat().st_mode & 0o077,
            "unprotected service root",
        )


def plan_service(
    root: Path, definition: ServiceDefinition, target: ServiceTarget
) -> ServicePlan:
    """Verify all logical and physical inputs without contacting any daemon."""
    _root(root)
    require(
        len(target.instance) <= 60
        and target.instance == target.instance.lower()
        and "_" not in target.instance,
        "invalid instance",
    )
    entry = root / "entry"
    if target.participant_dir:
        entry = checked_path(target.participant_dir)
        require(
            not entry.is_relative_to(root)
            and not root.is_relative_to(entry)
            and not any((d / ".git").exists() for d in (entry, *entry.parents))
            and len(os.fsencode(entry / "p.sock")) < 108
            and (not entry.exists() or (root / "plan.json").exists()),
            "unsafe participant directory",
        )
    require(
        (not target.human_uids or target.participant_dir)
        and len(set(target.human_uids)) == len(target.human_uids)
        and all(
            0 < uid < 2**32 - 1
            and uid not in {20001, 20002, os.geteuid(), *target.uids.values()}
            for uid in target.human_uids
        ),
        "conflicting participant identity",
    )
    name = "svc-" + target.instance
    registry = managed_registry(target.approved_extensions)
    declared = service_declaration(registry.require_task(definition.kind), definition)
    contract = declared.contract
    require(
        contract.extensions == target.approved_extensions
        and any(
            e.group == EP_TASKS and e.name == definition.kind
            for e in contract.extensions
        ),
        "unapproved service extensions",
    )
    roles = {}
    require(
        {s.image_key for s in contract.services} == target.images.keys()
        and {s.role for s in contract.services} == target.uids.keys(),
        "service pin coverage",
    )
    require(
        {s.role: set(s.grants) for s in contract.services if s.grants}
        == {k: set(v) for k, v in target.grants.items()},
        "provider grant coverage",
    )
    resources = bind_resources(
        HostTarget(
            hostname=socket.gethostname(),
            host_admin_socket=target.host_admin_socket,
            host_resources=target.host_resources,
            resource_placements=target.resource_placements,
        ),
        name,
        contract.resources,
    )
    providers: dict[str, dict[str, Object]] = {}
    for spec in contract.services:
        role = spec.role
        image = target.images[spec.image_key]
        require(image.protocol == spec.protocol, "service protocol")
        mounts: Object = {
            STATE_PATH: [str(root / "stores" / role), False],
            TASK_PATH: [str(root / "config" / role), True],
        }
        if role == contract.admission:
            mounts.update(
                {
                    CONTROL_PATH: [str(root / "control"), False],
                    ENTRY_PATH: [str(entry), False],
                }
            )
        for key in spec.grants:
            path = checked_path(target.grants[role][key])
            require(not path.is_relative_to(root), "grant in deployment")
            grant = ServiceGrant.model_validate_json(
                service_grant(path, name, role, key, definition.providers[key])
            )
            providers.setdefault(role, {})[key] = service_receipt(
                path, grant, revoked=False
            )
        if role in resources:
            mounts[RESOURCE_PATH] = [resources[role]["directory"], True]
        roles[role] = RolePlan(
            uid=target.uids[role],
            dependencies=spec.dependencies,
            mounts=mounts,
            resource=resources.get(role),
            **image.model_dump(exclude={"protocol"}),
        )
    layout = ServiceLayout(
        network="heming-s-" + target.instance, roles=roles, admission=contract.admission
    )
    plan = ServicePlan(
        root=str(root),
        target=target,
        declaration=declared,
        layout=layout,
        providers=providers,
    )
    RunNetwork(
        c.docker,
        {
            "registration": name,
            "network": layout.network,
            "support_peers": target.support_peers,
            "roles": roles,
        },
    )
    if root.exists() and (root / "plan.json").exists():
        require(load(root) == plan, "conflicting service owner")
    return plan


@contextmanager
def locked(root: Path) -> Iterator[None]:
    """Serialize the operator receipt independently from service admission."""
    _root(root)
    root.mkdir(mode=0o700, exist_ok=True)
    with checked_path(root / "operator.lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def load(root: Path) -> ServicePlan:
    """Verify sealed root ownership before using stored paths."""
    _root(root)
    path = checked_path(root / "plan.json")
    require(
        path.stat().st_uid == os.geteuid()
        and not path.stat().st_mode & 0o077
        and path.stat().st_nlink == 1,
        "unsafe plan",
    )
    plan = ServicePlan.model_validate_json(path.read_bytes())
    require(plan.root == str(root), "relocated service")
    return plan


def stage(root: Path, definition: Path, target: Path, *, dry: bool) -> Object:
    """Materialize a plan idempotently after completing offline validation."""
    plan = plan_service(
        root,
        ServiceDefinition.model_validate(read_yaml(definition)),
        ServiceTarget.model_validate(read_yaml(target)),
    )
    if dry:
        return plan.summary()
    with locked(root):
        if (root / "plan.json").exists():
            require(load(root) == plan, "changed service")
        else:
            require(
                set(root.iterdir()) == {root / "operator.lock"}, "occupied directory"
            )
            c.save(root / "plan.json", plan.model_dump(mode="json"))
        if (root / "receipt.json").exists():
            old = json.loads((root / "receipt.json").read_bytes())
            require(
                old["plan"] == plan.summary()["plan"] and not old.get("retiring"),
                "retired or changed service",
            )
        for role, layout in plan.layout.roles.items():
            for dest, (source, ro) in layout.mounts.items():
                if dest != RESOURCE_PATH:
                    if dest == ENTRY_PATH:
                        from heming.mgr.sockets import operator_acl

                        from .role_plan import ACCESS
                        from .support_access import SERVICE_UID

                        acl = operator_acl(
                            7,
                            {
                                layout.uid: 7,
                                SERVICE_UID: 5,
                                **dict.fromkeys(plan.target.human_uids, 1),
                            },
                        )
                        if not Path(source).exists():
                            Path(source).mkdir(mode=0o700)
                            os.setxattr(source, ACCESS, acl)
                        require(
                            checked_path(source).is_dir()
                            and Path(source).stat().st_uid == os.geteuid()
                            and os.getxattr(source, ACCESS) == acl,
                            "participant ACL mismatch",
                        )
                    else:
                        role_directory(
                            Path(source), layout.uid, 5 if ro else 7, create=True
                        )
            for name, pin in plan.providers.get(role, {}).items():
                source = Path(plan.target.grants[role][name])
                data = service_grant(source, plan.name, role, name, pin["kind"])
                from heming.providers.session import sha

                require(sha(data) == pin["sha256"], "provider changed")
                path = root / "config" / role / f"provider-{name}.json"
                if path.exists():
                    require(
                        checked_path(path).read_bytes() == data, "changed credential"
                    )
                else:
                    _put(path, data, layout.uid)
        return plan.summary()


def withdraw_providers(plan: ServicePlan, root: Path) -> None:
    """Require matching support attestations before withdrawing protected exports."""
    for role, grants in plan.providers.items():
        for name, pin in grants.items():
            proof = checked_path(root / "revocations" / role / f"{name}.json")
            require(
                proof.stat().st_uid == os.geteuid()
                and not proof.stat().st_mode & 0o022
                and json.loads(proof.read_bytes()) == {**pin, "state": "revoked"},
                "revocation pending",
            )
            checked_path(root / "config" / role / f"provider-{name}.json").unlink(
                missing_ok=True
            )
