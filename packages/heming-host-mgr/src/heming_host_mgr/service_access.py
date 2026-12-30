"""Provision credentials outside participant stores and worker mounts."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import tempfile
from pathlib import Path

from heming.service_protocol import Enrollment, call
from heming.task_client import _put

from . import containers as c
from .role_lifecycle import _private
from .service_plan import ServicePlan
from .support_inputs import Object, checked_path, require


def provision(plan: ServicePlan, role: str, generation: int) -> None:
    """Pin server identity and generation-specific control grants."""
    root = Path(plan.root)
    spec = plan.layout.roles[role]
    folder = root / "config" / role
    scope = {
        "registration": plan.name,
        "revision": plan.declaration.revision,
        "role": role,
        "generation": generation,
    }
    cfg = {
        "scope": scope,
        "declaration": plan.declaration.model_dump(mode="json"),
        "policy": plan.target.policy.model_dump(),
        "operator": os.geteuid(),
        "resource": bool(spec.resource),
    }
    if role == plan.layout.admission:
        path = root / "operator.json"
        operator = _private(path) if path.exists() else {}
        if operator.get("scope") != scope:
            with tempfile.TemporaryDirectory(dir=root) as directory:
                subprocess.run(
                    [
                        "openssl",
                        "req",
                        "-x509",
                        "-newkey",
                        "rsa:2048",
                        "-nodes",
                        "-days",
                        "365",
                        "-subj",
                        "/CN=heming-service",
                        "-addext",
                        "subjectAltName=DNS:heming-service",
                        "-keyout",
                        directory + "/key",
                        "-out",
                        directory + "/cert",
                    ],
                    timeout=30,
                    check=True,
                    stderr=subprocess.DEVNULL,
                )
                cert = Path(directory, "cert").read_bytes()
                _put(folder / "server.crt", cert, spec.uid)
                _put(
                    folder / "server.key", Path(directory, "key").read_bytes(), spec.uid
                )
            operator = {
                "scope": scope,
                "token": secrets.token_hex(32),
                "ca": cert.decode(),
                "socket": str(root / "control" / "c.sock"),
            }
            c.save(path, operator)
        cfg["token"] = operator["token"]
    _put(folder / "deployment.json", json.dumps(cfg).encode(), spec.uid)


def control(root: Path, action: str, **payload: object) -> Object:
    """Use only the separate local operator capability."""
    return call(_private(root / "operator.json"), action, **payload)


def enroll(plan: ServicePlan, grant: Enrollment, *, rotate: bool = False) -> Object:
    """Reconcile lost replies under the stored identity before issuing a client."""
    root = Path(plan.root)
    require(
        grant.kind != "human" or grant.uid in {os.geteuid(), *plan.target.human_uids},
        "unapproved participant account",
    )
    folder = root / "clients"
    folder.mkdir(exist_ok=True, mode=0o700)
    path = checked_path(folder / (grant.id + ".json"))
    operator = _private(root / "operator.json")
    before = _private(path) if path.exists() else {}
    if before:
        old = Enrollment.model_validate(before["grant"])
        require(
            old.model_dump(exclude={"generation"})
            == grant.model_dump(exclude={"generation"})
            and (
                old.generation == grant.generation
                or rotate
                and old.generation + 1 == grant.generation
            ),
            "conflicting enrollment",
        )
    scope = {
        **operator["scope"],
        "participant": grant.id,
        "consumer_generation": grant.generation,
    }
    if before.get("scope") != scope:
        before = {
            "scope": scope,
            "ca": operator["ca"],
            "token": secrets.token_hex(32),
            "socket": str(plan.entry / "p.sock"),
            "grant": grant.model_dump(),
        }
        c.save(path, before)
    control(root, "enroll", grant=before["grant"], token=before["token"], rotate=rotate)
    return before
