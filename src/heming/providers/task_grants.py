"""Publish existing provider credentials to designated task consumers only."""

from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from heming.plugins.tasks import Name

from .session import Session, private_write, require, sha


class ServiceGrant(BaseModel):
    """Provider-issued credential scoped to one independent service role."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    registration: Name
    role: Name
    service: Name
    kind: Name
    endpoint: str = Field(min_length=1)
    token: str = Field(min_length=1, repr=False)


def service_grant(
    path: Path, registration: str, role: str, service: str, kind: str
) -> bytes:
    """Read a protected export and verify the exact owner before projection."""
    info = path.stat()
    if (
        path.resolve() != path
        or not path.is_file()
        or info.st_mode & 0o077
        or info.st_nlink != 1
    ):
        raise ValueError("unprotected grant")
    data = path.read_bytes()
    grant = ServiceGrant.model_validate_json(data)
    if (grant.registration, grant.role, grant.service, grant.kind) != (
        registration,
        role,
        service,
        kind,
    ):
        raise ValueError("wrong grant owner")
    return data


def service_receipt(
    path: Path, grant: ServiceGrant, *, revoked: bool
) -> dict[str, str]:
    """Return an operator attestation for a provider-issued or revoked credential."""
    data = service_grant(
        path, grant.registration, grant.role, grant.service, grant.kind
    )
    return {
        "registration": grant.registration,
        "role": grant.role,
        "service": grant.service,
        "kind": grant.kind,
        "sha256": sha(data),
        "state": "revoked" if revoked else "verified",
    }


def reconcile_task_grants(session: Session) -> None:
    """Validate and export or withdraw only this registration's task grants.

    Parameters
    ----------
    session
        Scoped provider session with the selected installation's protected inputs.
    """
    if session.receipt.scope != "run":
        return
    selected = session.request.extensions.get("task_providers", {})
    if not selected:
        return
    root = session.paths.state / "task-grants"
    require(not root.is_symlink(), "task_grant_path")
    if session.command != "retire":
        require(
            not (session.paths.state / "retired.json").exists(), "retired_registration"
        )
    for role, services in selected.items():
        require(
            re.fullmatch("[a-z][a-z0-9-]{0,47}", role)
            and role not in {"agent", "host", "admin", "support"},
            "task_grant_role",
        )
        for name, ref in services.items():
            require(
                ref["route"] in session.request.services
                and re.fullmatch("[A-Za-z0-9_.-]+", name),
                "task_grant_service",
            )
            if ref["route"] not in session.services:
                continue
            path = root / role / f"{name}.json"
            require(path.resolve() == path and not path.is_symlink(), "task_grant_path")
            if session.command == "retire":
                path.unlink(missing_ok=True)
                continue
            require(
                re.fullmatch(r"task-[0-9]+-[0-9]+[.]json", ref["ref"]), "task_grant_ref"
            )
            raw = session.protected(ref["ref"]).read_bytes()
            grant = json.loads(raw)
            require(
                sha(raw)
                == json.loads((session.paths.data / "registration.json").read_bytes())[
                    "credentials"
                ][ref["ref"]]
                and set(grant) == {"registration", "role", "service", "token"}
                and grant["registration"]
                == session.paths.registration_id
                == session.request.registration_id
                and grant["role"] == role
                and grant["service"] == name
                and isinstance(grant["token"], str)
                and grant["token"],
                "task_grant_scope",
            )
            if session.command in {"prepare", "activate", "apply", "export"}:
                root.mkdir(mode=0o700, exist_ok=True)
                path.parent.mkdir(mode=0o700, exist_ok=True)
                if not path.exists():
                    private_write(path, raw)
            if session.command not in {"doctor", "plan"}:
                require(
                    path.stat().st_nlink == 1
                    and not path.stat().st_mode & 0o077
                    and path.read_bytes() == raw,
                    "task_grant_changed",
                )
