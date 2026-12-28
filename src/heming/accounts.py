"""Protected Linux account selections shared by host, PID 1 and the manager."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from heming.python_env import Identifier

# Keep system users, image principals and the unprivileged relay reserved.
type Principal = Annotated[int, Field(gt=20002, lt=65534)]


class Identity(BaseModel):
    """Operator-selected Unix identity for an expanded member."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)
    name: str = Field(pattern="^[a-z][a-z0-9_-]{0,30}$")
    uid: Principal
    gid: Principal
    groups: list[Principal] = Field(default_factory=list)


class WorkerAccounts(BaseModel):
    """Account mode and the complete mapping from logical members to identities."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)
    mode: Literal["shared", "per-agent"] = "shared"
    members: dict[Identifier, Identity] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _distinct(self) -> Self:
        values = self.members.values()
        if (self.mode == "per-agent") != bool(values):
            raise ValueError("per-agent requires an explicit membership map")
        if any(
            len({getattr(v, field) for v in values}) != len(values)
            for field in ("uid", "gid", "name")
        ):
            raise ValueError("duplicate worker identity")
        reserved = {v.gid for v in values}
        for v in values:
            if v.name in {
                "root",
                "nobody",
                "heming-service",
                "heming-worker",
            } or v.name.startswith("heming-g"):
                raise ValueError("reserved account name")
            if reserved.intersection(v.groups) or len(set(v.groups)) != len(v.groups):
                raise ValueError("duplicate or private supplementary group")
        return self

    def resolve(
        self, run: Path, roster: dict[str, str], *, operator: int, groups: set[int]
    ) -> dict[str, Any]:
        """Bind operator identities to the expanded roster and fixed private paths.

        Parameters
        ----------
        run, roster
            Absolute run directory and work directories by member.
        operator, groups
            Trusted host operator UID and effective group IDs.

        Returns
        -------
        dict
            Sealed runtime view with explicit isolation limits.
        """
        if self.mode == "per-agent" and self.members.keys() != roster.keys():
            raise ValueError("worker_accounts must cover exactly the expanded roster")
        if operator in {20001, 20002}:
            raise ValueError("operator overlaps an image account")
        members = {}
        for aid, identity in self.members.items():
            if identity.uid == operator or groups.intersection(
                [identity.gid, *identity.groups]
            ):
                raise ValueError("operator overlaps a worker account")
            root = run / "worker-runtime" / aid
            members[aid] = {
                **identity.model_dump(),
                "home": str(root / "home"),
                "cwd": roster[aid],
                "registry": str(root / "houmao-registry"),
                "project": str(root / "houmao"),
            }
        return {
            "mode": self.mode,
            "members": members,
            "isolation": "Separate Linux identities and private state"
            if members
            else "Shared heming-worker UID. No OS-enforced privacy between workers.",
        }


def account_digest(plan: dict[str, Any]) -> str:
    """Return the canonical digest used by preparation and staging."""
    return hashlib.sha256(
        json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def worker_uids(record: dict[str, Any]) -> set[int]:
    """Return the exact set of principals allowed on the worker interface."""
    plan = record.get("worker_accounts") or {"mode": "shared"}
    if plan["mode"] == "shared" and not plan.get("members"):
        return {record["worker_uid"]}
    uids = {member["uid"] for member in plan["members"].values()}
    if plan["mode"] != "per-agent" or not uids or len(uids) != len(plan["members"]):
        raise ValueError("invalid worker identities")
    return uids
