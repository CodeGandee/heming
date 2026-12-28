"""Peer discovery and typed mail rendering for self-organizing Heming fleets."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal, Self
from uuid import UUID

from jinja2 import Environment, StrictUndefined
from pydantic import BaseModel, ConfigDict, Field, model_validator

PLAN_DIR_ENV_VAR = "HEMING_LOOP_PLAN_DIR"
MEMBERS_FILE_ENV_VAR = "HEMING_MEMBERS_FILE"
DEFAULT_RENDERER_RELPATH = Path("specs/comms/renderers/peer-mail.md.j2")

MailFamily = Literal["heming.question", "heming.result", "heming.finding"]
MAIL_FAMILY_ALIASES: Mapping[str, MailFamily] = {
    "question": "heming.question",
    "result": "heming.result",
    "finding": "heming.finding",
}


class Member(BaseModel):
    """Public contact, persona, and repository metadata for an enrolled participant."""

    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(min_length=1)
    address: str = Field(pattern=r"^[^@\s]+@[^@\s]+$")
    branch: str | None = Field(default=None, min_length=1)
    team: str | None = Field(default=None, min_length=1)
    role: str | None = Field(default=None, min_length=1)
    persona_name: str | None = Field(default=None, min_length=1)
    persona_summary: str | None = Field(default=None, min_length=1)
    skills: list[str] = Field(default_factory=list)


class Membership(BaseModel):
    """Operator-published membership for one run and isolation domain."""

    model_config = ConfigDict(extra="forbid")
    run_id: str
    task_id: str
    isolation_domain: str
    case_id: str | None = None
    members: list[Member]

    @model_validator(mode="after")
    def unique_contacts(self) -> Self:
        """Reject ambiguous agent identifiers or mail addresses."""
        if len({row.agent_id for row in self.members}) != len(self.members):
            raise ValueError("Duplicate team member ID")
        if len({row.address.casefold() for row in self.members}) != len(self.members):
            raise ValueError("Duplicate team mail address")
        return self


class PeerMail(BaseModel):
    """Validated participant payload for human-readable peer mail."""

    model_config = ConfigDict(extra="forbid")
    schema_id: MailFamily
    run_id: str
    task_id: str
    handoff_id: UUID
    sender: str
    recipient: str
    text: str = Field(min_length=1)
    commit: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    receipt: str | None = None


def resolve_members_file(
    members_file: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the membership JSON path from an explicit option or environment.

    Parameters
    ----------
    members_file
        Explicit path passed via CLI or caller, taking precedence over environment.
    env
        Optional environment mapping (defaults to ``os.environ``).

    Returns
    -------
    Path
        Resolved membership file path.

    Raises
    ------
    ValueError
        If neither ``members_file`` nor ``HEMING_MEMBERS_FILE`` is configured.
    """
    if members_file is not None:
        return members_file
    source_env = os.environ if env is None else env
    configured = source_env.get(MEMBERS_FILE_ENV_VAR)
    if configured:
        return Path(configured)
    raise ValueError(
        f"Team membership path is required via --members-file or {MEMBERS_FILE_ENV_VAR}"
    )


def resolve_plan_dir(
    plan_dir: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the plan directory from an explicit option or environment.

    Parameters
    ----------
    plan_dir
        Explicit plan directory passed via CLI or caller.
    env
        Optional environment mapping (defaults to ``os.environ``).

    Returns
    -------
    Path
        Resolved plan directory path.

    Raises
    ------
    ValueError
        If neither ``plan_dir`` nor ``HEMING_LOOP_PLAN_DIR`` is configured.
    """
    if plan_dir is not None:
        return plan_dir
    source_env = os.environ if env is None else env
    configured = source_env.get(PLAN_DIR_ENV_VAR)
    if configured:
        return Path(configured)
    raise ValueError(
        f"Loop plan directory is required via --plan-dir or {PLAN_DIR_ENV_VAR}"
    )


def publish_membership(
    folder: Path,
    *,
    run_id: str,
    task_id: str,
    domain: str,
    members: Sequence[Member],
    case_id: str | None = None,
) -> None:
    """Atomically publish one secret-free membership view in a directory.

    Parameters
    ----------
    folder
        Operator-owned directory mounted read-only into this fleet or team.
    run_id
        Campaign run identifier.
    task_id
        Campaign task identifier.
    domain
        Isolation domain identifier.
    members
        Public contact and persona records for this scope.
    case_id
        Optional experiment case identifier.
    """
    roster = Membership(
        run_id=run_id,
        task_id=task_id,
        case_id=case_id,
        isolation_domain=domain,
        members=sorted(members, key=lambda member: member.agent_id),
    )
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o755)
    with NamedTemporaryFile(dir=folder, delete=False) as tmp:
        tmp.write((roster.model_dump_json(indent=2) + "\n").encode("utf-8"))
        temp = Path(tmp.name)
    try:
        temp.chmod(0o444)
        temp.replace(folder / "members.json")
    finally:
        temp.unlink(missing_ok=True)


def discover(
    context_file: Path, membership_file: Path
) -> tuple[Membership, Member, list[Member]]:
    """Read the current enrollment and resolve the caller from its managed context.

    Parameters
    ----------
    context_file
        Read-only operator-provisioned agent context JSON file.
    membership_file
        Read-only operator-published membership JSON file.

    Returns
    -------
    tuple[Membership, Member, list[Member]]
        Validated membership roster, caller's own ``Member`` record, and the
        list of peers excluding the caller.

    Raises
    ------
    ValueError
        If peer mail is disabled, scope mismatches, or the caller is not enrolled.
    """
    context = json.loads(context_file.read_text(encoding="utf-8"))
    roster = Membership.model_validate_json(membership_file.read_text(encoding="utf-8"))
    if not context.get("permissions", {}).get("peer_mail"):
        raise ValueError("Peer discovery is disabled for this participant")
    for key in ("run_id", "task_id", "isolation_domain"):
        if context.get(key) != getattr(roster, key):
            raise ValueError("Membership scope differs from this workspace")
    if roster.case_id is not None and context.get("case_id") != roster.case_id:
        raise ValueError("Membership scope differs from this workspace")
    own = next(
        (
            member
            for member in roster.members
            if member.agent_id == context.get("agent_id")
        ),
        None,
    )
    if own is None or context.get("mail", {}).get("address") != own.address:
        raise ValueError("This workspace has no current fleet enrollment")
    return (
        roster,
        own,
        [member for member in roster.members if member.agent_id != own.agent_id],
    )


def render_message(payload: PeerMail, template: Path) -> str:
    """Render a validated mail payload using a Jinja2 Markdown template.

    Parameters
    ----------
    payload
        Validated ``PeerMail`` payload.
    template
        Path to the trusted Markdown Jinja2 renderer template.

    Returns
    -------
    str
        Rendered Markdown message body.
    """
    env = Environment(undefined=StrictUndefined, keep_trailing_newline=True)
    return env.from_string(template.read_text(encoding="utf-8")).render(
        **payload.model_dump(mode="json")
    )
