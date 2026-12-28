"""Private instruction histories, serialized by the run's guidance lock."""

from __future__ import annotations

import hashlib
import json
import re
from typing import TYPE_CHECKING, Any

from heming.mgr.state import StateError
from heming.mgr.storage import StorageError
from heming.worker_guidance import (
    CATALOG_VERSION,
    GUIDANCE_SECRET,
    GuidanceDocument,
    Task,
    TaskPatch,
)

if TYPE_CHECKING:
    from .guidance import Guidance

type Row = dict[str, Any]
type Records = dict[tuple[str, str], Row]

_CURRENT = "guidance_current"
_REQUEST = "guidance_request"
_REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def _scope(data: Row) -> Row:
    return {
        "run_id": data["run_id"],
        "registration": data.get("workflow", {}).get("registration"),
        "description_catalog": CATALOG_VERSION,
    }


def _history(aid: str) -> str:
    return "guidance_history/" + aid


def _revision(
    data: Row,
    aid: str,
    task: Task,
    actor: str,
    now: float,
    *,
    previous: int | None = None,
    request_id: str | None = None,
    reason: str = "Initial assignment",
) -> Records:
    revision = (previous or 0) + 1
    row = {
        **_scope(data),
        "agent_id": aid,
        "guidance_revision": revision,
        "previous_revision": previous,
        "request_id": request_id,
        "actor": actor,
        "observed_at": now,
        "reason": reason,
        "task": task.wire(),
    }
    return {
        (_CURRENT, aid): {"guidance_revision": revision},
        (_history(aid), str(revision)): row,
    }


class MemberGuidance:
    """Manage per-member revisions in the existing run-scoped SQL journal.

    Parameters
    ----------
    guidance
        The exclusive publisher. Access to records is serialized with control
        and attachment changes through the same lock.
    """

    def __init__(self, guidance: Guidance) -> None:
        self.guidance = guidance
        self.store = guidance.store

    def seed(self, data: Row, document: GuidanceDocument, actor: str) -> Records:
        """Build all initial records for the first publication transaction."""
        now = self.guidance.clock()
        records: Records = {}
        for aid in data["members"]:
            records.update(_revision(data, aid, document.resolve(aid), actor, now))
        return records

    def revisions(self, data: Row) -> dict[str, int]:
        """Read the current revision numbers without loading instruction text."""
        rows = self.store.documents(_CURRENT)
        if rows.keys() != data["members"].keys():
            raise StorageError("Incomplete guidance roster")
        return {aid: row["guidance_revision"] for aid, row in rows.items()}

    def revision(self, aid: str) -> int:
        """Read a single current pointer while holding the publisher lock."""
        pointer = self.store.document(_CURRENT, aid)
        if pointer is None:
            raise StorageError("Missing guidance pointer")
        return int(pointer["guidance_revision"])

    def read(self, aid: str, revision: int) -> Row:
        """Return the private effective record for a known revision."""
        row = self.store.document(_history(aid), str(revision))
        if (
            row is None
            or row["guidance_revision"] != revision
            or row["agent_id"] != aid
        ):
            raise StorageError("Missing guidance revision")
        return row

    def admin(
        self,
        aid: str | None,
        actor: str,
        *,
        history: bool = False,
        update: Row | None = None,
        run_id: str | None,
        registration: str | None,
    ) -> Row:
        """Read or revise the selected member through a verified admin connection."""
        g = self.guidance
        with g._lock:
            data = g._read()
            if not data:
                raise StateError(404, "no_assignment")
            scope = _scope(data)
            if (
                (run_id is not None or scope["registration"] is not None)
                and run_id != scope["run_id"]
            ) or registration != scope["registration"]:
                raise StateError(409, "registration_mismatch")
            if data.get("description_catalog") != CATALOG_VERSION:
                raise StateError(409, "stale_catalog")
            if aid is None:
                return {**scope, "members": self.revisions(data)}
            if aid not in data["members"]:
                raise StateError(404, "unknown_member")
            if update is not None:
                return self._patch(data, aid, actor, update)
            current = self.revision(aid)
            if history:
                rows = list(self.store.documents(_history(aid)).values())
                if len(rows) != current or any(
                    row["guidance_revision"] != i for i, row in enumerate(rows, 1)
                ):
                    raise StorageError("Incomplete guidance history")
                return {**scope, "agent_id": aid, "history": rows}
            return self.read(aid, current)

    def _patch(self, data: Row, aid: str, actor: str, body: Row) -> Row:
        request = body.get("request_id")
        expected = body.get("expected_revision")
        reason = body.get("reason")
        if (
            body.keys() != {"request_id", "expected_revision", "reason", "changes"}
            or not isinstance(request, str)
            or not _REQUEST_ID.fullmatch(request)
            or type(expected) is not int
            or expected < 1
            or not isinstance(reason, str)
            or not reason.strip()
            or not body["changes"]
            or GUIDANCE_SECRET.search(json.dumps(body))
        ):
            raise StateError(400, "invalid_guidance_edit")
        try:
            patch = TaskPatch.model_validate(body["changes"])
        except ValueError:
            raise StateError(400, "invalid_guidance_edit") from None
        canonical = json.dumps(
            [aid, actor, expected, reason, patch.wire()], sort_keys=True
        ).encode()
        identity = hashlib.sha256(canonical).hexdigest()
        receipt = self.store.document(_REQUEST, request)
        if receipt is not None:
            if receipt["identity"] != identity:
                raise StateError(409, "guidance_request_conflict")
            return self.read(aid, receipt["guidance_revision"])

        g = self.guidance
        control = data["control"]
        now = g.clock()
        if (
            data["phase"] == "retired"
            or control["desired"] == "closed"
            or g.state.lifecycle in {"draining", "stopped"}
            or (control["deadline_utc"] is not None and now >= control["deadline_utc"])
            or g.deadlines.restriction()
        ):
            raise StateError(409, "authoring_closed")
        if expected != self.revision(aid):
            raise StateError(409, "stale_guidance_revision")
        previous = self.read(aid, expected)
        task = Task.from_wire(previous["task"]).merge(patch)
        if task.wire() == previous["task"]:
            raise StateError(400, "empty_guidance_edit")
        records = _revision(
            data,
            aid,
            task,
            actor,
            now,
            previous=expected,
            request_id=request,
            reason=reason,
        )
        records[_REQUEST, request] = {
            "identity": identity,
            "guidance_revision": expected + 1,
        }
        self.store.put_documents(
            records, "guidance_revised", agent_id=aid, guidance_revision=expected + 1
        )
        return records[_history(aid), str(expected + 1)]
