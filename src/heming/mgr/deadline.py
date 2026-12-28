"""Revisioned authoring deadlines and run-local enforcement receipts."""

from __future__ import annotations

import json
import math
import os
import socket
import struct
from collections.abc import Callable
from http.client import HTTPException
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .client import HemingMgrError
from .state import StateError

if TYPE_CHECKING:
    from .guidance import Guidance

type Row = dict[str, Any]
type DeadlineExtensionHook = Callable[[Row, Row, Row], Row]
_KEY = ("authoring_deadline", "current")
_ERRORS = (OSError, ValueError, KeyError, TypeError, HemingMgrError, HTTPException)


def _watch(path: Path, payload: Row) -> Row:
    """Use the private, service-owned, single-packet watchdog transport."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(3)
        conn.connect(str(path))
        cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        if struct.unpack("3i", cred)[1] != os.geteuid():
            raise PermissionError("Foreign watchdog")
        conn.sendall(json.dumps(payload, allow_nan=False).encode())
        reply = json.loads(conn.recv(65536))
        if not isinstance(reply, dict):
            raise TypeError("Invalid watchdog response")
        return reply


def _proposal(body: Row) -> Row:
    if (
        not {"deadline_utc", "expected_revision"}
        <= body.keys()
        <= {"deadline_utc", "expected_revision", "reason"}
    ):
        raise StateError(400, "invalid_deadline")
    target = body["deadline_utc"]
    revision = body["expected_revision"]
    reason = body.get("reason", "")
    if (
        type(target) not in (int, float)
        or not 0 < target < 253402300799
        or not math.isfinite(target)
        or type(revision) is not int
        or revision < 0
        or not isinstance(reason, str)
        or len(reason) > 512
        or not reason.isprintable()
    ):
        raise StateError(400, "invalid_deadline")
    return {
        "deadline_utc": float(target),
        "expected_revision": revision,
        "reason": reason,
    }


class DeadlineLedger:
    """Serialize deadline amendments with authenticated assignment controls.

    Parameters
    ----------
    guidance
        Exclusive manager publisher for the same run and SQL store.
    """

    def __init__(self, guidance: Guidance) -> None:
        self.guidance = guidance
        self.store = guidance.store
        self.amend_host: Callable[[Row], Row] | None = None
        self.extension_hooks: list[DeadlineExtensionHook] = []

    def register_extension_hook(self, hook: DeadlineExtensionHook) -> None:
        """Register an optional external authority hook invoked during deadline amendment.

        Parameters
        ----------
        hook
            Callable accepting ``(settings, publication, wire)`` and returning
            the echoed ``wire`` mapping on confirmation.
        """
        self.extension_hooks.append(hook)

    def _record(self) -> Row:
        return self.store.documents(_KEY[0]).get(_KEY[1], {})

    def restriction(self) -> str | None:
        """Block unresolved changes and keep expired corrections closed across clock resets."""
        row = self._record()
        if row.get("pending"):
            return "unknown"
        return "closed" if row.get("recovery_required") else None

    def previous(self, cutoff: object) -> bool:
        """Recognize a host projection awaiting refresh after a direct API change."""
        return any(
            not row["recovery_required"] and row["previous_deadline_utc"] == cutoff
            for row in self.store.documents("deadline_history").values()
        )

    def view(self, *, admin: bool = False, worker: str | None = None) -> Row:
        """Return the durable deadline and current phase, without worker-visible audit data."""
        g = self.guidance
        with g._lock:
            data = g._read()
            if (
                worker is not None
                and data
                and (
                    data["phase"] == "retired"
                    or worker not in data["members"]
                    or (
                        data["phase"] == "attached"
                        and not data["members"][worker]["generation"]
                    )
                )
            ):
                raise StateError(403, "inactive_binding")
            row = self._record()
            control = data["control"] if data else {}
            enforced = control.get("deadline_utc")
            deadline = row.get("deadline_utc", enforced)
            now = g.clock()
            phase = control.get("desired", "prepared")
            if row.get("pending"):
                phase = "pending"
            elif (data and data["phase"] == "retired") or g.state.lifecycle in (
                "draining",
                "stopped",
            ):
                phase = "closed"
            elif (
                phase != "closed"
                and enforced is not None
                and (row.get("recovery_required") or enforced <= now)
            ):
                phase = "expired"
            return {
                "phase": phase,
                "deadline_utc": deadline,
                "original_deadline_utc": row.get("original_deadline_utc", enforced),
                "enforced_deadline_utc": enforced,
                "remaining_seconds": max(0, int(deadline - now))
                if deadline and phase in ("active", "hold")
                else 0,
                "revision": row.get("revision", 0),
                "recovery_required": row.get("recovery_required", False),
                **({"pending": row.get("pending")} if admin else {}),
            }

    def _enforce(self, data: Row, wire: Row, *, first_attempt: bool) -> None:
        g = self.guidance
        settings = g.settings
        if not settings:
            for hook in self.extension_hooks:
                if hook(settings, data, wire) != wire:
                    raise ValueError("Unconfirmed deadline extension hook")
            return
        supervision_file = settings.get("supervision_file")
        if supervision_file:
            path = Path(supervision_file).with_name("watchdog.sock")
            reply = _watch(path, {"action": "revise", **wire})
            if first_attempt and reply == {"error": "operation rejected"}:
                current = _watch(path, {"action": "status"})
                if (
                    current.get("cohort") == wire["wave_id"]
                    and current.get("registration") == settings["registration"]
                    and current.get("generation") == settings["generation"]
                    and current.get("cutoff") == wire["previous_cutoff"]
                    and current.get("revision") == wire["revision"] - 1
                ):
                    self.store.put_documents(
                        {_KEY: {**self._record(), "pending": None}},
                        "deadline_rejected",
                        deadline_revision=wire["revision"],
                    )
                    raise StateError(409, "supervision_conflict")
            if (
                reply.get("revision") != wire["revision"]
                or reply.get("cohort") != wire["wave_id"]
                or reply.get("registration") != settings["registration"]
                or reply.get("generation") != settings["generation"]
                or reply.get("cutoff") != wire["cutoff"]
                or reply.get("healthy") is not True
                or (
                    reply.get("authoring") is not True
                    and (first_attempt or g.clock() < wire["cutoff"])
                )
            ):
                raise ValueError("Unconfirmed watchdog revision")
        if self.amend_host is not None and self.amend_host(wire) != wire:
            raise ValueError("Unconfirmed host revision")
        for hook in self.extension_hooks:
            if hook(settings, data, wire) != wire:
                raise ValueError("Unconfirmed deadline extension hook")

    def amend(self, body: Row, caller: str) -> Row:
        """Record an absolute target and publish only after each live authority agrees.

        Parameters
        ----------
        body
            Private amendment request mapping.
        caller
            Authenticated admin caller identity.
        """
        request = _proposal(body)
        g = self.guidance
        with g._lock:
            data = g._read()
            if not data or data["control"]["deadline_utc"] is None:
                raise StateError(409, "not_started")
            old = self._record()
            view = self.view(admin=True)
            revision = view["revision"]
            if request["expected_revision"] != revision:
                if old.get("last") == request and not old.get("pending"):
                    return view
                raise StateError(409, "stale_revision")
            pending = old.get("pending")
            if pending and pending != request:
                raise StateError(409, "deadline_pending")
            now = g.clock()
            cutoff = view["enforced_deadline_utc"]
            target = request["deadline_utc"]
            drain = g.settings.get("worst_execution_offset_seconds", 0)
            if (
                target == view["deadline_utc"]
                or (not pending and target <= now)
                or target + drain >= 253402300800
            ):
                raise StateError(400, "invalid_deadline")
            manual = view["phase"] in ("expired", "closed")
            if not pending:
                old = {
                    **old,
                    "revision": revision,
                    "original_deadline_utc": view["original_deadline_utc"],
                    "requested_at": now,
                    "caller": caller,
                }
            if not manual:
                if not pending:
                    if g.settings and g.settings.get("supervision_file"):
                        try:
                            status = _watch(
                                Path(g.settings["supervision_file"]).with_name(
                                    "watchdog.sock"
                                ),
                                {"action": "status"},
                            )
                        except _ERRORS:
                            raise StateError(503, "supervision_unavailable") from None
                        if (
                            status.get("cutoff") != cutoff
                            or status.get("revision", 0) != revision
                            or status.get("healthy") is not True
                            or status.get("authoring") is not True
                            or min(cutoff, target)
                            <= g.clock() + status.get("grace_s", 0)
                        ):
                            raise StateError(409, "supervision_conflict")
                    self.store.put_documents(
                        {_KEY: {**old, "pending": request}},
                        "deadline_requested",
                        deadline_revision=revision + 1,
                    )
                wire = {
                    "wave_id": "authoring-cohort-" + self.store.run_id,
                    "previous_cutoff": cutoff,
                    "cutoff": target,
                    "revision": revision + 1,
                }
                try:
                    self._enforce(data, wire, first_attempt=not pending)
                except _ERRORS:
                    raise StateError(
                        503,
                        "deadline_pending",
                        "Retry the same absolute target and revision",
                    ) from None
            record = {
                **old,
                "revision": revision + 1,
                "deadline_utc": target,
                "pending": None,
                "last": request,
                "recovery_required": manual,
            }
            audit = {
                "previous_deadline_utc": view["deadline_utc"],
                "deadline_utc": target,
                "revision": revision + 1,
                "reason": request["reason"],
                "caller": record["caller"],
                "requested_at": record["requested_at"],
                "committed_at": g.clock(),
                "recovery_required": manual,
            }
            records = {_KEY: record, ("deadline_history", str(revision + 1)): audit}
            if not manual:
                records[("guidance", "active")] = {
                    **data,
                    "control": {**data["control"], "deadline_utc": target},
                }
            self.store.put_documents(
                records,
                "deadline_adjusted",
                deadline_revision=revision + 1,
                previous_deadline_utc=view["deadline_utc"],
                deadline_utc=target,
                recovery_required=manual,
            )
            return self.view(admin=True)
