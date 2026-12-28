"""Validate sealed per-route communication evidence shared by fleet releases."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

type _Record = dict[str, Any]
_OPERATOR = "admin-operator"
_INVALID = (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError)


class OperatorProofError(ValueError):
    """Report public route identifiers and missing directions without message content."""


def _require(ok: object) -> None:
    if not ok:
        raise ValueError("Incomplete or stale operator route evidence")


def _artifact(folder: Path, ref: _Record) -> _Record:
    path = folder / ref["ref"]
    _require(path.is_relative_to(folder) and path.resolve() == path and path.is_file())
    data = path.read_bytes()
    _require(hashlib.sha256(data).hexdigest() == ref["sha256"])
    result: _Record = json.loads(data)
    return result


def _delivery(data: _Record, scope: _Record, route: _Record, ack: bool) -> _Record:
    worker = route["worker"]
    _require(all(data[k] == v for k, v in scope.items()) and data["route"] == route)
    notice = data["notice"]
    _require(
        all(notice[k] == scope[k] for k in ("run_id", "revision", "binding_digest"))
        and notice["operator"] == _OPERATOR
        and notice["accepted"] is True
        and notice["ack"] is ack
        and notice["notice_id"]
        and notice["request_id"]
        and not notice["reply_to"]
        and "[TEST " + scope["attempt_id"] + "]" in notice["body"]
    )
    if ack or notice["probe"]:
        _require(
            notice["probe"] is True
            and len(notice["routes"]) == 1
            and notice["target"] == worker
            and notice["channel"] == route["channel"]
        )
    rows = [
        row
        for row in notice["routes"]
        if all(row.get(k) == v for k, v in route.items())
    ]
    _require(len(rows) == 1)
    row = rows[0]
    mid = row["message_id"]
    _require(
        mid
        and row["operation_id"]
        and {"accepted", "delivered"}
        <= {o["status"] for o in row["observations"] if o["message_id"] == mid}
    )
    return row


def _notification(data: _Record, route: _Record, row: _Record) -> str:
    mid = row["message_id"]
    gateway = data["gateway"]
    _require(
        gateway["notification_id"]
        and gateway["turn_id"]
        and gateway["reminders_enabled"] is False
        and gateway["message_id"] == mid
        and all(
            gateway[k] == route[k]
            for k in ("worker", "generation", "channel", "binding_id")
        )
    )
    return str(gateway["notification_id"])


def _body(data: _Record, row: _Record, worker: str, ack: bool) -> None:
    notice = data["notice"]
    mid = row["message_id"]
    message = data["received"]
    expected = {
        k: notice[k]
        for k in ("run_id", "notice_id", "body", "epoch", "request_id", "probe")
    }
    expected["ack_requested"] = ack
    audience = [
        r["worker"]
        for r in notice["routes"]
        if r["operation_id"] == row["operation_id"]
    ]
    _require(
        message["id"] == mid
        and message["by"] == _OPERATOR
        and worker in message["to"]
        and sorted(message["to"]) == sorted(audience)
        and json.loads(message["text"]) == expected
    )


def _response(data: _Record, row: _Record, worker: str, ack: bool) -> None:
    notice = data["notice"]
    mid = row["message_id"]
    _require(not notice["pending_ack"])
    if ack:
        reply = data["response"]
        _require(
            row["ack_id"]
            and row["ack_id"] == reply["id"]
            and reply["by"] == worker
            and reply["to"] == [_OPERATOR]
            and any(
                o["status"] == "acknowledged"
                and o["ack_id"] == reply["id"]
                and o["message_id"] == mid
                for o in row["observations"]
            )
        )
        actual = json.loads(reply["text"])
        _require(
            actual["ack"] is True
            and actual
            == {
                "ack": True,
                "agent_id": worker,
                **{
                    k: notice[k] for k in ("run_id", "notice_id", "epoch", "request_id")
                },
            }
        )
    else:
        _require(not row["ack_id"] and not data.get("response"))


def _validate_routes(
    folder: Path,
    scope: _Record,
    routes: list[_Record],
    proofs: list[_Record],
    generations: dict[str, str],
) -> None:
    problems: list[str] = []
    verified: list[str] = []
    used: set[str] = set()
    for route in routes:
        worker = route["worker"]
        label = f"{worker}/{route['channel']}"
        phase = "binding or generation"
        try:
            _require(
                route["generation"] == generations.get(worker)
                and route["generation"]
                and route["operator_binding_id"]
                and route["binding_id"]
                and route["address"]
                and route["operator"]
            )
            phase = "operator-to-worker and worker-to-operator route evidence"
            matching = [
                p for p in proofs if isinstance(p, dict) and p.get("route") == route
            ]
            _require(len(matching) == 1)
            for kind in ("ordinary", "probe"):
                ack = kind == "probe"
                phase = f"{kind} operator-to-worker delivery"
                data = _artifact(folder, matching[0][kind])
                row = _delivery(data, scope, route, ack)
                phase = f"{kind} operator-to-worker gateway notification"
                notification = _notification(data, route, row)
                phase = f"{kind} operator-to-worker body"
                _body(data, row, worker, ack)
                notice_id = data["notice"]["notice_id"]
                if not ack:
                    ordinary = (notice_id, notification)
                else:
                    phase = "independent probe operator-to-worker notification"
                    _require(
                        ordinary[0] != notice_id
                        and ordinary[1] != notification
                        and notice_id not in used
                    )
                    used.add(notice_id)
                phase = f"{kind} worker-to-operator acknowledgement"
                _response(data, row, worker, ack)
        except _INVALID:
            problems.append(f"{label} ({phase})")
        else:
            verified.append(label)
    if len(proofs) > len(routes):
        problems.append("unexpected operator proof entries")
    if problems:
        raise OperatorProofError(
            "Missing or invalid operator evidence for "
            + ", ".join(problems)
            + ". Verified routes include "
            + (", ".join(verified) or "none")
        )


def verify_proofs(
    folder: Path,
    run_id: str,
    revision: str,
    binding: _Record,
    attempt_id: str,
    generations: dict[str, str],
) -> None:
    """Verify notification, body retrieval and directed responses on every route.

    Parameters
    ----------
    folder
        Sealed release directory. This operation reads files only.
    run_id
        Run identifier.
    revision
        Publication revision string.
    binding
        Independent manager operator binding record.
    attempt_id
        Current qualification attempt identifier.
    generations
        Mapping from worker ID to native worker generation string.

    Raises
    ------
    OperatorProofError
        If any required identity, artifact or direction is missing or stale.
    """
    try:
        folder = folder.resolve()
        data = json.loads((folder / "interactions.json").read_bytes())
        payload = {k: v for k, v in binding.items() if k != "digest"}
        computed = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        _require(
            binding["run_id"] == data["run_id"] == run_id
            and binding["revision"] == data["revision"] == revision
            and binding["operator"] == _OPERATOR
            and computed == binding["digest"]
            and attempt_id
            and data["attempt_id"] == attempt_id
            and data["operator_binding"] == binding
        )
        scope = {
            "run_id": run_id,
            "revision": revision,
            "attempt_id": attempt_id,
            "binding_digest": computed,
        }
        routes = binding["routes"]
        proofs = data.get("operator_proofs", [])
        _require(
            generations
            and isinstance(routes, list)
            and routes
            and isinstance(proofs, list)
            and generations.keys() <= {r["worker"] for r in routes}
            and len(routes)
            == len({(r["worker"], r["channel"], r["namespace"]) for r in routes})
        )
    except _INVALID:
        raise OperatorProofError(
            "Missing or invalid operator release binding"
        ) from None
    _validate_routes(folder, scope, routes, proofs, generations)
