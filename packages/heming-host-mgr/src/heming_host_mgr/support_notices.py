"""Host clients for run-owned announcements and evidence from native providers."""

from __future__ import annotations

import argparse
import json
import subprocess
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

from heming.campaign import uds_request
from heming.mgr.admin_auth import admin_token
from heming.support import OPERATOR

from . import support_offline
from .deployment import Deployment, save
from .support_inputs import (
    Object,
    _slug,
    checked_path,
    digest,
    document,
    require,
)
from .support_services import _checked, _remaining, compose

_FAILURES = (
    OSError,
    ValueError,
    KeyError,
    RuntimeError,
    TypeError,
    subprocess.SubprocessError,
)


def _scope(dep: Deployment) -> Object:
    return {"run_id": dep.request.run_id, "revision": dep.request.revision}


def _manager(
    dep: Deployment, deadline: float, suffix: str = "", payload: Object | None = None
) -> Object:
    assert dep.manifest
    response = uds_request(
        dep.manager_socket("admin"),
        "GET" if payload is None else "POST",
        "/v1/notices" + suffix,
        None if payload is None else {**_scope(dep), **payload},
        token=admin_token(dep.run),
        timeout_s=min(10.0, _remaining(deadline)),
    ).body
    require(
        response["run_id"] == dep.request.run_id and response["operator"] == OPERATOR,
        "foreign notice journal",
    )
    return response


def bind(
    dep: Deployment, deadline: float, routes: list[Object], *, attach: bool
) -> Object:
    """Publish verified routes on attachment or compare them during inspection.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    deadline : float
        Monotonic deadline in seconds.
    routes : list of dict
        Verified operator notification routes.
    attach : bool
        When ``True``, commit the new route binding on the manager.

    Returns
    -------
    dict of str to Any
        Confirmed operator route binding from the run manager.
    """
    current = _manager(dep, deadline)["binding"]
    selection = {
        "routes": sorted(
            routes, key=lambda r: (r["worker"], r["channel"], r["namespace"])
        ),
        "allow_replies": dep.request.operator_replies,
    }
    if attach:
        current = _manager(
            dep,
            deadline,
            "/bind",
            {**selection, "previous_digest": current["digest"] if current else None},
        )
    require(
        current
        and current["digest"]
        and all(current[k] == v for k, v in {**selection, **_scope(dep)}.items()),
        "operator binding changed",
    )
    return dict(current)


class _Unsent(ValueError):
    """The provider refused the request before any submission."""


def _provider(
    dep: Deployment, deadline: float, action: str, route: Object, **fields: object
) -> Object:
    scope = {
        **_scope(dep),
        "channel": route["channel"],
        "namespace": route["namespace"],
    }
    from .provider_actions import provider_notice

    command = provider_notice(
        dep,
        deadline,
        action,
        route["channel"],
        json.dumps({**scope, **fields}).encode(),
        compose,
    )
    if action == "send" and command.returncode:
        error = json.loads(command.stdout)
        if (
            all(error.get(k) == v for k, v in _scope(dep).items())
            and error.get("scope") == "operator"
            and len(error.get("errors", [])) == 1
            and error["errors"][0]["code"]
            in {
                "operator_not_ready",
                "operator_recipients",
                "operator_scope",
                "invalid_operator_request",
            }
        ):
            raise _Unsent()
    result: Object = _checked(command, "operator " + action)
    require(
        result["outcome"] == "ok" and all(result[k] == v for k, v in scope.items()),
        "provider identity",
    )
    return result


def _groups(routes: list[Object]) -> list[list[Object]]:
    groups: dict[tuple[str, str], list[Object]] = defaultdict(list)
    for r in routes:
        groups[r["channel"], r["namespace"]].append(r)
    return list(groups.values())


def _verify_chat(
    message: Object, routes: list[Object], operation_id: str | None
) -> None:
    actors = {r["worker"]: r for r in routes}
    outgoing = message["by"] == OPERATOR
    copies = message.get("copies", {})
    if outgoing:
        require(
            operation_id
            and message.get("operation_id") == operation_id
            and sorted(message["to"]) == sorted(actors)
            and set(message["actor_generations"]) == actors.keys()
            and set(copies) <= actors.keys(),
            "unverified CCCC audience",
        )
    else:
        require(
            not operation_id
            and message["to"] == [OPERATOR]
            and message["actor_generations"]
            == {OPERATOR: message["operator_generation"]}
            and message.get("actor_generation") == message["operator_generation"]
            and isinstance(message.get("read"), bool),
            "missing addressed operator copy",
        )
        actors = {message["by"]: actors[message["by"]]}
    require(set(message["enrollment_ids"]) == actors.keys(), "foreign CCCC enrollment")
    for actor, row in actors.items():
        origin = [
            message["service_id"],
            message["group_id"],
            message["group_generation"],
        ]
        generation = (
            message["actor_generations"][actor]
            if outgoing
            else message["sender_generation"]
        )
        require(
            row["address"] == actor
            and row["operator"] == OPERATOR
            and json.loads(row["binding_id"])
            == [*origin, message["enrollment_ids"][actor], generation]
            and json.loads(row["operator_binding_id"])
            == [
                *origin,
                message["operator_enrollment_id"],
                message["operator_generation"],
            ],
            "foreign CCCC binding or generation",
        )
        if actor in copies:
            copy = copies[actor]
            require(
                copy["id"] == message["id"]
                and copy["actor_generation"] == generation
                and isinstance(copy.get("read"), bool),
                "foreign CCCC inbox copy",
            )


def _history(
    dep: Deployment,
    deadline: float,
    routes: list[Object],
    recipient: str | None = None,
    *,
    operation_id: str | None = None,
) -> list[Object]:
    route = routes[0]
    chat = route["channel"] == "cccc"
    if route["channel"] == "filesystem":
        messages = support_offline.history(dep, deadline, routes, recipient)
    else:
        messages = []
        cursors: set[str] = set()
        cursor = None
        while True:
            fields = {"operation_id": operation_id} if chat and operation_id else {}
            result = _provider(
                dep,
                deadline,
                "inbox",
                route,
                recipient=recipient,
                cursor=cursor,
                **fields,
            )
            messages.extend(result["messages"])
            cursor = result.get("next_cursor")
            if not cursor:
                break
            require(cursor not in cursors, "cyclic operator history")
            cursors.add(cursor)
    workers = {r["worker"] for r in routes}
    observed: dict[str, Object] = {}
    for message in messages:
        sender = message["by"]
        incoming = sender in workers and OPERATOR in message["to"] and not recipient
        outgoing = (
            sender == OPERATOR
            and message["to"]
            and (not recipient or recipient in message["to"])
        )
        if chat:
            if not ((outgoing and operation_id) or (incoming and not operation_id)):
                continue
            _verify_chat(message, routes, operation_id)
        elif not (incoming or (outgoing and set(message["to"]) <= workers)):
            continue
        require(
            message["id"] and message["ts"] and message["text"],
            "missing operator message evidence",
        )
        entry = {
            **message,
            **_scope(dep),
            "channel": route["channel"],
            "namespace": route["namespace"],
        }
        require(
            observed.setdefault(entry["id"], entry) == entry,
            "conflicting operator event",
        )
    return list(observed.values())


def _inbox(dep: Deployment, deadline: float, routes: list[Object]) -> list[Object]:
    reports: list[Object] = []
    acknowledgements: set[str] = set()
    for group in _groups(routes):
        for message in _history(dep, deadline, group):
            if message["by"] == OPERATOR:
                continue
            try:
                body = json.loads(message["text"])
            except ValueError:
                body = None
            if (
                isinstance(body, dict)
                and body.get("ack") is True
                and body.get("agent_id") == message["by"]
                and body.get("run_id") == dep.request.run_id
                and set(body)
                == {"agent_id", "run_id", "notice_id", "request_id", "epoch", "ack"}
            ):
                key = json.dumps(body, sort_keys=True)
                if key in acknowledgements:
                    continue
                acknowledgements.add(key)
            reports.append(message)
    return reports


def collect_final(dep: Deployment, deadline: float) -> Object:
    """Collect directed reports before revocation, including interrupted closeout.

    Parameters
    ----------
    dep : Deployment
        Retiring host deployment.
    deadline : float
        Monotonic deadline in seconds.

    Returns
    -------
    dict of str to Any
        Final inbox digest and offline store retirement status.
    """
    path = checked_path(dep.root / "final-reports.json")
    if not path.exists():
        journal = _manager(dep, deadline)
        binding = journal["binding"]
        pending: dict[str, list[str]] = {}
        for notice in journal.get("notices", []):
            unresolved = {"sending", "unknown", "accepted"}
            if any(row["status"] in unresolved for row in notice["routes"]) or (
                notice["pending_ack"]
                and binding
                and notice["binding_digest"] == binding["digest"]
            ):
                settled = reconcile(dep, deadline, notice)
                require(
                    not settled["alerts"]
                    and not any(
                        row["status"] in unresolved for row in settled["routes"]
                    ),
                    "operator delivery unresolved at closeout",
                )
                notice = settled
            if notice["pending_ack"]:
                pending[notice["notice_id"]] = notice["pending_ack"]
        routes = [
            {"worker": r.agent_id, "channel": r.channel, "namespace": r.namespace}
            for r in dep.request.operator_routes
            if r.channel != "filesystem"
        ]
        if binding:
            require(
                binding["revision"] == dep.request.revision,
                "stale final notice binding",
            )
            routes = binding["routes"]
        save(
            path,
            {
                **_scope(dep),
                "binding_digest": binding["digest"] if binding else None,
                "pending_ack": pending,
                "reports": _inbox(dep, deadline, routes),
            },
        )
    data = document(path)
    require(all(data[k] == v for k, v in _scope(dep).items()), "foreign final reports")
    if dep.request.offline_namespace:
        support_offline.retire(dep, deadline)
    return {
        "binding_digest": data["binding_digest"],
        "reports_sha256": digest(path),
        "offline_retired": True,
    }


def _body(notice: Object) -> str:
    return json.dumps(
        {
            k: notice[k]
            for k in ("run_id", "notice_id", "body", "epoch", "request_id", "probe")
        }
        | {"ack_requested": notice["ack"]},
        sort_keys=True,
    )


def _matches(m: Object, notice: Object, audience: list[str]) -> bool:
    return (
        m["by"] == OPERATOR
        and sorted(m["to"]) == sorted(audience)
        and (m["text"] if m["channel"] == "cccc" else m["text"].strip())
        == _body(notice)
    )


def _ack(m: Object, notice: Object, worker: str) -> bool:
    if not notice["ack"] or m["by"] != worker or m["to"] != [OPERATOR]:
        return False
    try:
        data = json.loads(m["text"])
    except ValueError:
        return False
    return (
        isinstance(data, dict)
        and data.get("ack") is True
        and type(data.get("epoch")) is type(notice["epoch"])
        and data
        == {
            "run_id": notice["run_id"],
            "notice_id": notice["notice_id"],
            "agent_id": worker,
            "ack": True,
            "epoch": notice["epoch"],
            "request_id": notice["request_id"],
        }
    )


def _endpoint(notice_id: str) -> str:
    return "/" + quote(notice_id, safe="-._")


def reconcile(
    dep: Deployment, deadline: float, notice: Object, *, dispatch: bool = False
) -> Object:
    """Recover by reading authoritative history, claiming only known-unsent operations.

    Parameters
    ----------
    dep : Deployment
        Current host deployment.
    deadline : float
        Monotonic deadline in seconds.
    notice : dict
        Manager-accepted notice request record.
    dispatch : bool, optional
        Allow first delivery and confirmed unsent retries.

    Returns
    -------
    dict of str to Any
        Updated notice status with any delivery alerts.
    """
    require(
        notice["accepted"] is True
        and all(notice[k] == v for k, v in _scope(dep).items()),
        "notice scope",
    )
    journal = _manager(dep, deadline)
    binding = journal["binding"]
    require(binding["digest"] == notice["binding_digest"], "retired audience")
    if dispatch:
        _delivery_window(dep, notice)
    endpoint = _endpoint(notice["notice_id"])
    operations: dict[str, list[Object]] = defaultdict(list)
    for row in notice["routes"]:
        operations[row["operation_id"]].append(row)
    alerts: list[Object] = []
    for operation, rows in operations.items():
        first = rows[0]
        recipients = [r["worker"] for r in rows]

        def observe(status: str, op: str = operation, **evidence: object) -> Object:
            return _manager(
                dep,
                deadline,
                endpoint + "/observe",
                {"operation_id": op, "status": status, **evidence},
            )

        try:
            state = first["status"]
            mid = first["message_id"]
            if dispatch and state in {"intended", "unsent"}:
                observe("sending")
                try:
                    if first["channel"] == "filesystem":
                        mid = support_offline.post(
                            dep, deadline, first, _body(notice), notice["notice_id"]
                        )
                    else:
                        sent = _provider(
                            dep,
                            deadline,
                            "send",
                            first,
                            operation_id=operation,
                            notice_id=notice["notice_id"],
                            recipients=recipients,
                            text=_body(notice),
                            ack=notice["ack"],
                        )
                        mid = sent["message_id"]
                    require(isinstance(mid, str) and mid, "native message ID")
                except _Unsent:
                    observe("unsent")
                    alerts.append({"operation_id": operation})
                    continue
                except _FAILURES:
                    observe("unknown")
                    state = "unknown"
                else:
                    if first["channel"] != "cccc":
                        observe("accepted", message_id=mid)
                    else:
                        state = "sending"
            if not mid and state not in {"unknown", "sending"}:
                continue
            chat = first["channel"] == "cccc"
            proof: list[Object] = []
            if chat:
                proof = _history(dep, deadline, rows, operation_id=operation)
                require(
                    len(proof) == 1
                    and _matches(proof[0], notice, recipients)
                    and (not mid or proof[0]["id"] == mid),
                    "unverified CCCC operation",
                )
                mid = proof[0]["id"]
                if state in {"sending", "unknown"}:
                    observe("accepted", message_id=mid)
                history = _history(dep, deadline, rows) if notice["pending_ack"] else []
            else:
                history = _history(dep, deadline, rows)
                if not mid:
                    sent_copies = (
                        _history(dep, deadline, rows, first["worker"])
                        if first["channel"] == "filesystem"
                        else history
                    )
                    candidates = {
                        m["id"] for m in sent_copies if _matches(m, notice, recipients)
                    }
                    require(len(candidates) == 1, "ambiguous native submission")
                    mid = candidates.pop()
                    observe("accepted", message_id=mid)
            for row in rows:
                worker = row["worker"]
                try:
                    if chat:
                        found = proof[0]["copies"].get(worker)
                    else:
                        copies = _history(dep, deadline, rows, worker)
                        found = next(
                            (
                                m
                                for m in copies
                                if m["id"] == mid and _matches(m, notice, recipients)
                            ),
                            None,
                        )
                    if found:
                        observe("delivered", worker=worker, message_id=mid)
                        if chat and found.get("retrieved") is True:
                            observe("retrieved", worker=worker, message_id=mid)
                        if chat and found.get("dispatch_id"):
                            observe(
                                "notified",
                                worker=worker,
                                message_id=mid,
                                dispatch_id=found["dispatch_id"],
                            )
                        if found.get("read") is True:
                            observe("read", worker=worker, message_id=mid)
                    elif not any(
                        obs["status"] == "delivered" and obs["message_id"] == mid
                        for obs in row["observations"]
                    ):
                        continue
                    reply = next((m for m in history if _ack(m, notice, worker)), None)
                    if reply and worker in notice["pending_ack"]:
                        notice = observe(
                            "acknowledged",
                            worker=worker,
                            message_id=mid,
                            ack_id=reply["id"],
                            epoch=notice["epoch"],
                        )
                except _FAILURES:
                    alerts.append({"worker": worker, "operation_id": operation})
        except _FAILURES:
            alerts.append({"operation_id": operation})
    return {**_manager(dep, deadline, endpoint), "alerts": alerts}


def _delivery_window(dep: Deployment, request: Object) -> None:
    import time

    from .support_deadline import notice_cutoff

    path = checked_path(dep.root / "controller.json")
    if path.exists():
        wave = document(path)
        require(
            not wave.get("closed") and not wave.get("pending_close"),
            "notice after cutoff",
        )
        cutoff = notice_cutoff(dep, wave) if wave.get("kickoff") else wave["deadline"]
        require(time.time() < cutoff, "notice after cutoff")
        require(not request.get("probe"), "setup already closed")
        if request.get("epoch") is not None:
            require(wave["held"] and wave["epoch"] == request["epoch"], "stale hold")
        if request.get("notice_id", "").startswith("hold-"):
            require(request.get("epoch") is not None, "reserved hold notice")


def announce(dep: Deployment, deadline: float, request: Object) -> Object:
    """Accept an immutable notice request before performing any provider I/O.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    deadline : float
        Monotonic deadline in seconds.
    request : dict
        Notice fields validated and persisted by the manager.

    Returns
    -------
    dict of str to Any
        Reconciled delivery report.
    """
    _delivery_window(dep, request)
    if request.get("reply_to"):
        require(dep.request.operator_replies, "operator replies disabled")
        routes = _manager(dep, deadline)["binding"]["routes"]
        require(
            any(
                m["by"] == request["target"]
                and m["channel"] == request["channel"]
                and m["id"] == request["reply_to"]
                for m in _inbox(dep, deadline, routes)
            ),
            "no matching directed report",
        )
    accepted = _manager(dep, deadline, "", request)
    return reconcile(dep, deadline, accepted, dispatch=True)


def execute(dep: Deployment, deadline: float, args: argparse.Namespace) -> Object:
    """Execute one serialized privileged host notice action.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    deadline : float
        Monotonic deadline in seconds.
    args : argparse.Namespace
        Parsed CLI arguments for ``announce``, ``notice-status``, or ``operator-inbox``.

    Returns
    -------
    dict of str to Any
        Structured operator notice response.
    """
    if args.action == "announce":
        return announce(
            dep,
            deadline,
            {
                "notice_id": _slug(args.notice_id),
                "body": Path(args.body_file).read_text(encoding="utf-8"),
                "ack": args.ack,
                "probe": args.probe,
                "target": args.target,
                "channel": args.channel,
                "reply_to": args.reply_to,
                "request_id": args.request_id,
            },
        )
    journal = _manager(dep, deadline)
    if args.action == "operator-inbox":
        return {"messages": _inbox(dep, deadline, journal["binding"]["routes"])}
    if not args.notice_id:
        return journal
    notice = _manager(dep, deadline, _endpoint(args.notice_id))
    return reconcile(dep, deadline, notice, dispatch=args.retry_unsent)


def health(dep: Deployment, deadline: float, wave: Object) -> Object:
    """Check routes and reconcile existing requests without prompting workers.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    deadline : float
        Monotonic deadline in seconds.
    wave : dict
        Active wave checkpoint.

    Returns
    -------
    dict of str to Any
        Route alerts, unreachable workers, and pending notices.
    """
    journal = _manager(dep, deadline)
    from .support_workers import check_notification_path

    epoch = wave["epoch"]
    routes = journal["binding"]["routes"]
    roster = {a.agent_id for a in dep.request.agents}
    bound = set(wave.get("native_bindings", roster))
    expected = {
        (r.agent_id, r.channel, r.namespace)
        for r in dep.request.operator_routes
        if r.agent_id in bound
    }
    require(
        bound <= roster
        and {(r["worker"], r["channel"], r["namespace"]) for r in routes} == expected,
        "changed operator roster",
    )

    def probe(route: Object) -> bool:
        for _ in range(2):
            try:
                check_notification_path(dep, deadline, wave, route)
                return True
            except _FAILURES:
                continue
        return False

    alerts = []
    available = set()
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(routes)))) as pool:
        paths = {(r["worker"], r["channel"]): pool.submit(probe, r) for r in routes}
        for group in _groups(routes):
            for r in group:
                for _ in range(2):
                    try:
                        if r["channel"] != "cccc":
                            _history(dep, deadline, group, r["worker"])
                        _history(dep, deadline, group)
                        if paths[r["worker"], r["channel"]].result():
                            available.add(r["worker"])
                            break
                    except _FAILURES:
                        continue
                else:
                    alerts.append({k: r[k] for k in ("worker", "channel", "namespace")})
    pending = []
    for notice in journal["notices"]:
        if notice["binding_digest"] != journal["binding"]["digest"] or notice[
            "epoch"
        ] not in (None, epoch):
            continue
        if notice["pending_ack"] or any(
            r["status"] in {"sending", "unknown", "intended", "unsent", "accepted"}
            for r in notice["routes"]
        ):
            result = reconcile(dep, deadline, notice)
            pending.append(
                {
                    "notice_id": notice["notice_id"],
                    "pending_ack": result["pending_ack"],
                    "alerts": result["alerts"],
                }
            )
    return {
        "alerts": alerts,
        "unreachable": sorted(roster - available),
        "pending": pending,
    }
