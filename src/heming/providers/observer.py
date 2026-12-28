"""Authenticated model observer administration and pre-issued client access."""

from __future__ import annotations

import json

from heming.support import Agent

from .native import consumer, http, origin, private_token
from .session import Json, Session, require


def preflight(s: Session) -> None:
    """Confirm authority over this observer and validate the required protocol.

    Parameters
    ----------
    s
        Active session for an attached managed observer.
    """
    reply = http(
        origin(s, "observer"),
        "/admin/capabilities/" + s.request.registration_id,
        auth=private_token(s, "observer"),
        trust=s.trust("observer"),
    )
    require(
        isinstance(reply, dict)
        and reply.get("schema_version") == 1
        and reply.get("service") == "observer"
        and {"activate", "bindings", "retire"}.issubset(reply.get("operations", [])),
        "observer_admin_permission",
    )
    old = control(s, "status", "observer")["services"]["observer"]["revision"]
    if old:
        require(s.lookup("activation/" + old), "unknown_activation")


def control(s: Session, command: str, name: str, revision: str | None = None) -> Json:
    """Operate a remote observer using the registration-scoped private API.

    Parameters
    ----------
    s
        Verified session.
    command
        Supervisor verb (``"status"`` or ``"activate"``).
    name
        Logical observer service name.
    revision
        Expected activation revision digest when activating.

    Returns
    -------
    dict of str to Any
        Native binding state or empty confirmation dict on activation.
    """
    base = origin(s, name)
    auth = private_token(s, name)
    trust = s.trust(name)
    registration = s.request.registration_id
    if command == "status":
        current = http(
            base,
            "/admin/bindings/" + registration,
            auth=auth,
            trust=trust,
            absent=(404,),
        )
        require(
            current is None
            or isinstance(current, dict)
            and current.get("revision")
            and isinstance(current.get("agents"), list),
            "observer_api",
        )
        return {
            "services": {
                name: {
                    "status": "healthy" if current else "pending",
                    "revision": current and current["revision"],
                }
            }
        }
    require(command == "activate" and revision, "observer_operation")
    assert revision
    path = s.paths.data / name / "revisions" / revision / "config.json"
    cfg = json.loads(path.read_bytes())
    upstream = s.inputs(name).get("upstream")
    require(
        cfg["run_id"] == s.request.run_id
        and cfg["revision"] == revision
        and isinstance(upstream, str)
        and upstream,
        "observer_activation",
    )
    http(
        base,
        "/admin/activate/" + registration,
        method="POST",
        auth=auth,
        trust=trust,
        body={"config": cfg, "upstream": upstream},
    )
    return {}


def existing(s: Session, agents: list[Agent], files: dict[str, Json]) -> None:
    """Verify scoped observer tokens without spending inference quota.

    Parameters
    ----------
    s
        Active session.
    agents
        Members to inspect or bind.
    files
        Mutable per-agent export files map.
    """
    spec = s.request.services["observer"]
    grants = s.inputs("observer").get("agents", {})
    seen: set[str] = set()
    for agent in agents:
        if not agent.observer:
            continue
        aid = agent.agent_id
        token = grants.get(aid, {}).get("token")
        require(
            isinstance(token, str) and token and token not in seen,
            "missing_observer_grant",
        )
        seen.add(token)
        reply = http(
            consumer(s, "observer"),
            "/models",
            auth="Bearer " + token,
            trust=s.trust("observer"),
        )
        require(
            isinstance(reply, dict) and isinstance(reply.get("data"), list),
            "observer_api",
        )
        s.observe("token/" + aid, aid, parent=spec.native_id, secret=True)
        files[aid].update(
            {
                "model-token": token,
                "model.json": {
                    "base_url": spec.endpoint,
                    "token_file": agent.worker_dir + "/.heming/model-token",
                },
            }
        )
