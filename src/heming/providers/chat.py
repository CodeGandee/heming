"""Stock native membership and separate signed client enrollment."""

from __future__ import annotations

import json
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any

from heming.support import OPERATOR, Agent

from . import chat_admin, chat_keys
from .native import consumer, http, identity, origin, private_token
from .session import Json, Missing, Session, private_write, require


def _web(s: Session, path: str, **options: Any) -> Json:
    url = origin(s, "cccc")
    if s.request.services["cccc"].mode == "attach":
        options["auth"] = private_token(s, "cccc")
    trust = s.trust("cccc") if s.request.services["cccc"].mode == "attach" else None
    result = http(url, path, trust=trust, **options)
    require(
        isinstance(result, dict)
        and result.get("ok") is True
        and isinstance(result.get("result"), dict),
        "invalid_cccc_response",
    )
    return dict(result["result"])


def preflight(s: Session) -> None:
    """Verify independent native and signed gateway administration before writes.

    Parameters
    ----------
    s
        Managed or existing CCCC registration session.
    """
    if s.existing:
        bundled = bool(s.request.services["cccc"].installation_id)
        identity_reply = http(
            chat_admin.LOCAL_GATEWAY if bundled else consumer(s, "cccc"),
            "/v1/cccc/identity",
            trust=None if bundled else s.trust("cccc"),
        )
        require(
            isinstance(identity_reply, dict)
            and identity_reply.get("service_id") == chat_admin.pin(s)["service_id"]
            and identity_reply.get("protocol_version") == 1
            and identity_reply.get("incarnation"),
            "invalid_cccc_response",
        )
        return
    access = _web(s, "/api/v1/web_access/session").get("web_access_session", {})
    remote = s.request.services["cccc"].mode == "attach"
    require(
        access.get("is_admin") is True
        and (
            not remote
            or (
                access.get("principal_kind") == "token"
                and access.get("bootstrap_required") is False
            )
        ),
        "chat_admin_permission",
    )
    ping = _web(s, "/api/v1/ping")
    require(
        ping.get("daemon", {}).get("ipc_v") == 1
        and ping.get("web", {}).get("read_only") is False
        and isinstance(_web(s, "/api/v1/groups").get("groups"), list),
        "chat_native_capability",
    )
    chat_admin.gateway(s)


def _marker(s: Session, key: str, create: bool = False) -> str:
    path = s.credential("marker/" + key, create)
    if create and not path.exists():
        private_write(path, secrets.token_hex(16).encode())
    require(
        path.resolve() == path and path.is_file() and not path.stat().st_mode & 0o077,
        "ownership_conflict",
    )
    return path.read_text()


def group(s: Session, namespace: str) -> str:
    """Reconcile a private native group with a run-specific creation marker.

    Parameters
    ----------
    s
        Run session.
    namespace
        Logical group name.

    Returns
    -------
    str
        Verified native group identifier.
    """
    key = "group/" + namespace
    target = s.request.services["cccc"].groups[namespace]
    if s.existing:
        return s.observe(key, target)
    title = identity(s, "group/" + target)

    def inspect() -> str | None:
        found = [
            row for row in _web(s, "/api/v1/groups")["groups"] if row["title"] == title
        ]
        require(len(found) <= 1, "ambiguous_group")
        if not found:
            return None
        require(found[0].get("topic") == _marker(s, key), "ownership_conflict")
        gid = found[0]["group_id"]
        require(re.fullmatch(r"[A-Za-z0-9_-]+", gid), "invalid_cccc_response")
        return str(gid)

    return s.ensure(
        key,
        inspect,
        lambda: _web(
            s,
            "/api/v1/groups",
            method="POST",
            body={"title": title, "topic": _marker(s, key, True)},
        ),
    )


def _group_generation(s: Session, gid: str) -> str:
    native = _web(s, f"/api/v1/groups/{gid}")["group"]
    gen = native.get("generation")
    require(
        native.get("group_id") == gid
        and isinstance(gen, str)
        and gen
        and native.get("state") == "active",
        "cccc_group_conflict",
    )
    return str(gen)


def _actor(s: Session, key: str, actor: str, gid: str, group_generation: str) -> str:
    path = f"/api/v1/groups/{gid}/actors"
    generation = ""

    def inspect() -> str | None:
        nonlocal generation
        rows = [a for a in _web(s, path)["actors"] if a.get("id") == actor]
        if not rows:
            return None
        data = rows[0]
        require(
            len(rows) == 1
            and data.get("title") == _marker(s, key)
            and data.get("enabled") is False
            and data.get("running") is False
            and data.get("runtime") == "custom"
            and data.get("command") == []
            and data.get("pid") is None
            and not any(
                data.get(k)
                for k in ("internal_kind", "profile_id", "external_session_id")
            )
            and isinstance(data.get("generation"), str)
            and data["generation"],
            "actor_conflict",
        )
        generation = data["generation"]
        return actor

    s.ensure(
        key,
        inspect,
        lambda: _web(
            s,
            path,
            method="POST",
            body={
                "actor_id": actor,
                "title": _marker(s, key, True),
                "runtime": "custom",
                "enabled": False,
                "command": [],
            },
        ),
        parent=gid,
        attributes=group_generation,
    )
    return generation


def _worker_keys(s: Session) -> Json:
    path = s.paths.state / "cccc-public.json"
    require(
        path.is_file() and path.resolve() == path and not path.stat().st_mode & 0o077,
        "cccc_public_handoff",
    )
    data: Json = json.loads(path.read_bytes())
    require(
        data.get("registration_id") == s.request.registration_id
        and data.get("revision") == s.request.revision,
        "cccc_registration_conflict",
    )
    return data


def _profile_dir(s: Session, namespace: str) -> Path:
    return s.paths.state / "cccc-profiles" / identity(s, "operator/" + namespace)


def _signer(s: Session, namespace: str) -> Path:
    if s.existing:
        return s.paths.state / "cccc-operators" / (namespace + ".json")
    return _profile_dir(s, namespace) / "signer.json"


def _operator_route(s: Session) -> tuple[str, Path | None]:
    spec = s.request.services["cccc"]
    bundled = spec.mode == "provision" or bool(spec.installation_id)
    if bundled:
        return chat_admin.LOCAL_GATEWAY, None
    return consumer(s, "cccc"), s.trust("cccc")


def _standalone(s: Session, namespace: str, descriptor: Json, signer: Path) -> None:
    endpoint, trust = _operator_route(s)
    directory = _profile_dir(s, namespace)
    profile = directory / "operator.json"

    def prepare(root: Path) -> None:
        chat_keys.install(
            signer,
            descriptor,
            endpoint,
            root / "credential.json",
            profile=root / "operator.json",
            trust=trust,
        )

    if s.applying:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(
            directory.resolve() == directory and not directory.stat().st_mode & 0o077,
            "cccc_profile_permissions",
        )
        prepare(directory)
    elif (
        s.existing
        and s.command in {"plan", "doctor", "status", "show"}
        and not profile.exists()
    ):
        with tempfile.TemporaryDirectory() as scratch:
            prepare(Path(scratch))
            chat_keys.discover(Path(scratch) / "operator.json", descriptor)
        return
    require(profile.resolve() == profile and profile.is_file(), "cccc_profile_missing")
    chat_keys.verify_profile(profile, descriptor, endpoint, trust)
    chat_keys.discover(profile, descriptor)


def _public(s: Session, key: str) -> Json:
    path = s.credential(key)
    require(
        path.resolve() == path and path.is_file() and not path.stat().st_mode & 0o077,
        "cccc_descriptor_missing",
    )
    data: Json = json.loads(path.read_bytes())
    return data


def _enroll(
    s: Session, actor: str, namespace: str, gid: str, signer: Path | None = None
) -> Json:
    op = actor == OPERATOR
    require(op == (signer is not None), "cccc_operator_conflict")
    key = "operator/grant/" + namespace if op else "grant/" + actor
    actor_key = "operator/actor/" + namespace if op else "actor/" + actor
    pin = chat_admin.pin(s)
    previous = s.lookup(key)
    require(not previous or previous[0] in {"intent", "ready"}, "resource_withdrawn")
    if s.existing:
        records = s.inputs("cccc")
        require(set(records) == {"agents", "operators"}, "cccc_existing_format")
        record = records["operators"][namespace] if op else records["agents"][actor]
        require(
            isinstance(record, dict) and set(record) == {"descriptor", "signer_ref"},
            "cccc_existing_format",
        )
        public = (
            chat_keys.public_key(signer) if signer else _worker_keys(s)["keys"][actor]
        )
        descriptor = record["descriptor"]
        chat_keys.validate_descriptor(descriptor, actor, gid, pin, public)
        operator_binding = records["operators"][namespace]["descriptor"]["binding"]
        require(
            operator_binding.get("group_id") == gid
            and operator_binding.get("group_generation")
            == descriptor["binding"]["group_generation"],
            "cccc_group_conflict",
        )
        s.observe(
            actor_key,
            actor,
            parent=gid,
            attributes=descriptor["binding"]["actor_generation"],
        )
        s.observe(
            key,
            descriptor["enrollment_id"],
            parent=gid,
            secret=True,
            attributes=json.dumps(descriptor, sort_keys=True),
        )
    else:
        group_gen = _group_generation(s, gid)
        actor_gen = _actor(s, actor_key, actor, gid, group_gen)
        binding = {
            "binding_id": identity(s, "binding/" + key),
            "group_id": gid,
            "group_generation": group_gen,
            "agent_id": actor,
            "actor_id": actor,
            "actor_generation": actor_gen,
        }
        if not previous and not s.applying:
            s.note(key, None, parent=gid)
            s.receipt.pending.append("cccc/" + key)
            raise Missing
        public = (
            chat_keys.public_key(signer, create=s.applying and previous is None)
            if signer
            else _worker_keys(s)["keys"][actor]
        )
        chat_keys.fingerprint(public)
        gateway = chat_admin.gateway(s)
        if previous is None:
            require(
                binding["binding_id"] not in gateway.bindings
                and identity(s, "enrollment/" + key) not in gateway.clients,
                "ownership_conflict",
            )
            s.db.execute(
                "INSERT INTO resources VALUES ('cccc',?,?,'intent',NULL,?,?,?)",
                (
                    key,
                    s.request.revision,
                    gid,
                    s.credential(key).name,
                    s._signature(gid),
                ),
            )
        else:
            require(previous[2] == s._signature(gid), "binding_conflict")
        s.step = key
        if previous and previous[0] == "ready" and not op:
            old = _public(s, key)
            if old["key_id"] != chat_keys.fingerprint(public):
                _rotate(s, actor, old, public)
        descriptor = gateway.ensure(key, binding, public, op)
        chat_keys.validate_descriptor(descriptor, actor, gid, pin, public)
        require(
            not previous or previous[1] in (None, descriptor["enrollment_id"]),
            "cccc_client_conflict",
        )
        if s.applying:
            if not previous or previous[0] == "intent":
                private_write(
                    s.credential(key, True),
                    json.dumps(descriptor, sort_keys=True).encode(),
                )
            s.db.execute(
                "UPDATE resources SET status='ready', native=?, revision=? WHERE service='cccc' AND key=?",
                (descriptor["enrollment_id"], s.request.revision, key),
            )
        else:
            require(previous and previous[0] == "ready", "cccc_client_unconfirmed")
        s.note(key, descriptor["enrollment_id"], parent=gid, secret=True)
    if s.existing and s.applying and not previous:
        private_write(
            s.credential(key, True), json.dumps(descriptor, sort_keys=True).encode()
        )
    if s.applying or previous:
        require(_public(s, key) == descriptor, "cccc_descriptor_conflict")
    if signer:
        _standalone(s, namespace, descriptor, signer)
    return dict(descriptor)


def _rotate(s: Session, actor: str, old: Json, public: str) -> None:
    change = _worker_keys(s).get("rotations", {}).get(actor, {})
    require(
        s.command == "apply"
        and s.receipt.scope == "agent:" + actor
        and change.get("from") == old["key_id"]
        and change.get("to") == chat_keys.fingerprint(public),
        "cccc_rotation_required",
    )
    from . import exports
    from .activation import safe_to_change

    safe_to_change(s)
    for reference in exports.prior(s):
        root = s.paths.exports / reference
        if (root / "agents" / actor / "chat.json").exists():
            require(root.resolve() == root, "redirected_export")
            root.rename(root.with_name(".rotated-" + secrets.token_hex(16)))
    (s.paths.state / "prepared.json").unlink(missing_ok=True)
    s.db.execute("DELETE FROM resources WHERE service='' AND key='prepared'")
    chat_admin.gateway(s).rotate(old, public)
    private_write(
        s.credential("grant/" + actor),
        json.dumps(
            {**old, "key_id": chat_keys.fingerprint(public)}, sort_keys=True
        ).encode(),
    )


def enroll(s: Session, agent: Agent, group_id: str) -> Json:
    """Return a public selection after checking managed or existing ownership.

    Parameters
    ----------
    s
        Run session.
    agent
        Selected worker.
    group_id
        Verified native group identifier.

    Returns
    -------
    dict of str to Any
        Public ``chat.json`` selection for the worker.
    """
    descriptor = _enroll(s, agent.agent_id, str(agent.chat_group), group_id)
    return {
        **descriptor["binding"],
        **{
            k: descriptor[k]
            for k in (
                "service_id",
                "service_public_key",
                "client_type",
                "enrollment_id",
            )
        },
        "registration_id": s.request.registration_id,
        "revision": s.request.revision,
        "descriptor": descriptor,
        "endpoint": s.request.services["cccc"].endpoint,
        "peers": s.peers(agent, "cccc"),
        "operator": OPERATOR,
    }


def operator(s: Session, namespace: str, group_id: str) -> Json:
    """Prepare a distinct standalone operator for this group.

    Parameters
    ----------
    s
        Active registration session.
    namespace
        Logical group namespace.
    group_id
        Verified native group identifier.

    Returns
    -------
    dict of str to Any
        Verified operator enrollment descriptor.
    """
    signer = _signer(s, namespace)
    if s.existing:
        with chat_keys.executor_signer(signer) as local:
            descriptor = _enroll(s, OPERATOR, namespace, group_id, local)
    else:
        descriptor = _enroll(s, OPERATOR, namespace, group_id, signer)
    s.note(
        "operator/generation/" + namespace,
        descriptor["binding"]["actor_generation"],
        parent=group_id,
    )
    return descriptor


def confirm(s: Session, files: dict[str, Json]) -> None:
    """Prevent publication after intervening revocation, key, or permission changes.

    Parameters
    ----------
    s
        Locked provider session.
    files
        Exact prepared public selections keyed by agent ID.
    """
    s.service = "cccc"
    if s.existing:
        return
    s.step = "confirm_enrollments"
    gateway = chat_admin.gateway(s)
    if s.applying:
        gateway.refresh()
    groups: set[str] = set()
    for route in s.request.operator_routes:
        if route.channel != "cccc" or route.agent_id not in files:
            continue
        selection = files[route.agent_id]["chat.json"]
        descriptor = selection["descriptor"]
        require(
            descriptor == _public(s, "grant/" + route.agent_id),
            "cccc_descriptor_conflict",
        )
        gateway.confirm(descriptor)
        if route.namespace not in groups:
            gateway.confirm(_public(s, "operator/grant/" + route.namespace))
            groups.add(route.namespace)


def retire(s: Session, agent: Agent) -> None:
    """Revoke a managed worker or detach its existing public selection.

    Parameters
    ----------
    s
        Selected registration session.
    agent
        Retiring worker.
    """
    revoke_grant(s, "grant/" + agent.agent_id, agent.agent_id)


def revoke_grant(s: Session, key: str, actor: str) -> None:
    """Recall only owned authority and remove local credentials after confirmation.

    Parameters
    ----------
    s
        Selected session.
    key
        Durable resource key.
    actor
        Intended actor identifier.
    """

    def revoke() -> None:
        descriptor = _public(s, key)
        require(
            descriptor["binding"]["actor_id"] == actor
            and descriptor["binding"]["agent_id"] == actor
            and descriptor["enrollment_id"] == identity(s, "enrollment/" + key)
            and descriptor["binding"]["binding_id"] == identity(s, "binding/" + key),
            "cccc_client_conflict",
        )
        chat_admin.gateway(s).withdraw(descriptor)

    if s.existing:
        s.detach(key)
    else:
        s.revoke(key, revoke)
    if actor == OPERATOR:
        namespace = key.split("/")[-1]
        root = _profile_dir(s, namespace)
        for path in (
            _signer(s, namespace),
            root / "credential.json",
            root / "operator.json",
        ):
            require(path.resolve() == path, "cccc_file_permissions")
            path.unlink(missing_ok=True)
