"""Configuration activation, native binding checks, and disruption guards."""

from __future__ import annotations

import json
import os
import time

from heming.support import (
    BUILTIN_SUPPORT_SERVICES,
    TEST_ACCOUNT,
    Agent,
    resolve_service_plugin,
)

from . import forgejo, git, observer
from .native import administrator, http, origin, private_token
from .session import Json, Session, private_write, require, sha


def _admin(s: Session, name: str, path: str) -> Json:
    return dict(
        http(
            origin(s, name),
            "/admin/" + path + "/" + s.paths.registration_id,
            auth=private_token(s, name)
            if s.request.services[name].mode == "attach"
            else "Bearer " + administrator(s, name)[1],
            trust=s.trust(name),
        )
    )


def safe_to_change(s: Session) -> None:
    """Invoke disruption guards registered by active extension service plugins.

    Parameters
    ----------
    s
        Current run session.
    """
    for name in sorted(s.services):
        if name in BUILTIN_SUPPORT_SERVICES:
            continue
        plugin = resolve_service_plugin(name, s.request.services[name].kind)
        guard = getattr(plugin, "safe_to_change", None)
        if callable(guard):
            previous = s.service
            s.service = name
            try:
                guard(s)
            finally:
                s.service = previous


def _accounts(s: Session) -> list[Agent]:
    if s.service == "observer":
        return [a for a in s.request.agents if a.observer]
    return list(s.request.agents)


def _retired(s: Session) -> set[str]:
    return s.withdrawn()


def _settings(s: Session, rev: str, create: bool) -> Json:
    name = s.service
    provider = s.request.services[name]
    cfg: Json = {
        "revision": rev,
        "run_id": s.request.run_id,
        "agents": [],
        "credential_ref": provider.credential_ref,
        "upstream_url": provider.upstream_url,
        "request_limit": provider.request_limit,
    }
    retired = _retired(s)
    for a in _accounts(s):
        aid = a.agent_id
        if aid in retired:
            continue
        key = "token/" + aid
        cfg["agents"].append({"agent_id": aid, "token": s.password(key, create)})
    return cfg


def revision(s: Session) -> str:
    """Resolve a configuration revision, including any explicitly retired members.

    Parameters
    ----------
    s
        Run session.

    Returns
    -------
    str
        Deterministic activation identity.
    """
    retired = sorted(s.withdrawn().intersection(a.agent_id for a in _accounts(s)))
    return (
        sha(json.dumps([s.request.revision, retired]).encode())
        if retired
        else s.request.revision
    )


def configure(s: Session, agents: list[Agent], files: dict[str, Json]) -> None:
    """Publish a complete revision and verify effective native scopes.

    Built-in ``observer`` configuration is handled directly; any other
    configured service delegates to its registered ``ServiceProviderPlugin``.

    Parameters
    ----------
    s
        Active session with ``s.service`` set.
    agents
        Selected members.
    files
        Private client material map under construction.
    """
    name = s.service
    provider = s.request.services[name]
    if name != "observer":
        plugin = resolve_service_plugin(name, provider.kind)
        require(plugin is not None, "unknown_provider")
        assert plugin is not None
        if s.command == "retire":
            # Only the run finalizer may retire the whole provider.
            require(len(agents) == 1, "retirement_scope")
            plugin.retire(s, agents[0])
        elif s.applying:
            plugin.reconcile(s, agents, files)
        else:
            plugin.verify(s, agents, files)
            if s.command == "export" and not s.receipt.pending:
                plugin.export(s, agents, files)
        return
    if s.existing:
        if s.command != "retire":
            observer.existing(s, agents, files)
        return
    rev = revision(s)
    key = "activation/" + rev
    s.step = key
    status = s.control("status", name)["services"][name]
    existing = status.get("revision")
    active = existing == rev and status["status"] == "healthy"
    known = s.lookup(key)
    fresh = not s.db.execute(
        "SELECT 1 FROM resources WHERE service=? AND key LIKE 'activation/%' AND status='ready'",
        (name,),
    ).fetchone()
    path = s.paths.data / name / "revisions" / rev / "config.json"
    mutate = s.applying or s.command == "retire"
    if not active:
        if not mutate:
            s.receipt.pending.append(f"{name}/{key}")
            return
        if s.command != "retire":
            require(
                {a.agent_id for a in agents}
                == {a.agent_id for a in s.request.agents} - s.withdrawn(),
                "full_roster_required",
            )
        if not existing and s.command == "retire":
            # Retirement must never initialize an unprovisioned service or
            # issue fresh client tokens to other members.
            require(fresh and not known, "unknown_activation")
            return
        if existing and existing != rev:
            previous = s.lookup("activation/" + str(existing))
            require(previous and previous[0] == "ready", "unknown_activation")
            safe_to_change(s)
            old = json.loads(
                (path.parent.parent / str(existing) / "config.json").read_text()
            )
            previous_members = {
                r["agent_id"] for r in old["agents"] if not r.get("retired")
            }
            requested_members = {a.agent_id for a in _accounts(s)}
            require(previous_members <= requested_members, "implicit_retirement")
            if s.command == "retire":
                require(
                    requested_members - _retired(s) <= previous_members,
                    "retirement_scope",
                )
            for member in old["agents"]:
                aid = member["agent_id"]
                if aid not in _retired(s):
                    require(
                        s.password("token/" + aid) == member["token"],
                        "credential_conflict",
                    )
        if not known:
            s.db.execute(
                "INSERT INTO resources VALUES (?,?,?,'intent',NULL,NULL,NULL,'')",
                (name, key, s.request.revision),
            )
        s.wrote = True
        cfg = _settings(s, rev, create=not known or known[0] == "intent")
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.exists():
            require(json.loads(path.read_text()) == cfg, "configuration_conflict")
        else:
            private_write(path, json.dumps(cfg).encode())
        s.control("activate", name, rev)
        status = s.control("status", name)["services"][name]
        require(
            status["status"] == "healthy" and status.get("revision") == rev,
            "activation_failed",
        )
    else:
        require(known, "unknown_activation")
        cfg = _settings(s, rev, create=False)
        require(json.loads(path.read_text()) == cfg, "configuration_conflict")
    loaded = _admin(s, name, "bindings")
    expected = {
        r["agent_id"]: sha(r["token"].encode())
        for r in cfg["agents"]
        if not r.get("retired")
    }
    actual = {r["agent_id"]: r["token_sha256"] for r in loaded["agents"]}
    require(
        loaded["revision"] == rev
        and actual == expected
        and len(actual) == len(loaded["agents"]),
        "binding_revision",
    )
    s.note(key, rev)
    for a in agents:
        aid = a.agent_id
        if not a.observer or aid in s.withdrawn():
            continue
        s.step = "token/" + aid
        token = s.password(s.step)
        private = a.worker_dir + "/.heming/"
        data = files[aid]
        data["model-token"] = token
        data["model.json"] = {
            "base_url": provider.client_url("observer"),
            "token_file": private + "model-token",
        }
        s.note(
            s.step,
            aid,
            parent=rev,
            secret=True,
        )
    if mutate:
        s.db.execute(
            "UPDATE resources SET status='ready',native=? WHERE service=? AND key=?",
            (rev, name, key),
        )


def handoff_confirmed(s: Session, *, for_change: bool = False) -> Json:
    """Verify a sealed ``handoff.json`` and matching ``activation.json`` receipt.

    Parameters
    ----------
    s
        Active registration session.
    for_change
        When ``True``, also require the activation proof to be at most 60
        seconds old.

    Returns
    -------
    dict of str to Any
        Verified activation receipt payload.
    """
    path = s.paths.state / "activation.json"
    handoff = s.paths.state / "handoff.json"
    for item in (handoff, path):
        require(
            item.resolve() == item
            and item.is_file()
            and item.stat().st_mode & 0o077 == 0,
            "missing_activation",
        )
    proof = json.loads(path.read_bytes())
    body = handoff.read_bytes()
    request = json.loads(body)
    expected = {
        "schema_version": 1,
        "registration_id": s.paths.registration_id,
        "run_id": s.request.run_id,
        "generation": s.paths.generation,
        "revision": s.request.revision,
        "nonce": request["nonce"],
    }
    require(
        all(
            proof.get(key) == value == request.get(key)
            for key, value in expected.items()
        )
        and proof["handoff_sha256"] == sha(body),
        "activation_identity",
    )
    if for_change:
        require(0 <= time.time() - path.stat().st_mtime <= 60, "stale_admission")
    return dict(proof)


def _mirrors(s: Session) -> Json:
    if s.git not in s.services:
        return dict(_git_handoff(s)["mirrors"])
    provider = s.request.services[s.git]
    adapter = git if provider.provisioning == "existing" else forgejo
    return {
        a.agent_id: adapter.mirror(s, a) for a in [*s.request.agents, s.test_account]
    }


def _git_handoff(s: Session) -> Json:
    path = s.paths.state / "git-handoff.json"
    require(
        path.resolve() == path
        and path.is_file()
        and path.stat().st_nlink == 1
        and not path.stat().st_mode & 0o077,
        "missing_git_handoff",
    )
    handoff = json.loads(path.read_bytes())
    require(
        handoff["registration"] == s.request.registration_id
        and handoff["revision"] == s.request.revision
        and handoff["generation"] == s.paths.generation
        and handoff["git"] == s.git
        and set(handoff["mirrors"])
        == {TEST_ACCOUNT, *(a.agent_id for a in s.request.agents)}
        and set(handoff["test"]) == {"git.json", "git-credential.json"},
        "git_handoff_identity",
    )
    return dict(handoff)


def publish_git(s: Session, private: Json) -> None:
    """Publish read-only Git mirrors and reference login for a split executor.

    Parameters
    ----------
    s
        Active Git executor session.
    private
        Verified reference account Git inputs.
    """
    path = s.paths.state / "git-handoff.json"
    mirror = _mirrors(s)
    body = {
        "registration": s.request.registration_id,
        "generation": s.paths.generation,
        "revision": s.request.revision,
        "git": s.git,
        "mirrors": mirror,
        "test": private,
    }
    if path.exists():
        require(_git_handoff(s) == body, "git_handoff_conflict")
    else:
        private_write(path, json.dumps(body, sort_keys=True).encode())
        owner = s.paths.state.stat()
        os.chown(path, owner.st_uid, owner.st_gid)


def test_git(s: Session) -> Json:
    """Select reference Git inputs from the sealed handoff in a split deployment.

    Parameters
    ----------
    s
        Active session reading a staged Git handoff.

    Returns
    -------
    dict of str to Any
        Reference Git settings with resolved credential path.
    """
    settings = dict(_git_handoff(s)["test"])
    settings["git.json"]["credential_file"] = (
        s.test_account.worker_dir + "/git-credential.json"
    )
    return settings
