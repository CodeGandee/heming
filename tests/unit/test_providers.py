"""Unit tests for Heming core providers, plugin delegation, and lifecycle reconciliation."""

from __future__ import annotations

import json
import shutil
import ssl
import subprocess
from collections.abc import Iterator, Mapping, MutableMapping, Sequence
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any
from urllib.parse import unquote

import pytest

from heming.plugins import (
    BaseServiceProviderPlugin,
    PluginRegistry,
    ServiceKindSpec,
    get_registry,
    reset_registry,
    set_registry,
)
from heming.providers import activation, database, engine, forgejo, native, observer
from heming.providers.session import (
    Blocked,
    Json,
    Paths,
    Session,
    journal,
    private_write,
    sha,
)
from heming.support import ExportIndex, Receipt, Request, revision_for


@pytest.fixture(autouse=True)
def _clean_registry() -> Iterator[None]:
    reset_registry()
    set_registry(PluginRegistry(include_builtins=True))
    yield
    reset_registry()


def _make_paths(tmp_path: Path, raw: Json, *, services: set[str] | None = None) -> Paths:
    raw["revision"] = revision_for(raw)
    paths = Paths(
        tmp_path,
        tmp_path / "request.json",
        raw["registration_id"],
        tmp_path,
        generation=1,
        service_names=frozenset(services) if services is not None else None,
    )
    paths.state.mkdir(parents=True, exist_ok=True)
    paths.exports.mkdir(exist_ok=True)
    (tmp_path / "secrets").mkdir(mode=0o700, exist_ok=True)
    private_write(paths.request, json.dumps(raw).encode())
    return paths


def _git(root: Path, *args: str) -> str:
    return subprocess.check_output(
        [
            "git",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@fleet.test",
            *args,
        ],
        text=True,
        cwd=root,
    ).strip()


class _FakeForgejo:
    """In-memory Forgejo REST server backed by real bare Git repositories."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.users: dict[str, Json] = {}
        self.repos: dict[str, Json] = {}
        self.rules: dict[str, list[Json]] = {}
        self.credentials: dict[str, str] = {}
        self.grants: dict[tuple[str, str], str] = {}

    def __call__(self, s: Session, path: str, **kw: Any) -> object:
        del s
        method = kw.get("method", "GET")
        body = kw.get("body", {})
        if path == "/admin/users":
            user = body["username"]
            assert user not in self.users
            self.users[user] = {
                "id": len(self.users) + 1,
                "login": user,
                "is_admin": False,
            }
            self.credentials[forgejo.basic((user, body["password"]))] = user
            return {}
        if path == "/user":
            row = self.users[self.credentials[kw["auth"]]]
            return None if row.get("prohibit_login") else row
        if path.startswith("/users/"):
            return self.users.get(path.split("/")[-1])
        if path.startswith("/admin/users/"):
            self.users[path.split("/")[-1]].update(body)
            return {}
        if path == "/user/repos":
            slug = body["name"]
            assert slug not in self.repos and body["private"]
            self.repos[slug] = {
                "id": len(self.repos) + 1,
                "full_name": "operator/" + slug,
                **body,
            }
            _git(
                self.root,
                "init",
                "--bare",
                "--initial-branch=" + body["default_branch"],
                "operator/" + slug + ".git",
            )
            self.rules[slug] = []
            return {}
        parts = unquote(path).split("/")
        assert parts[1:3] == ["repos", "operator"]
        name = parts[3]
        if len(parts) == 4:
            return self.repos.get(name)
        if parts[4] == "collaborators":
            key = (name, parts[5])
            if method == "PUT":
                self.grants[key] = body["permission"]
            elif method == "DELETE":
                del self.grants[key]
            return {"permission": self.grants[key]} if key in self.grants else None
        if parts[4] == "branch_protections":
            if method == "POST":
                self.rules[name].append(body)
            return self.rules[name]
        assert parts[4] == "branches"
        target = self.root / "operator" / (name + ".git")
        if method == "POST":
            _git(target, "branch", body["new_branch_name"], body["old_branch_name"])
            return {}
        ref = "/".join(parts[5:])
        sha1 = _git(target, "branch", "--format=%(objectname)", "--list", ref)
        return {"name": ref, "commit": {"id": sha1}} if sha1 else None


def test_plugin_provider_full_lifecycle_and_disruption_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Engine delegates preflight, reconcile, verify, export, safe_to_change, and retire to plugins."""
    events: list[tuple[str, str]] = []
    busy = {"active": False}

    class TelemetryStorePlugin(BaseServiceProviderPlugin):
        def __init__(self) -> None:
            super().__init__(
                ServiceKindSpec(
                    kind="telemetry_store",
                    service_names=("telemetry",),
                    allowed_schemes=frozenset({"http", "https"}),
                    support_service_name="telemetry",
                    internal_port=18910,
                    client_port=8910,
                    configured=True,
                )
            )

        def preflight(self, session: Any, agents: Sequence[Any]) -> None:
            events.append(("preflight", str(len(agents))))

        def safe_to_change(self, session: Any) -> None:
            events.append(("safe_to_change", session.command))
            if busy["active"]:
                raise Blocked(
                    "outstanding_job", retryable=True, job_id="job-9", owner="ada"
                )

        def reconcile(
            self,
            session: Any,
            agents: Sequence[Any],
            files: MutableMapping[str, dict[str, Any]],
        ) -> None:
            events.append(("reconcile", session.command))
            for agent in agents:
                token = session.password("token/" + agent.agent_id, True)
                files[agent.agent_id]["telemetry.json"] = {
                    "endpoint": session.request.services["telemetry"].endpoint,
                    "token_file": agent.worker_dir + "/.heming/telemetry-token",
                }
                files[agent.agent_id]["telemetry-token"] = token
                session.note("token/" + agent.agent_id, agent.agent_id, secret=True)

        def verify(
            self,
            session: Any,
            agents: Sequence[Any],
            files: Mapping[str, dict[str, Any]],
        ) -> None:
            events.append(("verify", session.command))
            for agent in agents:
                session.note("token/" + agent.agent_id, agent.agent_id, secret=True)

        def export(
            self,
            session: Any,
            agents: Sequence[Any],
            files: MutableMapping[str, dict[str, Any]],
        ) -> dict[str, Any]:
            events.append(("export", session.command))
            return {"count": len(agents)}

        def retire(self, session: Any, agent: Any | None = None) -> None:
            events.append(("retire", agent.agent_id if agent else "run"))

    get_registry(load_entrypoints=False).register_service_provider(
        TelemetryStorePlugin()
    )
    monkeypatch.setattr(
        Session,
        "control",
        lambda self, command, name, *args: {
            "services": {
                name: {"status": "healthy", "revision": self.request.revision}
            }
        },
    )

    raw: Json = {
        "schema_version": 2,
        "fleet_id": "open-research",
        "run_id": "run-42",
        "registration_id": "b" * 24,
        "services": {
            "telemetry": {
                "mode": "provision",
                "owner": "run",
                "endpoint": "http://support:8910",
                "extensions": {"retention": "7d"},
            }
        },
        "agents": [
            {
                "agent_id": "ada",
                "worker_dir": "/work/ada",
                "persona_name": "Ada",
                "persona_summary": "Algorithm specialist",
                "role": "researcher",
                "team": "alpha",
                "allowed_cross_team_channels": ["commons"],
            },
            {
                "agent_id": "lin",
                "worker_dir": "/work/lin",
                "persona_name": "Lin",
                "persona_summary": "Verification specialist",
                "role": "reviewer",
                "team": "beta",
                "allowed_cross_team_channels": ["commons"],
            },
        ],
    }
    paths = _make_paths(tmp_path, raw)

    assert engine.execute("prepare", "run", paths).outcome == "ok"
    activated = engine.execute("activate", "run", paths)
    assert activated.outcome == "ok" and activated.export is not None

    index_path = paths.exports / activated.export.path
    manifest = ExportIndex.model_validate_json(index_path.read_bytes())
    assert manifest.agents == ["ada", "lin"]
    ada_dir = index_path.parent / "agents/ada"
    peers_doc = json.loads((ada_dir / "peers.json").read_bytes())
    assert peers_doc["peers"] == ["lin"]
    assert peers_doc["directory"][0]["persona_name"] == "Lin"
    assert peers_doc["directory"][0]["team"] == "beta"
    assert peers_doc["directory"][0]["same_team"] is False
    assert json.loads((ada_dir / "telemetry.json").read_bytes()) == {
        "endpoint": "http://support:8910",
        "token_file": "/work/ada/.heming/telemetry-token",
    }

    # Disruption guard blocks retire and restart when active work exists.
    busy["active"] = True
    blocked_retire = engine.execute("retire", "agent:ada", paths)
    assert blocked_retire.outcome == "blocked"
    assert blocked_retire.errors[0].code == "outstanding_job"
    assert blocked_retire.errors[0].job_id == "job-9"

    blocked_restart = engine.execute("restart", "service:telemetry", paths)
    assert blocked_restart.outcome == "blocked"
    assert blocked_restart.errors[0].code == "outstanding_job"

    # Once drained, retirement succeeds cleanly.
    busy["active"] = False
    assert engine.execute("retire", "agent:ada", paths).outcome == "ok"
    assert [target for op, target in events if op == "retire"] == ["ada"]
    assert engine.execute("retire", "agent:ada", paths).outcome == "ok"
    assert engine.execute("retire", "run", paths).outcome == "ok"
    assert ("preflight", "2") in events
    assert ("reconcile", "prepare") in events
    assert ("verify", "activate") in events
    assert ("export", "activate") in events
    assert [target for op, target in events if op == "retire"] == ["ada", "lin", "run"]


def test_forgejo_managed_lifecycle_and_retirement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Forgejo reconciles seeded repos, protected branches, and retirement cleanly."""
    source = tmp_path / "seed"
    source.mkdir()
    _git(source, "init", "--initial-branch=main")
    _git(source, "commit", "--allow-empty", "-m", "initial seed")
    seed_commit = _git(source, "rev-parse", "HEAD")
    bundle = tmp_path / "seed.bundle"
    _git(source, "bundle", "create", str(bundle), "main")

    raw: Json = {
        "schema_version": 2,
        "fleet_id": "systems",
        "run_id": "run-1",
        "registration_id": "c" * 24,
        "services": {
            "forgejo": {
                "mode": "provision",
                "owner": "run",
                "endpoint": "http://support:3000",
                "repository": "workspace",
                "default_branch": "main",
                "protected_branches": ["main", "release"],
            }
        },
        "agents": [
            {
                "agent_id": "a",
                "worker_dir": "/work/a",
                "git_account": "a",
                "branch": "agents/a",
            },
            {
                "agent_id": "b",
                "worker_dir": "/work/b",
                "git_account": "b",
                "branch": "agents/b",
            },
        ],
        "seed": {
            "path": "/etc/heming/config/seed.bundle",
            "commit": seed_commit,
            "sha256": sha(bundle.read_bytes()),
        },
    }
    paths = _make_paths(tmp_path, raw)
    (tmp_path / "config").mkdir()
    (tmp_path / "config/seed.bundle").write_bytes(bundle.read_bytes())

    server = _FakeForgejo(tmp_path)
    monkeypatch.setattr(forgejo, "_api", server)
    monkeypatch.setattr(
        forgejo, "administrator", lambda *_: ("operator", "admin-secret")
    )
    monkeypatch.setattr(forgejo, "origin", lambda *_: str(tmp_path))
    monkeypatch.setattr(
        Session,
        "control",
        lambda self, command, name: {"services": {name: {"status": "healthy"}}},
    )

    applied = engine.execute("apply", "run", paths)
    assert applied.outcome == "ok", applied
    exported = engine.execute("export", "run", paths)
    assert exported.outcome == "ok" and exported.export is not None

    agent_a = (paths.exports / exported.export.path).parent / "agents/a"
    git_cfg = json.loads((agent_a / "git.json").read_bytes())
    git_cred = json.loads((agent_a / "git-credential.json").read_bytes())
    assert git_cfg["branch"] == "agents/a"
    assert git_cfg["credential_file"] == "/work/a/.heming/git-credential.json"
    assert git_cred["username"].startswith("heming")
    assert "admin-secret" not in applied.model_dump_json()

    # Push work on agent a's branch, then verify and retire a while preserving history.
    slug = f"{raw['registration_id']}-workspace"
    work = tmp_path / "clone-a"
    _git(tmp_path, "clone", "--branch", "agents/a", f"operator/{slug}.git", "clone-a")
    _git(work, "commit", "--allow-empty", "-m", "worker progress")
    commit = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "origin", "HEAD:refs/heads/agents/a")

    assert engine.execute("verify", "run", paths).outcome == "ok"
    assert engine.execute("retire", "agent:a", paths).outcome == "ok"
    assert server.users[git_cred["username"]]["prohibit_login"] is True
    assert _git(tmp_path / f"operator/{slug}.git", "rev-parse", "agents/a") == commit


def test_standalone_postgres_lifecycle_and_drift_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Standalone PostgreSQL service checks, provisions, detects drift, and retires."""
    raw: Json = {
        "schema_version": 2,
        "fleet_id": "analytics",
        "run_id": "run-db",
        "registration_id": "d" * 24,
        "services": {
            "postgres": {
                "mode": "attach",
                "provisioning": "existing",
                "owner": "dba",
                "native_id": "pg-primary",
                "endpoint": "postgresql://db.example.test:5432",
                "database": "workspace_db",
                "trust_ref": "db-ca",
                "credential_ref": "/etc/heming/secrets/pg",
            }
        },
        "agents": [
            {"agent_id": "a", "worker_dir": "/work/a"},
        ],
    }
    paths = _make_paths(tmp_path, raw)
    private_write(paths.data / "secrets/db-ca", b"fixture-ca")
    private_write(
        paths.data / "secrets/pg",
        b'{"user":"heming_reader","password":"secret-db-password","dbname":"workspace_db"}',
    )

    proof = {"value": "100|200|t|t|t"}

    def fake_query(settings: Json, statement: str) -> str:
        assert settings["sslmode"] == "verify-full"
        assert settings["host"] == "db.example.test"
        assert settings["port"] == 5432
        return proof["value"]

    monkeypatch.setattr(database, "_query", fake_query)

    prepared = engine.execute("prepare", "run", paths)
    assert prepared.outcome == "ok", prepared
    assert "secret-db-password" not in prepared.model_dump_json()

    # Drift between prepare and activate is caught on live re-check.
    proof["value"] = "100|999|t|t|t"
    drifted = engine.execute("activate", "run", paths)
    assert drifted.outcome == "blocked"
    assert drifted.errors[0].code == "binding_conflict"

    # Matching live OIDs pass activation and export cleanly.
    proof["value"] = "100|200|t|t|t"
    activated = engine.execute("activate", "run", paths)
    assert activated.outcome == "ok" and activated.export is not None
    pg_resources = {
        r.key: r.native_id
        for r in activated.resources
        if r.service == "postgres" and r.key != "service"
    }
    assert pg_resources == {"db-role": "100", "database": "200"}

    # Retirement detaches the external role cleanly.
    retired = engine.execute("retire", "run", paths)
    assert retired.outcome == "ok"
    assert any(
        r.service == "postgres" and r.key == "db-role" and r.state == "retired"
        for r in retired.resources
    )


def test_handoff_confirmed_integrity(tmp_path: Path) -> None:
    """Sealed handoff and activation receipts verify identity, generation, nonce, and digest."""
    raw: Json = {
        "schema_version": 2,
        "fleet_id": "fleet-1",
        "run_id": "run-1",
        "registration_id": "e" * 24,
        "services": {
            "forgejo": {
                "mode": "attach",
                "owner": "shared",
                "endpoint": "https://git.example.test",
                "native_id": "ext-git",
            }
        },
    }
    paths = _make_paths(tmp_path, raw)
    req = Request.model_validate(raw)
    with journal(paths, req, True) as db:
        session = Session(req, paths, db, "verify", Receipt())
        handoff = {
            "schema_version": 1,
            "registration_id": req.registration_id,
            "generation": 1,
            "nonce": "nonce-1234",
            "run_id": "run-1",
            "revision": req.revision,
        }
        raw_handoff = json.dumps(handoff).encode()
        private_write(paths.state / "handoff.json", raw_handoff)
        with pytest.raises(Blocked, match="missing_activation"):
            activation.handoff_confirmed(session)

        proof = {**handoff, "handoff_sha256": sha(raw_handoff)}
        private_write(
            paths.state / "activation.json",
            json.dumps({**proof, "nonce": "wrong"}).encode(),
        )
        with pytest.raises(Blocked, match="activation_identity"):
            activation.handoff_confirmed(session)

        private_write(paths.state / "activation.json", json.dumps(proof).encode())
        assert activation.handoff_confirmed(session, for_change=True) == proof


def test_native_http_trust_and_redirect_rejection(tmp_path: Path) -> None:
    """Unknown CAs and cross-origin discovery redirects fail closed."""
    if not shutil.which("openssl"):
        pytest.skip("openssl required for disposable TLS certificates")
    cert = tmp_path / "server.crt"
    key = tmp_path / "server.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-subj",
            "/CN=test.invalid",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    key.chmod(0o600)

    class Handler(SimpleHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/prefix/move":
                self.send_response(302)
                self.send_header("Location", "https://foreign.invalid/steal")
                self.end_headers()
                return
            if self.path == "/prefix/ok":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            del format, args

    with ThreadingHTTPServer(
        ("127.0.0.1", 0), partial(Handler, directory=str(tmp_path))
    ) as server:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"https://127.0.0.1:{server.server_port}/prefix"
            with pytest.raises(Blocked, match="provider_trust"):
                native.http(base, "/ok")
            assert native.http(base, "/ok", trust=cert) == {"ok": True}
            with pytest.raises(Blocked, match="jmap_redirect"):
                native.http(base, "/move", trust=cert, discovery=True)
        finally:
            server.shutdown()
            thread.join(5)


def test_observer_existing_grants_export_under_heming_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Existing observer tokens are verified without inference spend and exported under .heming."""
    raw: Json = {
        "schema_version": 2,
        "fleet_id": "fleet-obs",
        "run_id": "run-1",
        "registration_id": "f" * 24,
        "services": {
            "observer": {
                "mode": "attach",
                "provisioning": "existing",
                "owner": "ops",
                "native_id": "obs-1",
                "endpoint": "https://models.example.test/v1",
                "credential_ref": "/etc/heming/secrets/obs",
            }
        },
        "agents": [
            {"agent_id": "a", "worker_dir": "/work/a", "observer": True},
        ],
    }
    paths = _make_paths(tmp_path, raw)
    private_write(
        paths.data / "secrets/obs",
        json.dumps({"agents": {"a": {"token": "sample-observer-token-1234"}}}).encode(),
    )
    monkeypatch.setattr(
        observer,
        "http",
        lambda url, path, **kw: {"data": [{"id": "model-1"}]},
    )

    assert engine.execute("apply", "run", paths).outcome == "ok"
    exported = engine.execute("export", "run", paths)
    assert exported.outcome == "ok" and exported.export is not None
    agent_dir = (paths.exports / exported.export.path).parent / "agents/a"
    assert (agent_dir / "model-token").read_text() == "sample-observer-token-1234"
    assert json.loads((agent_dir / "model.json").read_bytes()) == {
        "base_url": "https://models.example.test/v1",
        "token_file": "/work/a/.heming/model-token",
    }
