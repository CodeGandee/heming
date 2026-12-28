"""Reconciliation and CLI contracts, including concurrency, operators, and recovery."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from fixtures.chat_gateway import PIN
from fixtures.chat_gateway import Chat as _Chat
from fixtures.chat_gateway import public as fake_key

from heming.providers import (
    chat,
    chat_keys,
    engine,
    forgejo,
    git,
    mail,
    observer,
    session,
)
from heming.providers.session import Json, Paths, Session, sha
from heming.support import ExportIndex, Receipt, Request, revision_for
from heming.support_installation import installation_alias
from heming_support_mgr import cli

FIXTURES = Path(__file__).parent / "fixtures"


def _invoke(*args: str) -> Any:
    prefix = (
        [] if args[0] in {"status", "doctor", "service", "agent", "team"} else ["run"]
    )
    return CliRunner().invoke(
        cli.main,
        ["--registration", sha(b"research/run-1")[:24], *prefix, *args, "--json"],
    )


def _request(name: str = "two-members") -> Json:
    data: Json = dict(json.loads((FIXTURES / f"{name}.json").read_text()))
    data["registration_id"] = sha(b"research/run-1")[:24]
    data["revision"] = revision_for(data)
    return data


def _save(paths: Paths, data: Json) -> None:
    data["revision"] = revision_for(data)
    paths.request.write_text(json.dumps(data))


@pytest.fixture()
def layout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Paths:
    """Prepare a scratch run independent from host services."""
    paths = Paths(
        tmp_path, tmp_path / "request.json", sha(b"research/run-1")[:24], tmp_path
    )
    paths.state.mkdir()
    paths.exports.mkdir()
    monkeypatch.setenv("HEMING_FLEET_ID", "research")
    monkeypatch.setenv("HEMING_RUN_ID", "run-1")
    monkeypatch.setattr(cli, "_selected", lambda: paths)

    def status(command: str, name: str) -> Json:
        assert command == "status"
        return {"services": {name: {"status": "healthy"}}}

    monkeypatch.setattr(Session, "control", lambda self, *args: status(*args))
    return paths


@pytest.mark.parametrize(
    "invalid",
    [
        "version",
        "legacy_materials",
        "legacy_teams",
        "missing_registration",
        "unknown_chat_group",
        "missing_observer",
        "shared_account",
        "foreign_clone",
        "other_repository",
        "protected_branch",
        "nested_branch",
        "duplicate",
        "peer",
        "disabled",
        "dependency",
        "unknown",
        "branch",
        "owner",
        "identity",
        "revision",
        "scope",
        "overlap",
    ],
)
def test_invalid_before_mutation(layout: Paths, invalid: str) -> None:
    """Invalid requests fail cleanly before creating any state or journal."""
    data = _request()
    a, b = data["agents"]
    match invalid:
        case "version":
            data["schema_version"] = 1
        case "legacy_materials":
            data["materials"] = {"task_contract": "d" * 64}
        case "legacy_teams":
            data["teams"] = [{"team_id": "pair"}]
        case "missing_registration":
            del data["registration_id"]
        case "unknown_chat_group":
            a["chat_group"] = "foreign"
        case "missing_observer":
            a["observer"] = True
        case "shared_account":
            b["git_account"] = a["git_account"]
        case "foreign_clone":
            data["services"]["forgejo"]["clone_url"] = (
                f"http://foreign/{data['registration_id']}-project.git"
            )
        case "other_repository":
            data["services"]["forgejo"]["clone_url"] = (
                f"http://support:3000/{data['registration_id']}-other.git"
            )
        case "protected_branch":
            data["services"]["forgejo"]["protected_branches"] = ["main", "agents/a"]
        case "nested_branch":
            b["branch"] = a["branch"] + "/child"
        case "duplicate":
            b["agent_id"] = "a"
        case "peer":
            b["peers"] = ["x"]
        case "disabled":
            b["mail"] = "stalwart"
        case "dependency":
            data["services"]["cccc"]["dependencies"] = ["stalwart"]
        case "unknown":
            data["unused"] = "private"
        case "branch":
            a["branch"] = "a/../main"
        case "owner":
            data["services"]["forgejo"]["owner"] = "shared"
        case "identity":
            data["registration_id"] = "foreign"
        case "overlap":
            a["worker_dir"] = b["worker_dir"]
    _save(layout, data)
    if invalid == "revision":
        layout.request.write_text(
            layout.request.read_text().replace("/work/a", "/work/x")
        )
    args = ["agent", "apply", "unknown"] if invalid == "scope" else ["apply"]
    result = _invoke(*args)
    assert result.exit_code == 1
    assert Receipt.model_validate_json(result.stdout).outcome == "blocked"
    assert "private" not in result.stdout
    assert not list(layout.state.iterdir())


def test_attach_only(layout: Paths) -> None:
    """Service-only attachments report native metadata without mutating or restarting."""
    data = _request("service-only")
    _save(layout, data)
    for verb in ["doctor", "plan", "apply", "status", "verify", "export"]:
        result = _invoke(verb)
        assert result.exit_code == 0, result.output
        receipt = Receipt.model_validate_json(result.stdout)
        assert receipt.agents == []
        assert receipt.resources[0].owner == "shared"
        assert receipt.resources[0].native_id == "external-git"
    assert engine.execute("restart", "service:forgejo", layout).outcome == "blocked"


@pytest.fixture()
def provider(layout: Paths, monkeypatch: pytest.MonkeyPatch) -> _Chat:
    """Record native CCCC reads and writes."""
    data = _request()
    del data["services"]["forgejo"]
    _save(layout, data)
    backend = _Chat()
    backend.bind(monkeypatch)
    return backend


def test_inspection_and_scoping(layout: Paths, provider: _Chat) -> None:
    """Read-only verbs never write, and partial apply/verify enforce scope."""
    for args in (
        "doctor",
        "status",
        "plan",
        "verify",
        "agent list",
        "agent show a",
        "service list",
        "service status cccc",
        "service verify cccc",
    ):
        result = _invoke(*args.split())
        assert result.exit_code == (1 if args == "verify" else 0)
        Receipt.model_validate_json(result.stdout)
        assert not provider.writes and not list(layout.state.iterdir())
    assert engine.execute("apply", "agent:a", layout).outcome == "ok"
    assert list(provider.grants) == ["a", "admin-operator"]
    assert engine.execute("apply", "run", layout).outcome == "ok"
    assert len(provider.writes) == 10
    data = json.loads(layout.request.read_text())
    data["agents"].pop()
    _save(layout, data)
    assert engine.execute("apply", "run", layout).errors[0].code == "binding_conflict"
    assert len(provider.grants) == 3 and len(provider.writes) == 10


def test_ambiguous_writes_and_concurrency(layout: Paths, provider: _Chat) -> None:
    """Lost replies recover cleanly under concurrent apply invocations."""
    provider.error = "lost-group"
    failed = engine.execute("apply", "run", layout)
    assert failed.outcome == "partial"
    provider.error = ""
    with ThreadPoolExecutor(max_workers=4) as executor:
        receipts = list(
            executor.map(lambda _: engine.execute("apply", "run", layout), range(4))
        )
    assert all(r.outcome == "ok" for r in receipts), receipts
    assert len(provider.groups) == 1 and len(provider.writes) == 10
    provider.groups[0]["group_id"] = "other"
    assert engine.execute("apply", "run", layout).errors[0].code == "identity_conflict"
    assert len(provider.writes) == 10


@pytest.mark.parametrize(
    "failure", ["lost-create", "lost-enroll", "race", "stale-page"]
)
def test_reconcile_lost_write(layout: Paths, provider: _Chat, failure: str) -> None:
    """Gateway mutation failures reconcile idempotently without duplicating grants."""
    provider.error = failure
    provider.page_size = 1
    first = engine.execute("apply", "run", layout)
    if failure.startswith("lost-"):
        assert first.outcome == "partial"
        assert engine.execute("export", "run", layout).export is None
        provider.error = ""
    else:
        assert first.outcome == "ok", first
    assert engine.execute("apply", "run", layout).outcome == "ok"
    assert engine.execute("verify", "run", layout).outcome == "ok"
    assert len(provider.bindings) == len(provider.clients) == 3
    assert provider.writes.count("create") == provider.writes.count("enroll") == 3
    assert sum("generate" in call for call in provider.calls) == 1


@pytest.mark.parametrize(
    "field,value",
    [
        ("command", ["/bin/true"]),
        ("running", True),
        ("enabled", True),
        ("runtime", "codex"),
        ("generation", "reused"),
    ],
)
def test_passive_actor_required(
    layout: Paths, provider: _Chat, field: str, value: object
) -> None:
    """Non-passive or mutated CCCC actors block verification and export."""
    assert engine.execute("apply", "run", layout).outcome == "ok"
    next(iter(provider.actors.values()))[0][field] = value
    assert engine.execute("verify", "run", layout).outcome == "blocked"
    assert engine.execute("export", "run", layout).export is None
    assert len(provider.writes) == 10


def test_exports_rich_peers_and_retirement(layout: Paths, provider: _Chat) -> None:
    """Exports land under .heming/, include rich peer directory, and withdraw on retire."""
    assert engine.execute("apply", "run", layout).outcome == "ok"
    receipt = engine.execute("export", "run", layout)
    assert receipt.export
    index = layout.exports / receipt.export.path
    assert sha(index.read_bytes()) == receipt.export.sha256
    manifest = ExportIndex.model_validate_json(index.read_text())
    assert manifest.agents == ["a", "b"] and len(manifest.files) == 4
    for entry in manifest.files:
        assert "/.heming/" in entry.target
        path = index.parent / entry.path
        assert entry.sha256 == sha(path.read_bytes())
        assert path.stat().st_mode & 0o077 == 0
    peers_doc = json.loads((index.parent / "agents/a/peers.json").read_bytes())
    assert peers_doc["peers"] == ["b"]
    assert peers_doc["directory"][0]["persona_name"] == "Ben"
    assert peers_doc["directory"][0]["role"] == "reviewer"

    first = index.parent / "agents/a/chat.json"
    selection = json.loads(first.read_bytes())
    assert selection["peers"] == ["b"] and selection["agent_id"] == "a"
    assert "private_key" not in first.read_text()
    assert engine.execute("export", "run", layout).export == receipt.export

    assert engine.execute("retire", "agent:a", layout).outcome == "ok"
    assert engine.execute("retire", "agent:a", layout).outcome == "ok"
    assert not first.exists() and not index.exists()
    assert list(provider.grants) == ["b", "admin-operator"]

    peer = engine.execute("export", "agent:b", layout)
    assert peer.export
    b_dir = (layout.exports / peer.export.path).parent / "agents/b"
    assert json.loads((b_dir / "chat.json").read_text())["peers"] == []
    assert json.loads((b_dir / "peers.json").read_text())["directory"] == []


def _payload(layout: Paths, service: str = "cccc") -> Json:
    request = Request.model_validate_json(layout.request.read_bytes())
    return {
        "run_id": request.run_id,
        "revision": request.revision,
        "channel": service,
        "namespace": "pair" if service == "cccc" else request.mail_domain,
    }


def _operator(verb: str, payload: Json, expected: int = 0) -> Json:
    result = CliRunner().invoke(
        cli.main, ["operator", verb, "--json"], input=json.dumps(payload)
    )
    assert result.exit_code == expected, result.output
    assert "token-" not in result.stdout and "secret-should" not in result.stdout
    return dict(json.loads(result.stdout))


def test_operator_directed_delivery_and_inbox(layout: Paths, provider: _Chat) -> None:
    """Operator announces idempotently and observes addressed worker reports."""
    assert engine.execute("apply", "run", layout).outcome == "ok"
    request = _payload(layout)
    send = dict(
        request,
        recipients=["a", "b"],
        operation_id="first",
        notice_id="n",
        text="run-1 notice body",
    )
    assert _operator("send", send)["message_id"] == "sent0"
    assert (
        _operator("send", dict(send, text="altered"), 1)["errors"][0]["code"]
        == "cccc_operation_conflict"
    )
    provider.history.append(
        {
            "id": "report-1",
            "kind": "chat.message",
            "group_id": "g1",
            "by": "a",
            "ts": "time",
            "data": {"to": ["admin-operator"], "text": "x" * 60 + "report"},
        }
    )
    reports = _operator("inbox", request)["messages"]
    assert [m["id"] for m in reports] == ["report-1"]
    assert reports[0]["text"] == "x" * 60 + "report"
    assert engine.execute("retire", "operator", layout).outcome == "ok"


class _Mail:
    def __init__(self) -> None:
        self.users: dict[str, Json] = {}
        self.domain = "fleet.test"
        self.roles = ["inbox", "archive", "sent", "drafts"]
        self.sender = True
        self.submissions: list[Json] = []
        self.rows: dict[str, list[Json]] = {}

    def discovery(self, url: str, path: str, **kwargs: Any) -> Json | None:
        if path:
            assert path == "/.well-known/jmap" and url == "http://127.0.0.1:10080"
            public = "http://support:8080"
        else:
            assert url == "https://mail.test/.well-known/jmap"
            public = "https://mail.test"
        for user in self.users.values():
            if user["credentials"] and kwargs["auth"] == mail.basic(
                (user["name"] + "@" + self.domain, user["credentials"]["0"]["secret"])
            ):
                return {
                    "apiUrl": public + "/jmap",
                    "accounts": {user["id"]: {}},
                    "primaryAccounts": {
                        "urn:ietf:params:jmap:mail": user["id"],
                        "urn:ietf:params:jmap:submission": user["id"],
                    },
                }
        assert kwargs.get("absent") == (401, 403)
        return None

    def __call__(
        self, s: Session, method: str, args: Json, login: tuple[str, str] | None = None
    ) -> Json:
        del s
        if method.startswith("x:"):
            assert login is None
            if method == "x:Domain/query":
                return {"ids": ["domain"] if self.domain else []}
            if method == "x:Domain/get":
                return {"list": [{"name": self.domain, "id": "domain"}]}
            if method == "x:Domain/set":
                self.domain = args["create"]["domain"]["name"]
                return {}
            if method == "x:Account/query":
                return {"ids": list(self.users)}
            if method == "x:Account/get":
                return {"list": list(self.users.values())}
            if method == "x:Account/set":
                if "create" in args:
                    member = args["create"]["member"]
                    assert member["roles"] == {"@type": "User"}
                    key = "id-" + member["name"]
                    self.users[key] = dict(member, id=key)
                else:
                    for key, update in args["update"].items():
                        self.users[key].update(update)
                return {}
            raise AssertionError(method)
        assert login
        account = args["accountId"]
        user = self.users[account]
        assert login == (
            user["name"] + "@" + self.domain,
            user["credentials"]["0"]["secret"],
        )
        if method == "Mailbox/get":
            return {"list": [{"role": r, "id": "box-" + r} for r in self.roles]}
        if method == "Identity/get":
            return {
                "list": [
                    {
                        "email": login[0] if self.sender else "foreign@example.test",
                        "id": "sender-" + account,
                    }
                ]
            }
        if method == "Email/set":
            draft = args["create"]["draft"]
            self.rows.setdefault(account, []).append(
                dict(draft, id="email", receivedAt="now")
            )
            return {"created": {"draft": {"id": "email"}}}
        if method == "EmailSubmission/set":
            assert args["create"]["notice"] == {
                "identityId": "sender-" + account,
                "emailId": "email",
            }
            row = self.rows[account][-1]
            row.update(args["onSuccessUpdateEmail"]["#notice"])
            self.submissions.append(row)
            return {"created": {"notice": {"id": "submission"}}}
        if method == "Email/query":
            return {"ids": [row["id"] for row in self.rows.get(account, [])]}
        if method == "Email/get":
            return {"list": self.rows[account]}
        raise AssertionError(method)


@pytest.fixture()
def online(layout: Paths, monkeypatch: pytest.MonkeyPatch) -> _Mail:
    """Configure a private Stalwart account directory and synthetic JMAP responses."""
    data = _request()
    data["services"] = {
        "stalwart": {
            "mode": "provision",
            "owner": "run",
            "endpoint": "http://support:8080",
        }
    }
    data["operator_mail_address"] = "admin-operator@fleet.test"
    for agent in data["agents"]:
        del agent["chat_group"]
        agent["mail"] = "stalwart"
        agent["mail_address"] = agent["agent_id"] + "@fleet.test"
    _save(layout, data)
    native_mail = _Mail()
    native_mail.domain = ""
    monkeypatch.setattr(mail, "_call", native_mail)
    monkeypatch.setattr(mail, "http", native_mail.discovery)
    return native_mail


def test_operator_mail_sender_and_retirement(layout: Paths, online: _Mail) -> None:
    """Stalwart provisions mailboxes, exports under .heming/, sends, and retires cleanly."""
    applied = engine.execute("apply", "run", layout)
    assert applied.outcome == "ok" and len(online.users) == 3
    assert engine.execute("verify", "run", layout) == applied
    export = engine.execute("export", "run", layout)
    assert export.export
    base = (layout.exports / export.export.path).parent
    mail_cfg = json.loads((base / "agents/a/mail.json").read_bytes())
    assert mail_cfg["credential_file"] == "/work/a/.heming/mail-credential.json"

    req = _payload(layout, "stalwart")
    body = dict(
        req, text="notice-01", recipients=["a"], notice_id="n", operation_id="op-a"
    )
    receipt = _operator("send", body)
    assert online.submissions[0]["messageId"] == [receipt["message_id"]]
    assert _operator("inbox", req)["messages"][0]["id"] == receipt["message_id"]
    retired = engine.execute("retire", "operator", layout)
    assert retired.outcome == "ok" and retired.resources[0].key == "operator/mailbox"


def _attached(name: str, endpoint: str, **more: Any) -> Json:
    return {
        "mode": "attach",
        "provisioning": "existing",
        "owner": "ops",
        "native_id": "site-" + name,
        "credential_ref": "/etc/heming/secrets/" + name,
        "endpoint": endpoint,
        **more,
    }


def _private(paths: Paths, name: str, body: Json) -> None:
    (paths.data / "secrets").mkdir(exist_ok=True, mode=0o700)
    session.private_write(paths.data / "secrets" / name, json.dumps(body).encode())


@pytest.mark.parametrize("protocol", ["anonymous", "ssh"])
def test_existing_git_public_and_ssh_access(
    layout: Paths, monkeypatch: pytest.MonkeyPatch, protocol: str
) -> None:
    """Existing Git enforces anonymous opt-in or pinned SSH host verification."""
    raw = _request()
    url = (
        "https://example.test/org/fixture.git"
        if protocol == "anonymous"
        else "ssh://git@example.test:2222/org/fixture.git"
    )
    spec = _attached("source", url, repository="fixture")
    for actor in raw["agents"]:
        del actor["chat_group"]
    raw["services"] = {"git": spec}
    seed = raw.pop("seed")["commit"]
    _save(layout, raw)
    credentials = {
        "agents": {
            a: {"anonymous": True}
            if protocol == "anonymous"
            else {"username": "git", "account": a, "private_key": "sample-key-" + a}
            for a in ("a", "b")
        },
        "seed_commit": seed,
    }
    _private(layout, "source", credentials)

    def ls_remote(
        location: Path,
        login: tuple[str, str] | None,
        *args: str,
        extra_env: dict[str, str],
    ) -> str:
        assert login is None and args[:3] == ("ls-remote", "--heads", url)
        if protocol == "ssh":
            assert "StrictHostKeyChecking=yes" in extra_env["GIT_SSH_COMMAND"]
            assert (location / "identity").stat().st_mode & 0o077 == 0
        return "\n".join(f"{seed}\trefs/heads/{ref}" for ref in args[3:])

    monkeypatch.setattr(git, "_git", ls_remote)
    denied = engine.execute("doctor", "run", layout)
    if protocol == "ssh":
        assert denied.errors[0].code == "git_ssh_credential"
        session.private_write(layout.data / "secrets/hosts", b"test")
        spec["trust_ref"] = "hosts"
    else:
        assert denied.errors[0].code == "git_anonymous_denied"
        spec["anonymous_read"] = True
    _save(layout, raw)
    assert engine.execute("apply", "run", layout).outcome == "ok"
    receipt = engine.execute("export", "run", layout)
    assert receipt.export
    root = (layout.exports / receipt.export.path).parent / "agents/a"
    grant = json.loads((root / "git-credential.json").read_bytes())
    if protocol == "ssh":
        assert grant["known_hosts"] == "/opt/heming/config/trust/hosts"
    else:
        assert grant["anonymous"] and "password" not in grant


def test_signer_rotation_and_preissued_bundled_chat(
    layout: Paths, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Managed worker key rotation updates only that client without leaking signers."""
    data = _request()
    del data["services"]["forgejo"]
    _save(layout, data)
    request = Request.model_validate_json(layout.request.read_bytes())
    original = chat._worker_keys
    api = _Chat()
    api.bind(monkeypatch)
    monkeypatch.setattr(chat, "_worker_keys", original)
    run = layout.data / "run"
    chat_keys.prepare_workers(request, run, layout.data)
    chat_keys.prepare_workers(request, run, layout.data)
    assert sum("generate" in command for command in api.calls) == 2

    assert engine.execute("prepare", "run", layout).outcome == "ok"
    assert engine.execute("activate", "run", layout).export
    worker = api.grants["a"]
    previous = worker["key_id"]
    chat_keys.stage_rotation(request, run, layout.data, "a")
    assert engine.execute("apply", "run", layout).outcome == "blocked"
    assert engine.execute("apply", "agent:a", layout).outcome == "ok"
    assert not (layout.state / "prepared.json").exists()
    assert api.grants["a"]["key_id"] != previous


def test_split_chat_with_common_email(
    layout: Paths, online: _Mail, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Resolve contact visibility independently across chat groups and common mail."""
    del online
    data = json.loads(layout.request.read_text())
    data["services"]["cccc"] = _request()["services"]["cccc"]
    data["services"]["cccc"]["groups"]["review"] = "review-title"
    data["agents"][0]["chat_group"] = "pair"
    data["agents"][1]["chat_group"] = "review"
    data["agents"].append({"agent_id": "c", "worker_dir": "/work/c", "peers": []})
    _save(layout, data)
    backend = _Chat()
    backend.bind(monkeypatch)
    assert engine.execute("prepare", "run", layout).outcome == "ok"
    result = engine.execute("activate", "run", layout)
    assert result.export
    members = (layout.exports / result.export.path).parent / "agents"
    for actor, peer in (("a", "b"), ("b", "a")):
        assert json.loads((members / actor / "chat.json").read_text())["peers"] == []
        peers_doc = json.loads((members / actor / "peers.json").read_text())
        assert peers_doc["peers"] == [peer]
        assert peers_doc["directory"][0]["agent_id"] == peer
    assert {x.name for x in (members / "c").iterdir()} == {"peers.json"}


def test_existing_observer_with_bundled_alias_check(
    layout: Paths, provider: _Chat, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Existing observer checks all grants before any managed CCCC write."""
    data = json.loads(layout.request.read_bytes())
    address = "https://models.lan/tenant/v1"
    data["services"]["observer"] = _attached("model-access", address)
    for actor in data["agents"]:
        actor["observer"] = True
    _save(layout, data)
    tokens = {a: {"token": "sample-secret-" + a} for a in ("a", "b")}
    _private(layout, "model-access", {"agents": tokens})
    monkeypatch.setattr(observer, "http", lambda *a, **kw: {"data": []})
    assert engine.execute("apply", "run", layout).outcome == "ok"
    assert len(provider.groups) == 1
    assert installation_alias("site-1").startswith("heming-")
    assert (
        fake_key("sample").startswith("ssh-ed25519 ")
        and PIN["service_id"] == "site-gateway"
    )
    assert forgejo.slug_for
