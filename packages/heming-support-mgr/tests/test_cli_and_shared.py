"""Check CLI entry points, isolated registrations, observer registry, and JMAP policy."""

from __future__ import annotations

import asyncio
import json
import runpy
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import click
import httpx
import pytest
from click.testing import CliRunner
from fastapi import HTTPException
from fastapi.testclient import TestClient

from heming.commands import mount_cli_plugins
from heming.plugins import BaseCliPlugin, PluginRegistry, reset_registry, set_registry
from heming.providers import activation, engine, observer, session
from heming.providers.session import (
    Json,
    Paths,
    private_write,
    sha,
)
from heming.support import Request, revision_for
from heming_support_mgr import cli
from heming_support_mgr.runtime.routes import Registry, _submission

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = Path(__file__).parent / "fixtures"


def _stage(root: Path, run: str, raw: Json | None = None) -> tuple[Request, Paths]:
    raw = raw or json.loads((FIXTURES / "service-only.json").read_bytes())
    raw["run_id"] = run
    raw["registration_id"] = "external-" + run
    raw["revision"] = revision_for(raw)
    req = Request.model_validate(raw)
    data = root / req.registration_id
    data.mkdir(mode=0o700)
    for key in ("env-mgr", "secrets", "exports", "config"):
        (data / key).mkdir(mode=0o700)
    private_write(
        data / "registration.json",
        json.dumps(
            {
                "registration_id": req.registration_id,
                "installation_id": "shared",
                "schema_version": 1,
                "generation": 1,
                "run_dir": str(root / run),
                "run_id": run,
                "fleet_id": req.fleet_id,
                "revision": req.revision,
            }
        ).encode(),
    )
    private_write(data / "config/support-request.json", json.dumps(raw).encode())
    return req, Paths.selected(req.registration_id)


def test_cli_help_version_and_plugin_mount() -> None:
    """CLI exposes --help, --version, and mounts heming.cli.support plugins."""
    runner = CliRunner()
    help_res = runner.invoke(cli.main, ["--help"])
    assert help_res.exit_code == 0
    assert "Operate shared providers" in help_res.output

    ver_res = runner.invoke(cli.main, ["--version"])
    assert ver_res.exit_code == 0
    assert "0.1.0" in ver_res.output

    # Verify CliPlugin mounting onto a fresh group targeting support.
    reg = PluginRegistry(include_builtins=True)

    class DemoSupportCli(BaseCliPlugin):
        def __init__(self) -> None:
            super().__init__("demo-support", "support")

        def register(self, group: click.Group) -> None:
            @group.command("demo-ping")
            def demo_ping() -> None:
                click.echo("pong")

    reg.register_cli(DemoSupportCli())
    set_registry(reg)
    try:
        test_group = click.Group("support")
        mounted = mount_cli_plugins(test_group, "support")
        assert mounted == ["demo-support"]
        ping = runner.invoke(test_group, ["demo-ping"])
        assert ping.exit_code == 0 and ping.output.strip() == "pong"
    finally:
        reset_registry()


def test_registration_scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve, apply, and inspect identical names on two independent registrations."""
    monkeypatch.setattr(session, "REGISTRATIONS", tmp_path)
    monkeypatch.setenv("HEMING_INSTALLATION_ID", "shared")
    a, b = (_stage(tmp_path, name) for name in ("A", "B"))
    for selector in ([], ["--registration", "../other"], ["--registration", "a" * 24]):
        failure = CliRunner().invoke(cli.main, [*selector, "run", "apply", "--json"])
        assert failure.exit_code and json.loads(failure.stdout)["outcome"] == "blocked"
    assert all(not list(paths.state.iterdir()) for _, paths in (a, b))
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(lambda entry: engine.execute("apply", "run", entry[1]), (a, b))
        )
    assert all(
        result.outcome == "ok" and result.resources[0].owner == "shared"
        for result in results
    )
    assert results[0].run_id == "A" and results[1].run_id == "B"
    previous = (b[1].state / "associations.sqlite3").read_bytes()
    for verb in ("plan", "verify"):
        result = CliRunner().invoke(
            cli.main, ["--registration", b[0].registration_id, "run", verb, "--json"]
        )
        assert result.exit_code == 0 and json.loads(result.stdout)["run_id"] == "B"
    assert (b[1].state / "associations.sqlite3").read_bytes() == previous
    a[1].request.write_bytes(b[1].request.read_bytes())
    failure = CliRunner().invoke(
        cli.main, ["--registration", a[0].registration_id, "run", "apply", "--json"]
    )
    assert (
        failure.exit_code
        and json.loads(failure.stdout)["error_code"] == "registration_identity"
    )


def test_registry(tmp_path: Path) -> None:
    """Route simultaneous observer revisions in one process and reject mixed grants."""
    name = "observer"
    source = ROOT / "dockers/heming-support/extensions" / name / "serve.py"
    with pytest.raises(ValueError, match="invalid provider"):
        Registry("search", runpy.run_path(str(source))["create_app"], tmp_path, "admin")
    registry = Registry(
        name, runpy.run_path(str(source))["create_app"], tmp_path, "admin"
    )
    aid, bid = "1" * 24, "2" * 24

    def activate(scope: str, rev: str, token: str) -> None:
        registry.activate(
            scope,
            {
                "agents": [{"agent_id": "alice", "token": token * 24}],
                "revision": rev * 64,
                "request_limit": 1,
                "upstream_url": f"http://{scope}.test/api",
            },
            "secret",
        )

    activate(aid, "a", "a")
    activate(bid, "b", "b")
    with pytest.raises(ValueError):
        activate(aid, "c", "b")
    assert registry.routes[aid].revision == "a" * 64
    http = TestClient(registry)

    def auth(token: str) -> dict[str, str]:
        return {"Authorization": "Bearer " + token}

    for scope, token in ((aid, "a"), (bid, "b")):
        caps = "/admin/capabilities/" + scope
        assert http.get(caps, headers=auth(token * 24)).status_code == 401
        assert http.get(caps, headers=auth("admin")).json() == {
            "schema_version": 1,
            "service": "observer",
            "operations": ["activate", "bindings", "retire"],
        }
        url = "/admin/bindings/" + scope
        assert http.get(url, headers=auth(token * 24)).status_code == 401
        result = http.get(url, headers=auth("admin"))
        assert result.status_code == 200 and result.json()["revision"] == token * 64
        route = registry.routes[scope]
        Registry._charge(route)
        with pytest.raises(HTTPException) as failure:
            Registry._charge(route)
        assert failure.value.status_code == 429
    before = registry.routes[bid]
    activate(aid, "d", "c")
    assert "a" * 24 not in registry.tokens and registry.tokens["c" * 24] == aid
    registry.retire(aid)
    assert registry.routes[bid] is before and registry.tokens == {"b" * 24: bid}
    assert http.get("/health").json() == {"status": "ok"}


def test_mail_route_denies_foreign_recipients() -> None:
    """Check explicit and inferred JMAP delivery recipients before dispatch."""
    domain = "a" * 24 + ".fleet.test"

    async def exercise() -> None:
        async with httpx.AsyncClient() as client:
            for target in ("one@" + domain, "one@" + "b" * 24 + ".fleet.test"):
                payload: Json = {
                    "methodCalls": [
                        [
                            "Email/set",
                            {"create": {"msg": {"to": [{"email": target}]}}},
                            "a",
                        ],
                        [
                            "EmailSubmission/set",
                            {"create": {"send": {"emailId": "#msg"}}},
                            "b",
                        ],
                    ]
                }
                if target.endswith(domain):
                    await _submission(client, "user@" + domain, payload)
                    assert payload["methodCalls"][1][1]["create"]["send"]["envelope"][
                        "rcptTo"
                    ] == [{"email": target}]
                else:
                    with pytest.raises(HTTPException):
                        await _submission(client, "user@" + domain, payload)
                    payload["methodCalls"][1][1]["create"]["send"]["envelope"] = {
                        "rcptTo": [{"email": target}]
                    }
                    with pytest.raises(HTTPException):
                        await _submission(client, "user@" + domain, payload)

    asyncio.run(exercise())


def test_managed_observer_lost_activation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A remote observer confirms a lost activation and rotates only a retired identity."""
    native_src = ROOT / "dockers/heming-support/extensions/observer/serve.py"
    registry = Registry(
        "observer",
        runpy.run_path(str(native_src))["create_app"],
        tmp_path / "service",
        "private-admin",
    )
    client = TestClient(registry)
    raw = json.loads((FIXTURES / "two-members.json").read_bytes())
    for agent in raw["agents"]:
        del agent["chat_group"]
        agent["observer"] = True
    raw["agents"].append({"agent_id": "c", "worker_dir": "/work/c"})
    endpoint = "https://models.example.test/tenant/v1"
    control = "https://manager.example.test:8443/model"
    raw["services"] = {
        "observer": {
            "mode": "attach",
            "owner": "remote",
            "native_id": "tenant",
            "endpoint": endpoint,
            "admin_endpoint": control,
            "credential_ref": "/etc/heming/secrets/model",
            "upstream_url": "https://example.invalid/v1",
        }
    }
    raw["registration_id"] = sha(b"research/run-1")[:24]
    raw["revision"] = revision_for(raw)
    paths = Paths(
        tmp_path, tmp_path / "request.json", sha(b"research/run-1")[:24], tmp_path
    )
    paths.state.mkdir()
    paths.exports.mkdir()
    (paths.data / "secrets").mkdir()
    private_write(
        paths.data / "secrets/model",
        b'{"admin":{"token":"private-admin"},"upstream":"private-upstream"}',
    )
    private_write(paths.request, json.dumps(raw).encode())
    activations: list[str] = []

    def call(url: str, path: str, **options: Any) -> Json | None:
        assert url == control and options["auth"] == "Bearer private-admin"
        assert path.endswith("/" + paths.registration_id)
        response = client.request(
            options.get("method", "GET"),
            path,
            headers={"Authorization": options["auth"]},
            json=options.get("body"),
        )
        if response.status_code in options.get("absent", ()):
            return None
        response.raise_for_status()
        if path.startswith("/admin/activate/"):
            activations.append(path)
            if len(activations) == 1:
                raise TimeoutError
        return dict(response.json())

    monkeypatch.setattr(observer, "http", call)
    monkeypatch.setattr(activation, "http", call)
    assert engine.execute("apply", "run", paths).outcome == "partial"
    assert len(registry.tokens) == 2
    issued = dict(registry.tokens)
    for verb in ("apply", "verify", "prepare", "activate", "apply", "export"):
        result = engine.execute(verb, "run", paths)
        assert result.outcome == "ok", result
        assert len(activations) == 1 and registry.tokens == issued
        assert all(
            v not in result.model_dump_json()
            for v in ("private-admin", "private-upstream", control)
        )
    assert result.export
    folder = (paths.exports / result.export.path).parent / "agents"
    assert json.loads((folder / "a/model.json").read_bytes()) == {
        "base_url": endpoint,
        "token_file": "/work/a/.heming/model-token",
    }
    assert not (folder / "c/model-token").exists()
    assert not (folder / "c/model.json").exists()
    assert engine.execute("retire", "agent:c", paths).outcome == "ok"
    assert len(activations) == 1 and registry.tokens == issued
    token = (folder / "b/model-token").read_text()
    assert engine.execute("retire", "agent:a", paths).outcome == "ok"
    assert registry.tokens == {token: paths.registration_id} and len(activations) == 2
    assert engine.execute("retire", "run", paths).outcome == "ok"
    assert not registry.tokens and len(activations) == 3
