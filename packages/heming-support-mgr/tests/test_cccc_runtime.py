"""Exercise chat activation, private state checks, and route withdrawal."""

from __future__ import annotations

import json
import os
import signal
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import Mock, call

import pytest

from heming.support_installation import Invalid, digest
from heming_support_mgr.runtime import cccc, proxy, services, supervisor


@pytest.fixture
def runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> supervisor._Runtime:
    """Provide a private installation with service accounts mapped to the test UID."""
    for name in supervisor.SERVICES:
        monkeypatch.setenv("HEMING_ENABLE_" + name.upper(), str(int(name == "cccc")))
    monkeypatch.setenv("HEMING_INSTALLATION_ID", "smoke")
    for name in ("env-mgr", "cccc", "logs"):
        (tmp_path / name).mkdir(mode=0o700)
    monkeypatch.setattr(cccc, "ROUTE", tmp_path / "ready")
    for module in (supervisor, services, cccc):
        monkeypatch.setattr(module, "DATA", tmp_path)
        monkeypatch.setattr(module, "ADMIN", tmp_path / "env-mgr")
    for module in (supervisor, services):
        monkeypatch.setattr(module, "_identity", lambda _: (os.getuid(), os.getgid()))
    instance = supervisor._Runtime()
    instance.enabled = ["cccc"]
    return instance


def _processes(
    runtime: supervisor._Runtime, monkeypatch: pytest.MonkeyPatch
) -> tuple[Mock, Mock, Mock, Mock]:
    native = Mock()
    native.poll.return_value = None
    gateway = Mock()
    gateway.poll.return_value = None
    start = Mock(side_effect=[native, gateway])
    stop = Mock()
    monkeypatch.setattr(supervisor, "_start", start)
    monkeypatch.setattr(supervisor, "_stop", stop)
    monkeypatch.setattr(runtime, "_mark", Mock())
    monkeypatch.setattr(supervisor, "_probe", Mock(return_value=True))
    return native, gateway, start, stop


@pytest.mark.parametrize("child", ["native", "gateway"])
def test_pair_supervision(
    runtime: supervisor._Runtime, monkeypatch: pytest.MonkeyPatch, child: str
) -> None:
    """Treat registration failures separately and close the route on a child failure."""
    native, gateway, start, stop = _processes(runtime, monkeypatch)
    runtime._launch("cccc", 44)
    assert start.call_args_list == [
        call("cccc", None, 44),
        call("cccc-gateway", None, 44),
    ]
    assert cccc.ROUTE.exists()
    runtime.failed["cccc/one"] = "revoked"
    assert runtime._status("cccc", "one")["error_code"] == "revoked"
    assert runtime._status("cccc", "two")["status"] == "healthy"
    assert cccc.ROUTE.exists()
    assert stop.call_count == 0
    (native if child == "native" else gateway).poll.return_value = 1
    assert runtime._status("cccc", "two")["error_code"] == "cccc/" + child
    assert not cccc.ROUTE.exists()
    runtime.close()
    assert stop.call_args_list == [call(gateway), call(native)]
    assert not runtime.processes


@pytest.mark.parametrize("bad", ["cccc", "cccc-gateway"])
def test_readiness_failure(
    runtime: supervisor._Runtime, monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    """Require both native IPC and protected gateway before publication."""
    native, gateway, _, stop = _processes(runtime, monkeypatch)
    cccc.ROUTE.touch()
    monkeypatch.setattr(supervisor, "_probe", lambda name, _: name != bad)
    with pytest.raises(Invalid, match="readiness"):
        runtime._launch("cccc", 44)
    assert stop.call_args_list == [call(gateway), call(native)]
    assert not cccc.ROUTE.exists()
    assert not runtime.processes


def test_missing_seed(
    runtime: supervisor._Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Never start an open coordinator, even during first installation."""
    with pytest.raises(Invalid, match="missing-seed"):
        cccc._command()
    native, _, start, stop = _processes(runtime, monkeypatch)
    start.side_effect = [native, Invalid("cccc/missing-seed")]
    with pytest.raises(Invalid, match="missing-seed"):
        runtime._launch("cccc", 10)
    stop.assert_called_once_with(native)
    assert not cccc.ROUTE.exists()


def test_git_only(
    runtime: supervisor._Runtime, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Disabled chat has no listener or startup dependencies."""
    del runtime
    monkeypatch.setenv("HEMING_ENABLE_CCCC", "0")
    monkeypatch.setenv("HEMING_ENABLE_FORGEJO", "1")
    instance = supervisor._Runtime()
    assert instance.enabled == ["postgres", "forgejo", "proxy"]
    _, _, start, _ = _processes(instance, monkeypatch)
    instance._launch("forgejo", 45)
    start.assert_called_once_with("forgejo", None, 45)
    assert instance._status("cccc", "one")["status"] == "disabled"
    proxy.render(instance.enabled, destination=tmp_path / "proxy")
    assert "cccc" not in (tmp_path / "proxy").read_text()
    assert not list(cccc.ADMIN.glob("cccc-*"))


def test_shutdown_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Escalate only the captured child's process group after the grace period."""
    child = Mock(pid=234)
    child.poll.return_value = None
    child.wait.side_effect = [subprocess.TimeoutExpired("cccc", 12), 0]
    kill = Mock()
    monkeypatch.setattr(os, "killpg", kill)
    services._stop(child)
    assert kill.call_args_list == [call(234, signal.SIGTERM), call(234, signal.SIGKILL)]
    assert child.wait.call_args_list == [call(timeout=12), call(timeout=3)]


@pytest.mark.parametrize(
    ("mode", "keys", "sid"),
    [("open", 0, "same"), ("keyed", 0, "same"), ("keyed", 2, "other")],
)
def test_require_protected_status(
    monkeypatch: pytest.MonkeyPatch, mode: str, keys: int, sid: str
) -> None:
    """Identity and nonempty administrative protection are independent checks."""
    reply = {"mode": mode, "counts": {"keys": keys}, "service_id": sid}
    monkeypatch.setattr(cccc, "_cli", Mock(return_value=json.dumps(reply)))
    with pytest.raises(Invalid, match="unprotected"):
        cccc._authenticated({"service_id": "same", "service_public_key": "pinned"})


def _fake_stores(
    runtime: supervisor._Runtime, monkeypatch: pytest.MonkeyPatch
) -> dict[str, Any]:
    def cli(*args: str, **kwargs: Any) -> str:
        del kwargs
        if "generate" in args:
            Path(args[-1]).touch(mode=0o600)
            return "{}"
        if "export" in args:
            return json.dumps(
                {"public_key": "ssh-ed25519 " + Path(args[-1]).read_text()}
            )
        if "status" in args:
            assert args[args.index("--service-public-key") + 1] == "key"
            return '{"mode":"keyed","counts":{"keys":1},"service_id":"sid"}'
        raise AssertionError(args[:2])

    monkeypatch.setattr(cccc, "_cli", cli)
    monkeypatch.setattr(cccc, "_tls", Mock())
    runtime._stores()
    (cccc.ADMIN / "cccc-ca.pem").write_text("public")
    state = cccc._root()
    (state / "gateway").mkdir(mode=0o700)
    for item in cccc.FILES:
        if item == cccc.INSTALLATION_STAMP:
            continue
        path = state / item
        if path.name in ("groups", "secrets"):
            path.mkdir(mode=0o700)
        else:
            path.touch(mode=0o600)
            path.write_text("existing")
    (state / "gateway/service.json").write_text(
        '{"service_id":"sid","service_public_key":"key"}'
    )
    assert cccc._gateway_ready()
    runtime._mark("cccc")
    return dict(json.loads((state.parent / ".initialized").read_bytes()))


def test_matched_replacement(
    runtime: supervisor._Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep both stores and use the rotated signer with the original service pin."""
    marker = _fake_stores(runtime, monkeypatch)
    root = cccc._root()
    assert "state/gateway/" in marker["cccc"]["backup"]
    (root / "gateway/coordination.sqlite3-wal").touch(mode=0o600)
    (root / "gateway/service.json").write_text("not a trust source")
    (cccc.ADMIN / "cccc-admin.json").write_text("rotated")
    runtime._stores()
    assert cccc._gateway_ready()
    assert cccc._command()[-1] == "support=ssh-ed25519 rotated"
    assert cccc._inventory(os.getuid()) == marker["cccc"]


@pytest.mark.parametrize(
    "damage",
    [
        "legacy",
        "native",
        "gateway",
        "db",
        "marker",
        "symlink",
        "sidecar",
        "pin",
        "trust",
    ],
)
def test_incomplete_or_crossed_replacement(
    runtime: supervisor._Runtime, monkeypatch: pytest.MonkeyPatch, damage: str
) -> None:
    """No partial reinitialization, store editing, or erasure on conflicting inputs."""
    _fake_stores(runtime, monkeypatch)
    root = cccc._root()
    if damage == "db":
        (root / "gateway/coordination.sqlite3").unlink()
    elif damage == "marker":
        (root / ".gateway.installation").unlink()
    elif damage == "native":
        (root / cccc.INSTALLATION_STAMP).write_text('{"service_id":"foreign"}')
    elif damage == "gateway":
        for name in ("gateway/installation", ".gateway.installation"):
            (root / name).write_text("another gateway")
    elif damage == "pin":
        (cccc.ADMIN / "cccc-service.json").write_text('{"installation_id":"foreign"}')
    elif damage == "trust":
        (cccc.ADMIN / "cccc-ca.pem").write_text("foreign")
    elif damage == "sidecar":
        sidecar = root / "gateway/coordination.sqlite3-wal"
        sidecar.touch()
        sidecar.chmod(0o644)
    elif damage == "symlink":
        os.rename(root / "native", root / "other")
        (root / "native").symlink_to(root / "other")
    else:
        marker = root.parent / ".initialized"
        data = json.loads(marker.read_bytes())
        data.pop("cccc")
        data["files"] = ["groups"]
        marker.write_text(json.dumps(data))

    def snapshot() -> dict[Path, str]:
        return {file: digest(file) for file in cccc.DATA.rglob("*") if file.is_file()}

    before = snapshot()
    with pytest.raises((Invalid, OSError)):
        runtime._stores()
    assert snapshot() == before


def test_alias_trust_and_allowlist(
    runtime: supervisor._Runtime, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test private CA issuance and nginx method, raw path, and interface constraints."""
    cccc._tls(True)
    cccc._tls(False)
    monkeypatch.setenv("HEMING_INSTALLATION_ID", "wrong-alias")
    with pytest.raises(Invalid):
        cccc._tls(False)
    config = tmp_path / "proxy.conf"
    proxy.render(runtime.enabled, destination=config)
    contents = config.read_text()
    assert "listen 8849 ssl" in contents and "ssl_certificate_key" in contents
    assert 'map "$request_method:$request_uri"' in contents
    assert "~^GET:/v1/cccc/(identity|stream)" in contents
    assert "~^POST:/v1/cccc/(challenge|rpc)" in contents
    assert "$server_addr/cccc" in contents and "proxy_buffering off" in contents
    assert "proxy_pass http://127.0.0.1:18850;" in contents
    assert "18849" not in contents and "proxy_intercept_errors on" in contents
    assert "/admin" not in contents and "/api/v1" not in contents
    assert "/run/heming-cccc-observe" in contents


def test_in_place_restart_requires_receipt(
    runtime: supervisor._Runtime, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prevent a missing association receipt from being recreated over live state."""
    monkeypatch.setattr(supervisor.Paths, "selected", Mock())
    monkeypatch.setattr(supervisor, "REGISTRATIONS", tmp_path)
    _, _, start, stop = _processes(runtime, monkeypatch)
    with pytest.raises(Invalid, match="missing-record"):
        runtime.dispatch(["restart", "cccc"], "one")
    assert not start.called and not stop.called


@pytest.mark.parametrize("version", [0, 2])
def test_wrong_native_ipc_is_unhealthy(
    runtime: supervisor._Runtime, monkeypatch: pytest.MonkeyPatch, version: int
) -> None:
    """Never grant readiness from Web health when the bound IPC is incompatible."""
    del runtime
    folder = cccc._root() / "native/daemon"
    folder.mkdir(parents=True)
    (folder / "ccccd.addr.json").write_text(
        json.dumps(
            {"v": version, "transport": "unix", "path": str(folder / "ccccd.sock")}
        )
    )
    web = Mock()
    monkeypatch.setattr(services, "urlopen", web)
    assert not services._probe("cccc", None)
    assert not web.called
