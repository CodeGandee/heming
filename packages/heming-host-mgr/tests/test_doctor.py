"""Unit tests for ``heming-host-mgr doctor`` local, plugin-backend, and network checks."""

from __future__ import annotations

import json
import os
import socket
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]
from click.testing import CliRunner

from heming.plugins import (
    BaseResourceBackendPlugin,
    PluginRegistry,
    ResourceAllocation,
    ResourceClaimSpec,
    ResourceUnit,
    get_registry,
    set_registry,
)
from heming_host_mgr.cli import main
from heming_host_mgr.doctor_local import check_local
from heming_host_mgr.doctor_network import check_network
from heming_host_mgr.doctor_types import (
    Checklist,
    Http,
    Pixi,
    ResourceBackend,
    UnixSocket,
)


class _FakeBackend(BaseResourceBackendPlugin):
    def __init__(self, kind: str, units: list[ResourceUnit]) -> None:
        super().__init__(kind)
        self._units = units

    def discover(self) -> list[ResourceUnit]:
        return list(self._units)

    def claim(self, request: ResourceClaimSpec) -> ResourceAllocation:
        return ResourceAllocation(kind=self.kind, unit_ids=request.requested_ids)

    def release(
        self,
        lease_id: str,
        allocation: ResourceAllocation,
        *,
        reason: str = "released",
    ) -> dict[str, Any]:
        del lease_id, allocation, reason
        return {}

    def fence(self, unit_id: str, owner: str, reason: str) -> None:
        del unit_id, owner, reason

    def unfence(self, unit_id: str, owner: str) -> None:
        del unit_id, owner

    def status(self) -> dict[str, Any]:
        return {"units": len(self._units)}


def test_doctor_checklist_rejects_legacy_gpu_check_type() -> None:
    """Doctor schema strictly rejects hardcoded legacy GPU check types."""
    with pytest.raises(ValueError):
        Checklist.model_validate(
            {
                "resources": {"legacy": {"kind": "nvidia-gpu"}},
            }
        )


def test_doctor_resource_backend_plugin_probes() -> None:
    """ResourceBackend check delegates discovery and health evaluation to installed plugins."""
    previous = get_registry()
    try:
        reg = PluginRegistry()
        reg.register_resource_backend(
            _FakeBackend(
                "compute",
                [
                    ResourceUnit(unit_id="node-0", kind="compute", status="IDLE"),
                    ResourceUnit(
                        unit_id="node-1",
                        kind="compute",
                        status="FENCED",
                        fences={"ops": "maintenance"},
                    ),
                ],
            )
        )
        set_registry(reg)

        ok = check_local(
            ResourceBackend(
                backend="compute",
                units=["node-0"],
            )
        )
        assert ok.status == "PASS"

        warn = check_local(
            ResourceBackend(
                backend="compute",
                units=["node-1"],
            )
        )
        assert warn.status == "WARN"

        missing_unit = check_local(
            ResourceBackend(
                backend="compute",
                units=["node-99"],
            )
        )
        assert missing_unit.status == "FAIL"

        missing_plugin = check_local(
            ResourceBackend(
                backend="nonexistent",
            )
        )
        assert missing_plugin.status == "FAIL"
    finally:
        set_registry(previous)


def test_doctor_pixi_check(tmp_path: Path) -> None:
    """Pixi check verifies regular manifest, declared environment, and executable Python."""
    proj = tmp_path / "proj"
    env_bin = proj / ".pixi/envs/default/bin"
    env_bin.mkdir(parents=True)
    py_stub = env_bin / "python"
    py_stub.write_text(f"#!{sys.executable}\n", encoding="utf-8")
    py_stub.chmod(0o755)
    manifest = proj / "pixi.toml"
    manifest.write_text(
        '[workspace]\nname = "demo"\nplatforms = ["linux-64"]\n\n[environments]\ndefault = []\n',
        encoding="utf-8",
    )

    ok = check_local(Pixi(manifest=manifest))
    assert ok.status == "PASS"

    missing_env = check_local(Pixi(manifest=manifest, environment="other"))
    assert missing_env.status == "FAIL"


def test_doctor_unix_socket_and_http_checks(tmp_path: Path) -> None:
    """UnixSocket and Http checks verify live endpoints without leaking request secrets."""
    sock_path = tmp_path / "health.sock"
    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_sock.bind(str(sock_path))
    server_sock.listen(2)

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/health":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            del format, args

    http_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = http_srv.server_address[1]
    thread = threading.Thread(target=http_srv.serve_forever, daemon=True)
    thread.start()

    try:
        assert check_network(UnixSocket(path=sock_path)).status == "PASS"
        assert check_network(UnixSocket(path=tmp_path / "none.sock")).status == "FAIL"
        assert (
            check_network(Http(url=f"http://127.0.0.1:{port}/health")).status == "PASS"
        )
        assert (
            check_network(Http(url=f"http://127.0.0.1:{port}/missing")).status == "FAIL"
        )

        cfg = tmp_path / "doctor.yaml"
        cfg.write_text(
            yaml.safe_dump(
                {
                    "resources": {
                        "local-http": {
                            "kind": "http",
                            "url": f"http://127.0.0.1:{port}/health",
                        },
                        "disabled-check": {
                            "kind": "unix-socket",
                            "path": str(tmp_path / "disabled.sock"),
                            "enabled": False,
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        os.chmod(cfg, stat.S_IRUSR | stat.S_IWUSR)

        runner = CliRunner()
        res = runner.invoke(main, ["doctor", "--config", str(cfg), "--json"])
        assert res.exit_code == 0, res.output
        report = json.loads(res.output)
        assert report["ok"] is True
        statuses = {row["name"]: row["status"] for row in report["results"]}
        assert statuses == {"local-http": "PASS", "disabled-check": "SKIP"}

        only_res = runner.invoke(
            main, ["doctor", "--config", str(cfg), "--only", "local-http", "--json"]
        )
        assert only_res.exit_code == 0, only_res.output
        only_report = json.loads(only_res.output)
        assert [row["name"] for row in only_report["results"]] == ["local-http"]
    finally:
        server_sock.close()
        http_srv.shutdown()
        http_srv.server_close()
