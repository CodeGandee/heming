"""Unit tests for host-side release, support-bundle, and search-policy scripts."""

from __future__ import annotations

import hashlib
import json
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from zipfile import ZipFile

import pytest

from heming.fleet.deployment import FleetDeployment
from heming.mgr.client import HemingMgrError
from scripts.release import deploy_wheels as dw
from scripts.release import support_release as sr
from scripts.release import websearch_blacklist as wb


def _write_fake_wheel(
    dest: Path,
    *,
    name: str,
    version: str,
    requires_dist: list[str] | None = None,
    console_scripts: dict[str, str] | None = None,
) -> Path:
    prefix = dw.wheel_distribution_prefix(name)
    wheel_path = dest / f"{prefix}-{version}-py3-none-any.whl"
    dist_info = f"{prefix}-{version}.dist-info"
    meta_lines = [
        "Metadata-Version: 2.1",
        f"Name: {name}",
        f"Version: {version}",
    ]
    for req in requires_dist or []:
        meta_lines.append(f"Requires-Dist: {req}")
    dest.mkdir(parents=True, exist_ok=True)
    with ZipFile(wheel_path, "w") as archive:
        archive.writestr(f"{dist_info}/METADATA", "\n".join(meta_lines) + "\n")
        if console_scripts is not None:
            ep_lines = ["[console_scripts]"] + [
                f"{k} = {v}" for k, v in console_scripts.items()
            ]
            archive.writestr(
                f"{dist_info}/entry_points.txt", "\n".join(ep_lines) + "\n"
            )
    return wheel_path


# ---------------------------------------------------------------------------
# deploy_wheels tests
# ---------------------------------------------------------------------------


def test_distribution_normalization_and_discovery(tmp_path: Path) -> None:
    assert dw.normalize_distribution_name("Heming_Run.Mgr") == "heming-run-mgr"
    assert dw.wheel_distribution_prefix("heming-resource-gpu") == "heming_resource_gpu"

    repo = tmp_path / "repo"
    (repo / "packages" / "heming-fleet-mgr").mkdir(parents=True)
    (repo / "plugins" / "heming-demo-plugin").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "heming"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (repo / "packages" / "heming-fleet-mgr" / "pyproject.toml").write_text(
        '[project]\nname = "heming-fleet-mgr"\nversion = "0.1.0"\n'
        'dependencies = ["heming==0.1.0"]\n',
        encoding="utf-8",
    )
    (repo / "plugins" / "heming-demo-plugin" / "pyproject.toml").write_text(
        '[project]\nname = "heming-demo-plugin"\nversion = "0.1.0"\n'
        'dependencies = ["heming==0.1.0"]\n',
        encoding="utf-8",
    )

    assert dw.discover_managers(repo) == ("heming-fleet-mgr",)
    with pytest.raises(FileNotFoundError, match="Missing required manager"):
        dw.discover_managers(repo, require_all=True)
    assert dw.discover_plugins(repo) == ("heming-demo-plugin",)

    dirs = dw.resolve_package_dirs(
        repo, packages=("heming-fleet-mgr",), plugins=("heming-demo-plugin",)
    )
    assert dirs == [
        repo.resolve(),
        (repo / "packages" / "heming-fleet-mgr").resolve(),
        (repo / "plugins" / "heming-demo-plugin").resolve(),
    ]
    assert dw._release_version(repo, plugins=("heming-demo-plugin",)) == "0.1.0"


def test_update_pixi_manifest_and_prune_wheels(tmp_path: Path) -> None:
    original = (
        '[workspace]\nname = "demo"\n\n'
        "[pypi-dependencies]\n"
        'heming = { path = "./wheels/heming-0.0.9-py3-none-any.whl" }\n'
        'other = ">=1.0"\n'
    )
    updated = dw.update_pixi_manifest_text(
        original,
        {
            "heming": "./wheels/heming-0.1.0-py3-none-any.whl",
            "heming-resource-gpu": "./wheels/heming_resource_gpu-0.1.0-py3-none-any.whl",
        },
    )
    assert 'heming = { path = "./wheels/heming-0.1.0-py3-none-any.whl" }' in updated
    assert (
        'heming-resource-gpu = { path = "./wheels/heming_resource_gpu-0.1.0-py3-none-any.whl" }'
        in updated
    )
    assert 'other = ">=1.0"' in updated

    with pytest.raises(ValueError, match="workspace-relative"):
        dw.update_pixi_manifest_text(original, {"heming": "../outside.whl"})

    wheels_dir = tmp_path / "wheels"
    wheels_dir.mkdir()
    (wheels_dir / "heming-0.0.8-py3-none-any.whl").write_bytes(b"old")
    (wheels_dir / "heming-0.1.0-py3-none-any.whl").write_bytes(b"new")
    (wheels_dir / "unrelated-1.0.0-py3-none-any.whl").write_bytes(b"keep")
    removed = dw.prune_superseded_wheels(
        wheels_dir, "heming", "heming-0.1.0-py3-none-any.whl"
    )
    assert removed == ["heming-0.0.8-py3-none-any.whl"]
    assert (wheels_dir / "heming-0.1.0-py3-none-any.whl").is_file()
    assert (wheels_dir / "unrelated-1.0.0-py3-none-any.whl").is_file()


def test_verify_wheel_and_worker_manifest_validation(tmp_path: Path) -> None:
    core_whl = _write_fake_wheel(tmp_path, name="heming", version="0.1.0")
    dw._verify_wheel(core_whl, "heming", "0.1.0")

    mgr_whl = _write_fake_wheel(
        tmp_path,
        name="heming-run-mgr",
        version="0.1.0",
        requires_dist=["heming==0.1.0", "click>=8.3,<9"],
        console_scripts={"heming-run-mgr": "heming_run_mgr.cli:main"},
    )
    dw._verify_wheel(mgr_whl, "heming-run-mgr", "0.1.0")

    plugin_whl = _write_fake_wheel(
        tmp_path,
        name="heming-resource-gpu",
        version="0.1.0",
        requires_dist=["heming==0.1.0"],
    )
    dw._verify_wheel(plugin_whl, "heming-resource-gpu", "0.1.0", is_plugin=True)

    bad_mgr_whl = _write_fake_wheel(
        tmp_path / "bad",
        name="heming-run-mgr",
        version="0.1.0",
        requires_dist=["heming==0.1.0"],
        console_scripts={"wrong": "x:y"},
    )
    with pytest.raises(ValueError, match="unexpected console scripts"):
        dw._verify_wheel(bad_mgr_whl, "heming-run-mgr", "0.1.0")

    dw._validate_worker_manifest(
        {
            "workspace": {"name": "worker"},
            "pypi-dependencies": {
                "heming": {"path": "./wheels/heming-0.1.0-py3-none-any.whl"}
            },
        }
    )
    with pytest.raises(ValueError, match="editable"):
        dw._validate_worker_manifest(
            {
                "workspace": {"name": "worker"},
                "pypi-dependencies": {"heming": {"path": ".", "editable": True}},
            }
        )
    with pytest.raises(ValueError, match="manager"):
        dw._validate_worker_manifest(
            {
                "workspace": {"name": "worker"},
                "pypi-dependencies": {"heming-run-mgr": "==0.1.0"},
            }
        )


def test_deploy_wheels_dry_run_and_non_editable_deploy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    (repo / "plugins" / "heming-demo").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "heming"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (repo / "plugins" / "heming-demo" / "pyproject.toml").write_text(
        '[project]\nname = "heming-demo"\nversion = "0.1.0"\n'
        'dependencies = ["heming==0.1.0"]\n',
        encoding="utf-8",
    )

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "pixi.toml").write_text(
        '[workspace]\nname = "worker"\nplatforms = ["linux-64"]\n', encoding="utf-8"
    )

    dry = dw.deploy_wheels(ws, repo_root=repo, plugins=("heming-demo",), dry_run=True)
    assert dry.dry_run is True
    assert dry.installed is False
    assert [d.distribution for d in dry.deployed] == ["heming", "heming-demo"]

    def _fake_build(pkg_dir: Path, out_dir: Path) -> Path:
        name = dw.read_distribution_name(pkg_dir)
        return _write_fake_wheel(
            out_dir,
            name=name,
            version="0.1.0",
            requires_dist=["heming==0.1.0"] if name != "heming" else [],
        )

    monkeypatch.setattr(dw, "build_wheel", _fake_build)
    receipt = dw.deploy_wheels(
        ws, repo_root=repo, plugins=("heming-demo",), run_install=False
    )
    assert receipt.dry_run is False
    assert receipt.installed is False
    assert len(receipt.deployed) == 2
    manifest_text = (ws / "pixi.toml").read_text(encoding="utf-8")
    assert "./wheels/heming-0.1.0-py3-none-any.whl" in manifest_text
    assert "./wheels/heming_demo-0.1.0-py3-none-any.whl" in manifest_text

    # Guard against overwriting prepared worker projects.
    ws.with_name(f".{ws.name}.heming-project.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="prepared worker project"):
        dw.deploy_wheels(ws, repo_root=repo, dry_run=True)


# ---------------------------------------------------------------------------
# support_release tests
# ---------------------------------------------------------------------------


def test_support_release_build_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    (repo / "packages" / "heming-support-mgr").mkdir(parents=True)
    (repo / "plugins" / "heming-ext").mkdir(parents=True)
    (repo / "dockers" / "heming-support" / "extensions" / "observer").mkdir(
        parents=True
    )
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "heming"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (repo / "packages" / "heming-support-mgr" / "pyproject.toml").write_text(
        '[project]\nname = "heming-support-mgr"\nversion = "0.1.0"\n'
        'dependencies = ["heming==0.1.0"]\n',
        encoding="utf-8",
    )
    (repo / "plugins" / "heming-ext" / "pyproject.toml").write_text(
        '[project]\nname = "heming-ext"\nversion = "0.1.0"\n'
        'dependencies = ["heming==0.1.0"]\n',
        encoding="utf-8",
    )
    (repo / "dockers" / "heming-support" / "compose.yaml").write_text(
        "services: {}\n", encoding="utf-8"
    )
    (
        repo / "dockers" / "heming-support" / "extensions" / "observer" / "serve.py"
    ).write_text("# observer\n", encoding="utf-8")

    def _fake_build(pkg_dir: Path, out_dir: Path) -> Path:
        name = dw.read_distribution_name(pkg_dir)
        return _write_fake_wheel(out_dir, name=name, version="0.1.0")

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        del kwargs
        manifest_path = Path(cmd[cmd.index("--manifest-path") + 1])
        if "--check" not in cmd:
            manifest_path.with_name("pixi.lock").write_text(
                "version: 6\n"
                "../wheels/heming_support_mgr-0.1.0-py3-none-any.whl\n"
                "../wheels/heming_ext-0.1.0-py3-none-any.whl\n",
                encoding="utf-8",
            )
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(sr, "build_wheel", _fake_build)
    monkeypatch.setattr(sr.subprocess, "run", _fake_run)

    dest = tmp_path / "out-support"
    inv_digest = sr.build_release(dest, repo_root=repo, plugins=("heming-ext",))
    assert len(inv_digest) == 64
    inventory = json.loads((dest / "inventory.json").read_text(encoding="utf-8"))
    assert inventory["version"] == "0.1.0"
    assert inventory["plugins"] == ["heming-ext"]
    assert "compose.yaml" in inventory["files"]
    assert "config/pixi.toml" in inventory["files"]
    assert "config/pixi.lock" in inventory["files"]
    assert "source/observer/serve.py" in inventory["files"]
    assert "wheels/heming_ext-0.1.0-py3-none-any.whl" in inventory["files"]


# ---------------------------------------------------------------------------
# websearch_blacklist tests
# ---------------------------------------------------------------------------


class _FakeMgrClient:
    def __init__(
        self, run_id: str, initial_rules: list[dict[str, str]] | None = None
    ) -> None:
        self.run_id = run_id
        self.revision = 0
        self.rules: list[dict[str, str]] = list(initial_rules or [])
        self.fail_once_503_after_commit = False

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        require_object: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        del require_object
        if method == "GET" and path == "/v1/health":
            return 200, {"run_id": self.run_id}
        if method == "GET" and path == "/v1/websearch/blacklist":
            return 200, {"revision": self.revision, "rules": list(self.rules)}
        if method == "POST" and path == "/v1/websearch/blacklist":
            assert body is not None
            if body["expected_revision"] != self.revision:
                raise HemingMgrError("stale", status_code=409)
            self.rules.append({"kind": body["kind"], "value": body["value"]})
            self.revision += 1
            if self.fail_once_503_after_commit:
                self.fail_once_503_after_commit = False
                raise HemingMgrError("lost reply", status_code=503)
            return 200, {"revision": self.revision}
        raise AssertionError(f"Unexpected request: {method} {path}")


def test_websearch_blacklist_check_and_apply(tmp_path: Path) -> None:
    rules_payload = json.dumps(
        [
            {"kind": "keyword", "value": "classified-token"},
            {"kind": "url", "value": "https://blocked.example.invalid/secret"},
        ]
    ).encode("utf-8")
    policy_file = tmp_path / "rules.json"
    policy_file.write_bytes(rules_payload)
    pin = hashlib.sha256(rules_payload).hexdigest()

    fleet = FleetDeployment(
        fleet={"extra": {"websearch_blacklist_sha256": pin}},
        docs={
            "config": {
                "run_id": "run-1",
                "registration": "reg-1",
                "websearch": {"enabled": True},
                "extra": {"websearch_blacklist_sha256": pin},
            }
        },
        assignment={},
        assignment_revision="a" * 64,
        resources={},
        resource_revision="b" * 64,
    )
    client = _FakeMgrClient("run-1")
    client.fail_once_503_after_commit = True

    with pytest.raises(ValueError, match="Incomplete blacklist"):
        wb.check_policy(fleet, client, policy_file, apply=False)  # type: ignore[arg-type]

    receipt = wb.check_policy(fleet, client, policy_file, apply=True)  # type: ignore[arg-type]
    assert receipt == {
        "registration": "reg-1",
        "run_id": "run-1",
        "sha256": pin,
        "revision": 2,
        "keywords": 1,
        "urls": 1,
    }

    # Verification without apply now succeeds.
    verified = wb.check_policy(fleet, client, policy_file, apply=False)  # type: ignore[arg-type]
    assert verified["revision"] == 2

    # Unexpected extra rule on the daemon is rejected.
    client.rules.append({"kind": "keyword", "value": "unexpected"})
    with pytest.raises(ValueError, match="Unexpected rules present"):
        wb.check_policy(fleet, client, policy_file, apply=True)  # type: ignore[arg-type]


def test_release_extension_pins_are_derived_from_wheel(tmp_path: Path) -> None:
    assert dw.extension_inventory(tmp_path, [], "0.1.0") == []
    wheel = _write_fake_wheel(
        tmp_path, name="heming-report", version="0.1.0", requires_dist=["heming==0.1.0"]
    )
    with ZipFile(wheel, "a") as archive:
        archive.writestr(
            "heming_report-0.1.0.dist-info/entry_points.txt",
            "[heming.tasks]\nreport = unknown:report\n",
        )
    assert dw.extension_inventory(tmp_path, ["heming-report"], "0.1.0") == [
        {
            "group": "heming.tasks",
            "name": "report",
            "version": "0.1.0",
            "distribution": "heming-report",
        }
    ]
    with pytest.raises(ValueError):
        dw.extension_inventory(tmp_path, ["heming-report"], "0.2.0")
