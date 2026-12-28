"""Catalog, worker entrypoint, plugin augmentation, and migration tests for heming-fleet-mgr."""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from heming.fleet.common import inventory, read_yaml, write_yaml
from heming.fleet.system_skills import (
    HARNESS,
    OPERATIONS,
    read_bundle,
)
from heming.plugins import (
    BaseFacilityPlugin,
    PluginRegistry,
    SkillFragment,
    reset_registry,
    set_registry,
)
from heming_fleet_mgr.catalog import installed_catalog
from heming_fleet_mgr.cli import main

_SKILL = Path("skills/system") / HARNESS
_REPORT = Path("provenance/migration/report.yaml")


@pytest.fixture(autouse=True)
def _reset_plugins() -> Any:
    reset_registry()
    yield
    reset_registry()


def _run(*args: str, ok: bool = True) -> dict[str, Any]:
    result = CliRunner().invoke(main, ("--json", *args))
    assert result.exit_code == (0 if ok else 1), (result.output, result.exception)
    return json.loads(result.stdout if ok else result.stderr)


def _snapshot(source: Path) -> dict[str, str]:
    return inventory(source, frozen=True)


def test_module_contract_and_core_facilities_only() -> None:
    """Check lazy operation routing, question-first tables, and zero domain leaks."""
    module = installed_catalog(include_plugins=False)[HARNESS]
    root = module.files["SKILL.md"].decode()
    assert module.version == "0.1.0"
    assert "skill_invocation_notation:" in root
    assert "native planning tool" in root
    assert "## Workflow\n\n1." in root
    assert set(module.operations) == set(OPERATIONS)

    # Only the 5 core facility pages exist in the base harness bundle.
    facility_files = sorted(
        key
        for key in module.files
        if key.startswith("references/facilities/")
    )
    assert facility_files == [
        "references/facilities/communicate.md",
        "references/facilities/controls.md",
        "references/facilities/git.md",
        "references/facilities/python.md",
        "references/facilities/research.md",
    ]

    for key, data in module.files.items():
        text = data.decode()
        # No legacy or domain-specific terms in the core system skill.
        for forbidden in ("rsikern", "rsi_kernel_study", "kernelbot", "judge", "evaluate.md", "gpu.md", "profile.md", "submit.md"):
            assert forbidden not in text.lower(), f"forbidden {forbidden!r} in {key}"
        for table in re.findall(r"(?m)(?:^\|.*\|\n?)+", text):
            rows = table.strip().splitlines()
            if key == "commands/check.md":
                continue
            assert rows[0].split("|")[2].strip() == "Question it answers"
            for row in rows[2:]:
                assert row.split("|")[2].strip().endswith("?")
        if key.startswith("commands/"):
            assert text.splitlines()[0].endswith("?")
            for label in ("Input", "Effects", "Recovery"):
                assert label in text or label.lower() in text
            assert "Result" in text or "Return" in text
        if key == "commands/help.md":
            assert "no service calls" in text
            assert "heming-run-mgr" not in text

    assert "commands/start.md" in root
    start = module.files["commands/start.md"]
    assert (
        start.index(b"agent python-env")
        < start.index(b"agent task")
        < start.index(b"agent how")
    )


def test_harness_resolves_core_topics_once() -> None:
    """Follow each core facility topic to bundled procedures without recursion."""
    bundle = installed_catalog()[HARNESS]
    index = bundle.files["references/facilities.md"].decode()
    how = bundle.files["commands/how.md"].decode()
    assert "harness_topic" in how and "once" in how and "literal argument" in how
    for topic in ("git", "communicate", "research"):
        path = f"facilities/{topic}.md"
        assert any(f"`{topic}`" in row and path in row for row in index.splitlines())
        text = bundle.files["references/" + path].decode()
        assert f"agent how {topic}" in text
        assert "Recovery" in text and "->how()" not in text

    communication = bundle.files["references/facilities/communicate.md"].decode()
    for sample in (
        "heming-run-mgr chat read --limit 20",
        'heming-run-mgr chat send --to "$PEER" --text "$MESSAGE"',
        'agents self email send --channel "$CHANNEL" --expected-binding-id "$MAIL_BINDING"',
        'report --private --body-file "$REPORT"',
        'report --body-file "$REPORT"',
    ):
        assert sample in communication
    contract = bundle.files["references/contract.md"].decode()
    assert "heming-run-mgr agent python-env" in contract
    assert "different guidance revision" in contract
    controls = bundle.files["references/facilities/controls.md"].decode()
    assert "heming-run-mgr agent reminders" in controls and "never reuse cached" in controls


def test_export_and_compare(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise list, show, read-only preview, export and equality checks."""
    monkeypatch.chdir(tmp_path)
    assert HARNESS in CliRunner().invoke(main, ("system-skills", "list")).output
    result = _run("system-skills", "list")
    assert result["release"] == "0.1.0"
    assert result == {
        k: v for k, v in _run("system-skills", "verify").items() if k != "warnings"
    }
    info = _run("system-skills", "show", HARNESS)
    assert info["name"] == HARNESS and info["version"] == "0.1.0"
    assert info["dependencies"] == ["heming-run-mgr"]
    assert "commands/start.md" in info["files"]
    assert _run("system-skills", "show", "unknown", ok=False)["error"]
    assert _run("system-skills", "export", "../foo", "--output", str(_SKILL), ok=False)[
        "error"
    ]
    export = ("system-skills", "export", HARNESS, "--output", str(_SKILL))
    assert _run(*export, "--dry-run")["dry_run"]
    assert not _SKILL.parent.exists()
    _SKILL.mkdir(parents=True)
    assert _run(*export)["digest"] == info["digest"]
    check = ("system-skills", "verify", "--source", str(_SKILL))
    assert _run(*check)["equal"]
    page = _SKILL / "references/facilities/git.md"
    page.write_text(page.read_text() + "\n# Reviewed\n")
    snapshot = _snapshot(_SKILL)
    changed = _run(*check)
    assert changed["customization"] == "unknown"
    assert changed["digest"] != changed["catalog_digest"] == info["digest"]
    assert changed["equal"] is False
    _run(*export, ok=False)
    assert _snapshot(_SKILL) == snapshot
    page.unlink()
    assert "git.md" in _run(*check, ok=False)["error"]


def test_facility_plugin_reflected_in_cli_catalog() -> None:
    """Installed FacilityPlugin fragments surface through system-skills show."""

    class _DemoFacility(BaseFacilityPlugin):
        def __init__(self) -> None:
            super().__init__("demo-facility")

        def skill_fragments(self) -> Sequence[SkillFragment]:
            return (
                SkillFragment(
                    relative_path="facilities/demo.md",
                    content=b"# Demo facility\n\nUse `heming-run-mgr agent how demo`.\n\n- Recovery: recheck.\n",
                    facility_summary="How can I use the demo facility?",
                ),
            )

    registry = PluginRegistry(include_builtins=True)
    registry.register_facility(_DemoFacility())
    set_registry(registry)

    info = _run("system-skills", "show", HARNESS)
    assert "references/facilities/demo.md" in info["files"]


def test_atomic_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Interrupted export or migration never replaces an existing target."""
    monkeypatch.chdir(tmp_path)
    _run("scaffold", "specialization", "--output", "before")
    source = Path("before")
    snapshot = _snapshot(source)
    Path("redirect").symlink_to(source)
    _run(
        "system-skills", "export", HARNESS, "--output", f"redirect/{HARNESS}", ok=False
    )
    export = Path("copy") / HARNESS
    export.mkdir(parents=True)
    target = Path("target")
    target.mkdir()
    original = Path.write_bytes

    def fail(path: Path, body: bytes) -> int:
        if path.name in ("check.md", "report.yaml") and (
            "copy" in path.parts or path.name == "report.yaml"
        ):
            raise OSError("deliberate failure")
        return original(path, body)

    monkeypatch.setattr(Path, "write_bytes", fail)
    _run("system-skills", "export", HARNESS, "--output", str(export), ok=False)
    _run("migrate", "--source", str(source), "--output", str(target), ok=False)
    assert not list(export.iterdir()) and not list(target.iterdir())
    assert _snapshot(source) == snapshot


def _review(target: Path) -> None:
    report = read_yaml(target / _REPORT)
    report["review"] = {k: report["target_release"] for k in report["required_review"]}
    write_yaml(target / _REPORT, report)


def test_custom_migration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reconcile a customized older major, validate it and freeze a fresh run."""
    monkeypatch.chdir(tmp_path)
    source, target = Path("source"), Path("target")
    _run("scaffold", "specialization", "--output", str(source))
    spec = source / "fleet-spec.yaml"
    write_yaml(spec, {**read_yaml(spec), "infrastructure_version": "9.0.0"})
    old = source / _SKILL / "SKILL.md"
    old.write_text(old.read_text().replace('"0.1.0"', '"9.0.0"'))
    manifest = source / "provenance/manifest.yaml"
    before = read_yaml(manifest)
    before["specialize"]["system_skills"][HARNESS]["digest"] = read_bundle(
        source / _SKILL
    ).digest
    write_yaml(manifest, before)
    page = _SKILL / "references/facilities/git.md"
    (source / page).write_text((source / page).read_text() + "\n# Local notes\n")
    assert (
        "migrate"
        in _run("system-skills", "verify", "--source", str(source / _SKILL), ok=False)[
            "error"
        ]
    )
    snapshot = _snapshot(source)
    cmd = ("migrate", "--source", str(source), "--output", str(target))
    plan = _run(*cmd, "--dry-run")
    assert not target.exists()
    assert plan["report"]["skills"][0]["status"] == "customized"
    assert plan["report"]["skills"][0]["source_version"] == "9.0.0"
    assert plan["report"]["skills"][0]["target_version"] == "0.1.0"
    assert _run(*cmd)["report"] == plan["report"]
    check = ("validate", "--stage", "specialization", str(target))
    freeze = ("freeze", "--source", str(target), "--output", "runs/fresh/inputs")
    assert "unresolved migration" in _run(*check, ok=False)["error"]
    _run(*freeze, ok=False)
    assert not Path("runs").exists()
    review = target / _REPORT.parent
    review.rename("missing")
    assert "unresolved migration" in _run(*check, ok=False)["error"]
    Path("missing").rename(review)
    assert (review / "previous" / page).read_bytes() == (source / page).read_bytes()
    assert (review / "originals" / page).read_bytes() == (target / page).read_bytes()
    assert "Local notes" not in (target / page).read_text()
    (target / page).write_text(
        (target / page).read_text() + "\n# Reviewed local notes\n"
    )
    _review(target)
    _run(*check)
    _run(*freeze)
    frozen = Path("runs/fresh/inputs")
    assert (frozen / page).read_bytes() == (target / page).read_bytes()
    assert not (frozen / _REPORT.parent).exists()
    assert _snapshot(source) == snapshot


def test_unchanged_and_protected_migration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refuse overlaps, links, populated directories and immutable snapshots."""
    monkeypatch.chdir(tmp_path)
    _run("scaffold", "specialization", "--output", "before")
    source = Path("before")
    _run("freeze", "--source", "before", "--output", "inputs")
    snapshot = _snapshot(source)
    frozen = _snapshot(Path("inputs"))
    cmd = ("migrate", "--source", "before", "--output")
    assert _run(*cmd, "after")["report"]["skills"][0]["status"] == "unchanged"
    _run("validate", "--stage", "specialization", "after")
    shutil.rmtree(source / "provenance")
    assert _run(*cmd, "after-unknown", "--dry-run")["report"]["skills"][0]["status"] == "unknown"
    Path("alias").symlink_to("before")
    for target in (
        "before",
        "before/new",
        "after",
        "inputs",
        "inputs/new",
        "alias/new",
    ):
        _run(*cmd, target, ok=False)
    _run("migrate", "--source", "inputs", "--output", "other", ok=False)
    assert _snapshot(Path("inputs")) == frozen
    assert len(snapshot) > 0
