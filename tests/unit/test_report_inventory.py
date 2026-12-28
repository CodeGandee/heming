"""Verify integrity checks for the independently installed report service."""

from __future__ import annotations

import hashlib
import json
import platform
import runpy
from pathlib import Path

import pytest


def test_report_release_integrity(tmp_path: Path) -> None:
    """Reject missing report authorization and tampered wheel content."""
    inventory = (
        Path(__file__).resolve().parents[2] / "dockers/heming-report/inventory.py"
    )
    check = runpy.run_path(str(inventory))["_check"]
    wheels = {
        name + "-0.1.0-py3-none-any.whl": hashlib.sha256(name.encode()).hexdigest()
        for name in ("heming", "heming_task_report")
    }
    for path in wheels:
        (tmp_path / path).write_text(path.split("-")[0])
    pin = {
        "distribution": "heming-task-report",
        "version": "0.1.0",
        "group": "heming.tasks",
        "name": "report",
    }
    document = tmp_path / "release.json"
    release = {
        "schema_version": 1,
        "platforms": ["linux-64", "linux-aarch64"],
        "plugins": ["heming-task-report"],
        "release": "0.1.0",
        "wheels": wheels,
    }
    document.write_text(json.dumps({**release, "extensions": []}))
    with pytest.raises(ValueError, match="incompatible"):
        check(tmp_path, False)
    document.write_text(json.dumps({**release, "extensions": [pin]}))
    expected = "linux-aarch64" if platform.machine() == "aarch64" else "linux-64"
    assert check(tmp_path, False) == {
        "platform": expected,
        "wheels": wheels,
        "release": "0.1.0",
    }
    (tmp_path / next(iter(wheels))).write_text("changed")
    with pytest.raises(ValueError, match="checksum"):
        check(tmp_path, False)
