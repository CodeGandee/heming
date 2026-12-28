"""Test watchdog recovery and cutoff against the PID 1 protocol."""

from pathlib import Path

import pytest

from heming_run_mgr.watchdog import Watchdog


def test_worker_cutoff_preserves_original_identity(tmp_path: Path) -> None:
    config = {"registration": "reg", "generation": 1}
    policy = {"version": 1, "action": "terminate", "grace_s": 2}
    calls: list[str] = []

    def census(msg: dict[str, object]) -> dict[str, int]:
        action = str(msg["action"])
        calls.append(action)
        return {"workers": 0 if "kill" in calls else 2}

    supervisor = Watchdog(config, policy, tmp_path, census)
    cmd = {**config, "cohort": "wave", "cutoff": 100}
    with pytest.raises(PermissionError):
        supervisor.command({**cmd, "action": "arm"}, 1)
    assert supervisor.command({**cmd, "action": "qualify"}, 1)["preflight"]
    assert supervisor.command({**cmd, "action": "arm", "cutoff": 220}, 2)["authoring"]
    revise = {
        "action": "revise",
        "wave_id": "wave",
        "revision": 1,
        "previous_cutoff": 220,
        "cutoff": 270,
    }
    assert supervisor.command(revise, 3)["revision"] == 1
    with pytest.raises(PermissionError):
        supervisor.command({**revise, "cutoff": 280}, 4)
    replacement = Watchdog({**config, "generation": 2}, policy, tmp_path, census)
    assert replacement.command(revise, 4)["original_cutoff"] == 220
    assert replacement.observe(270)["cleanup"] == "pending"
    assert calls.count("terminate") == 1
    assert replacement.observe(272)["cleanup"] == "verified"
    assert "kill" in calls
    with pytest.raises(PermissionError):
        replacement.command(
            {**cmd, "action": "qualify", "cutoff": 300, "generation": 2}, 273
        )
