"""Independent evidence for a single low-risk CUDA context refresh."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

from ..watchdog.gpu_telemetry import GpuSample
from .contracts import Document

if TYPE_CHECKING:
    from .workaround_policy import WorkaroundSettings

CUDA = "stale_cuda_utilization"
MIB = 1 << 20
_XID = re.compile(
    r"\bNVRM: Xid \((?:PCI:)?([\da-f:]+)(?:\.\d)?\): (\d+)", re.IGNORECASE
)


def driver_events(since: float) -> dict[str, set[int]]:
    """Map recent local journal events to physical UUIDs without probing CUDA.

    Parameters
    ----------
    since
        UTC timestamp of the previous poll. Journal access is optional.
    """
    events: dict[str, set[int]] = {}
    if not Path("/proc/driver/nvidia/gpus").exists():
        return events
    journal = subprocess.run(
        [
            "journalctl",
            "-k",
            "-b",
            "-q",
            "--no-pager",
            "--since",
            f"@{since:.6f}",
            "--grep",
            "NVRM: Xid",
            "-n",
            "256",
            "-o",
            "json",
        ],
        text=True,
        capture_output=True,
        timeout=3,
        check=False,
    )
    if journal.returncode:
        return events
    cards: dict[str, str] = {}
    for line in journal.stdout.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict) or not isinstance(entry.get("MESSAGE"), str):
            continue
        match = _XID.search(entry["MESSAGE"])
        if not match:
            continue
        bus, xid = match.groups()
        if bus not in cards:
            info = (
                Path("/proc/driver/nvidia/gpus") / (bus.lower() + ".0") / "information"
            )
            for item in info.read_text().splitlines():
                if item.startswith("GPU UUID:"):
                    cards[bus] = item.partition(":")[2].strip()
        if bus in cards:
            events.setdefault(cards[bus], set()).add(int(xid))
    return events


def effective_bytes(snap: Document) -> int | None:
    """Deduct the exact verified live allocation from scheduler evidence.

    Parameters
    ----------
    snap
        Current physical scheduler snapshot for the same UUID and generation.
    """
    used, credit = snap["memory_used_mib"], snap["signal_bytes"]
    if (
        used is None
        or not snap.get("signal_verified")
        or snap.get("sm_active")
        or credit < 0
        or bool(credit) != bool(snap["signal_active"])
        or credit
        and not snap.get("signal_generation")
    ):
        return None
    net = int(used) * MIB - int(credit)
    return net if net >= 0 else None


def classify(uuid: str, reading: GpuSample, policy: WorkaroundSettings) -> str:
    """Classify a dedicated sample, distinguishing contexts from open files.

    Parameters
    ----------
    uuid, reading, policy
        Physical allocation, current driver evidence and active thresholds.
    """
    limits = policy.detection
    if reading.gpu_uuid != uuid or not reading.pci:
        return "identity_changed"
    if reading.recovery_action != "None":
        return (
            "driver_recovery_required"
            if reading.recovery_action
            else "driver_status_unknown"
        )
    if reading.processes is None:
        return "process_visibility_unknown"
    if reading.processes:
        return "foreign_work"
    if reading.graphics_pct is None or reading.sm_pct is None:
        return "activity_unknown"
    if not (
        0 <= reading.graphics_pct <= limits.max_graphics_activity_pct
        and 0 <= reading.sm_pct <= limits.max_sm_activity_pct
    ):
        return "hardware_active"
    if policy.mode == "automatic" and (reading.graphics_pct or reading.sm_pct):
        return "hardware_active"
    if not 0 <= reading.used_mib < limits.vram_threshold_mib:
        return "memory_in_use"
    if not 0 <= reading.utilization <= 100:
        return "utilization_unknown"
    if reading.utilization == 0:
        return "idle"
    if limits.utilization_pct <= reading.utilization <= 100:
        return "suspect"
    return "utilization_changed"


def evidence(reading: GpuSample) -> Document:
    """Retain sample values without publishing foreign process details."""
    return {
        "pci": reading.pci,
        "boot_ns": reading.observed_boot_ns,
        "utilization_pct": reading.utilization,
        "used_mib": reading.used_mib,
        "graphics_pct": reading.graphics_pct,
        "sm_pct": reading.sm_pct,
        "process_count": None if reading.processes is None else len(reading.processes),
        "file_clients": None if reading.clients is None else len(reading.clients),
        "recovery_action": reading.recovery_action,
    }
