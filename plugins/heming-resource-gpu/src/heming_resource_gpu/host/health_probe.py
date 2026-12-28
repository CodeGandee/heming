"""Host-owned capability checks for a single quarantined GPU."""

from __future__ import annotations

import subprocess
import time
from collections.abc import Callable
from typing import TYPE_CHECKING

from ..telemetry import NvidiaSmiProvider, fleet_idle
from .docker import ClockRejected, DeviceUnavailable, Hardware
from .guard import Guard
from .profiles import _check_clocks

if TYPE_CHECKING:
    from .scheduler import Pool


def verify_health(
    pool: Pool,
    uuid: str,
    *,
    operator: bool = False,
    hardware: Callable[..., Hardware] | None = None,
) -> bool | None:
    """Verify a fault while the caller holds the UUID's intervention lock.

    Parameters
    ----------
    pool, uuid
        Current managed authority and physical target.
    operator
        Allow a manual check even when automatic probes are disabled.
    hardware
        Explicit test backend. Only a real host provider can select the driver.

    Returns
    -------
    bool or None
        Whether the device recovered, or None if another obligation prevented
        starting a check. Ordinary admission always requires fresh telemetry.
    """
    # Join the same per-UUID exclusion used by booking and standby effects.
    # A late native allocation cannot race a clock or idle check.
    signals = pool.state.signal_controller
    gate = signals.gpu_lock(uuid)
    if not gate.acquire(blocking=False):
        return None
    try:
        if signals.backend.snapshot(uuid).active:
            return None
        return _verify_locked(pool, uuid, operator, hardware)
    finally:
        gate.release()


def _verify_locked(
    pool: Pool, uuid: str, operator: bool, hardware: Callable[..., Hardware] | None
) -> bool | None:
    state = pool.state
    claim = state.begin_health_probe(uuid, operator=operator)
    if claim is None:
        return None
    epoch, index, prior = claim
    policy = pool.gpu_policy.gpu_health
    since = time.monotonic()
    budget = policy.recovery.timeout_seconds
    deadline = since + budget
    valid = failed = False
    restored = not prior.probing
    commands = hardware or (
        Hardware if isinstance(pool.provider, NvidiaSmiProvider) else None
    )
    try:
        if not pool.recovery_authorized(uuid) or not state.health_probe_valid(
            uuid, epoch
        ):
            raise OSError("Unverified physical authority")
        remaining = deadline - time.monotonic()
        sample = state.recovery_sample(uuid, remaining) if remaining > 0 else None
        now = time.monotonic()
        valid = bool(
            sample
            and sample.uuid == uuid
            and sample.index == index
            and sample.memory_verified
            and sample.memory_total_mib
            and 0 <= sample.memory_used_mib <= sample.memory_total_mib
            and sample.utilization_pct is not None
            and 0 <= sample.utilization_pct <= 100
            and since <= sample.probed_at <= now <= deadline
            and now - sample.probed_at <= policy.sample_max_age_seconds
        )
        if prior.clock_check:
            clocks = prior.clocks
            safe = valid and fleet_idle(sample, uuid, index, since)
            valid = False
            if safe and commands and clocks and clocks.get("mode") == "locked":
                _check_clocks(clocks)
                driver = commands(deadline=deadline)
                if not pool.recovery_authorized(uuid):
                    raise OSError("Lost clock verification authority")
                initial = driver.sample(uuid)
                if (
                    initial.uuid == uuid
                    and initial.is_idle()
                    and time.monotonic() + clocks["stabilize_s"] < deadline
                    and state.health_probe_valid(uuid, epoch)
                ):
                    # Even a rejected second command may have changed SM clocks.
                    # Persist uncertainty before any effect, and never reset over
                    # a foreign process or allow elapsed time to imply cleanup.
                    restored = False
                    try:
                        driver.lock(uuid, clocks)
                        if time.monotonic() + clocks["stabilize_s"] < deadline:
                            time.sleep(clocks["stabilize_s"])
                            locked = driver.sample(uuid)
                            if locked.uuid == uuid and locked.is_idle():
                                valid = Guard._compliant(locked, clocks)
                                failed = not valid
                    except ClockRejected:
                        failed = True
                    finally:
                        cleanup = commands(deadline=time.monotonic() + budget)
                        current = cleanup.sample(uuid)
                        if (
                            current.uuid == uuid
                            and current.is_idle()
                            and state.health_probe_valid(uuid, epoch)
                        ):
                            restored = cleanup.reset(uuid, clocks)
    except DeviceUnavailable:
        valid = False
        state.report_device_fault(uuid, f"recovery:{epoch}", "device_unavailable")
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        # Shared driver/tool failures cannot count as a new device fault.
        valid = False
    finally:
        recovered = state.finish_health_probe(
            uuid,
            epoch,
            valid and time.monotonic() <= deadline,
            restored=restored,
            capability_failed=failed,
        )
    return recovered
