"""Bounded observations for a GPU pool with independent per-device probes."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import Future, wait
from dataclasses import dataclass
from functools import partial
from typing import Any

from .gpu_health import HealthPolicyLike
from .models import GpuTelemetry
from .telemetry import GPUProvider, NvidiaSmiProvider, TelemetryError


@dataclass
class _Observation:
    epoch: int
    started: float
    query: Future[GpuTelemetry | None]


class DeviceMonitor:
    """Keep slow driver scans independent of grant and queue locks.

    Parameters
    ----------
    provider
        Trusted host inventory and telemetry source.
    policy
        Operator's resolved observation budgets.
    """

    def __init__(self, provider: GPUProvider, policy: HealthPolicyLike) -> None:
        self.provider = provider
        self.policy = policy
        self._lock = threading.Lock()
        self._pending: dict[str, Future[Any]] = {}
        self._observing: dict[str, _Observation] = {}

    def _start[T](self, key: str, query: Callable[[], T]) -> Future[T]:
        with self._lock:
            prior = self._pending.get(key)
            if prior is not None and not prior.done():
                return prior
            task: Future[T] = Future()
            self._pending[key] = task

        def run() -> None:
            try:
                task.set_result(query())
            except BaseException as exc:  # noqa: BLE001
                task.set_exception(exc)

        threading.Thread(target=run, name="gpu-observation", daemon=True).start()
        return task

    def _one(self, uuid: str, timeout: float) -> GpuTelemetry | None:
        if isinstance(self.provider, NvidiaSmiProvider):
            return self.provider.probe_device(uuid, timeout)
        return self.provider.probe_all([uuid]).get(uuid)

    def single(self, uuid: str, timeout: float) -> GpuTelemetry | None:
        """Return a bounded independent reading for a grant or recovery check."""
        try:
            return self._start(uuid, lambda: self._one(uuid, timeout)).result(timeout)
        except (OSError, TelemetryError):
            return None

    def scoped(self, uuids: Sequence[str], since: float) -> dict[str, GpuTelemetry]:
        """Check leased UUIDs in parallel without depending on a global scan."""
        budget = self.policy.probe_timeout_seconds
        checks = {
            u: self._start("lease:" + u, partial(self._one, u, budget)) for u in uuids
        }
        wait(checks.values(), timeout=budget)
        return {
            u: sample
            for u, query in checks.items()
            if query.done()
            and not query.exception()
            and (sample := query.result()) is not None
            and sample.uuid == u
            and since <= sample.probed_at <= time.monotonic()
            and time.monotonic() - sample.probed_at
            <= self.policy.sample_max_age_seconds
        }

    def inventory(self) -> dict[str, int] | None:
        """Confirm a complete, non-ambiguous physical identity observation."""
        try:
            rows = self._start("inventory", self.provider.discover_gpus).result(
                self.policy.probe_timeout_seconds
            )
        except (TelemetryError, OSError):
            return None
        if len({i for i, _ in rows}) != len(rows) or len({u for _, u in rows}) != len(
            rows
        ):
            return None
        return {u: i for i, u in rows}

    def read(
        self,
        uuids: Sequence[str],
        bulk: Callable[[], dict[str, GpuTelemetry]],
        epochs: dict[str, int],
        barriers: dict[str, float],
        indices: dict[str, int],
    ) -> tuple[dict[str, GpuTelemetry], dict[str, int] | None, set[str]]:
        """Read one shared pass, isolating missed devices without a global barrier."""
        budget = self.policy.probe_timeout_seconds
        grace = min(self.policy.scan_interval_seconds, budget)
        try:
            readings = dict(self._start("bulk", bulk).result(grace))
        except (OSError, TelemetryError):
            readings = {}
        missed = [
            u
            for u in uuids
            if u not in readings
            or readings[u].probed_at < barriers[u]
            or readings[u].uuid != u
            or readings[u].index != indices[u]
        ]
        with self._lock:
            for u in readings:
                if u not in missed:
                    self._observing.pop(u, None)
        if not missed:
            return readings, None, set()
        discovery = self._start("inventory", self.provider.discover_gpus)
        pending: dict[str, _Observation] = {}
        for u in missed:
            readings.pop(u, None)
            with self._lock:
                prior = self._observing.get(u)
            if prior is None:
                started = time.monotonic()
                query = self._start("monitor:" + u, partial(self._one, u, budget))
                with self._lock:
                    prior = self._observing.setdefault(
                        u, _Observation(epochs[u], started, query)
                    )
            pending[u] = prior
        checks: list[Future[Any]] = [
            discovery,
            *(item.query for item in pending.values()),
        ]
        wait(checks, timeout=grace)
        inventory = None
        if discovery.done() and not discovery.exception():
            found = discovery.result()
            if (
                len({idx for idx, _ in found})
                == len({u for _, u in found})
                == len(found)
            ):
                inventory = {u: idx for idx, u in found}
        failed: set[str] = set()
        for u, item in pending.items():
            if not item.query.done():
                continue
            with self._lock:
                if self._observing.get(u) is not item:
                    continue
                self._observing.pop(u)
            if epochs[u] != item.epoch:
                continue
            barriers[u] = item.started
            if item.query.exception() or item.query.result() is None:
                failed.add(u)
            else:
                sample = item.query.result()
                if (
                    sample
                    and item.started <= sample.probed_at
                    and time.monotonic() - item.started <= budget
                ):
                    readings[u] = sample
        return readings, inventory, failed if readings else set()
