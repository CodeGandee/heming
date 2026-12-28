"""Bounded parallel observations for plugin-managed resources."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import Future, wait
from dataclasses import dataclass
from functools import partial
from typing import Any, Protocol

from .health import HealthPolicy
from .models import ResourceTelemetry


class ProbeError(RuntimeError):
    """Raised when a resource telemetry backend probe fails."""


class ResourceProbeProvider(Protocol):
    """Protocol implemented by optional resource telemetry backends."""

    def discover_resources(self) -> list[tuple[int, str]]:
        """Discover ``(index, resource_id)`` tuples for all managed resources."""

    def probe_all(self, resource_ids: Sequence[str]) -> dict[str, ResourceTelemetry]:
        """Probe all requested resources and return telemetry keyed by resource ID."""

    def probe_resource(
        self, resource_id: str, timeout: float
    ) -> ResourceTelemetry | None:
        """Probe a single resource with a bounded timeout."""


@dataclass
class _Observation:
    epoch: int
    started: float
    query: Future[ResourceTelemetry | None]


class ResourceMonitor:
    """Keep slow backend probes independent of grant and queue locks.

    Parameters
    ----------
    provider
        Resource inventory and telemetry provider.
    policy
        Resolved observation budgets.
    """

    def __init__(self, provider: ResourceProbeProvider, policy: HealthPolicy) -> None:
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

        threading.Thread(target=run, name="resource-observation", daemon=True).start()
        return task

    def _one(self, resource_id: str, timeout: float) -> ResourceTelemetry | None:
        return self.provider.probe_resource(resource_id, timeout)

    def single(self, resource_id: str, timeout: float) -> ResourceTelemetry | None:
        """Return a bounded independent reading for a grant or recovery check."""
        try:
            return self._start(
                resource_id, lambda: self._one(resource_id, timeout)
            ).result(timeout)
        except (OSError, ProbeError):
            return None

    def scoped(
        self, resource_ids: Sequence[str], since: float
    ) -> dict[str, ResourceTelemetry]:
        """Check leased resources in parallel without depending on a global scan.

        Parameters
        ----------
        resource_ids
            Exact resource IDs to probe.
        since
            Monotonic lower bound ensuring stale readings are discarded.
        """
        budget = self.policy.probe_timeout_seconds
        checks = {
            rid: self._start("lease:" + rid, partial(self._one, rid, budget))
            for rid in resource_ids
        }
        wait(checks.values(), timeout=budget)
        return {
            rid: sample
            for rid, query in checks.items()
            if query.done()
            and not query.exception()
            and (sample := query.result()) is not None
            and sample.resource_id == rid
            and since <= sample.probed_at <= time.monotonic()
            and time.monotonic() - sample.probed_at
            <= self.policy.sample_max_age_seconds
        }

    def inventory(self) -> dict[str, int] | None:
        """Confirm a complete, non-ambiguous resource inventory observation."""
        try:
            rows = self._start("inventory", self.provider.discover_resources).result(
                self.policy.probe_timeout_seconds
            )
        except (ProbeError, OSError):
            return None
        if len({i for i, _ in rows}) != len(rows) or len({r for _, r in rows}) != len(
            rows
        ):
            return None
        return {r: i for i, r in rows}

    def read(
        self,
        resource_ids: Sequence[str],
        bulk: Callable[[], dict[str, ResourceTelemetry]],
        epochs: dict[str, int],
        barriers: dict[str, float],
        indices: dict[str, int],
    ) -> tuple[dict[str, ResourceTelemetry], dict[str, int] | None, set[str]]:
        """Read one shared pass, isolating missed resources without a global barrier."""
        budget = self.policy.probe_timeout_seconds
        grace = min(self.policy.scan_interval_seconds, budget)
        try:
            readings = dict(self._start("bulk", bulk).result(grace))
        except (OSError, ProbeError):
            readings = {}
        missed = [
            rid
            for rid in resource_ids
            if rid not in readings
            or readings[rid].probed_at < barriers[rid]
            or readings[rid].resource_id != rid
            or readings[rid].index != indices[rid]
        ]
        with self._lock:
            for rid in readings:
                if rid not in missed:
                    self._observing.pop(rid, None)
        if not missed:
            return readings, None, set()
        discovery = self._start("inventory", self.provider.discover_resources)
        pending: dict[str, _Observation] = {}
        for rid in missed:
            readings.pop(rid, None)
            with self._lock:
                prior = self._observing.get(rid)
            if prior is None:
                started = time.monotonic()
                query = self._start("monitor:" + rid, partial(self._one, rid, budget))
                with self._lock:
                    prior = self._observing.setdefault(
                        rid, _Observation(epochs[rid], started, query)
                    )
            pending[rid] = prior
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
                == len({rid for _, rid in found})
                == len(found)
            ):
                inventory = {rid: idx for idx, rid in found}
        failed: set[str] = set()
        for rid, item in pending.items():
            if not item.query.done():
                continue
            with self._lock:
                if self._observing.get(rid) is not item:
                    continue
                self._observing.pop(rid)
            if epochs[rid] != item.epoch:
                continue
            barriers[rid] = item.started
            if item.query.exception() or item.query.result() is None:
                failed.add(rid)
            else:
                sample = item.query.result()
                if (
                    sample
                    and item.started <= sample.probed_at
                    and time.monotonic() - item.started <= budget
                ):
                    readings[rid] = sample
        return readings, inventory, failed if readings else set()
