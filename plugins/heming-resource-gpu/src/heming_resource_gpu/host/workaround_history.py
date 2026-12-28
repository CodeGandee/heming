"""Host-wide incident receipts and monotonic retry deadlines."""

from __future__ import annotations

import socket
import threading
import time
from copy import deepcopy
from dataclasses import dataclass
from typing import Protocol
from uuid import uuid4

from heming.mgr.storage import ManagerStore

from ..watchdog.ledger import NS, boot_id, boot_ns
from .contracts import Document

_KIND = "workaround_incidents"


class RetrySettings(Protocol):
    """Limits supplied by a handler's validated operator policy."""

    @property
    def initial_s(self) -> float: ...
    @property
    def multiplier(self) -> float: ...
    @property
    def maximum_s(self) -> float: ...


@dataclass(frozen=True)
class Instant:
    """One boot-scoped time observation with a wall clock for operator display."""

    boot: str
    elapsed_ns: int
    utc: float


def now() -> Instant:
    """Read current Linux boot identity and suspend-aware time."""
    return Instant(boot_id(), boot_ns(), time.time())


def retry_after(receipt: Document, policy: RetrySettings, at: Instant) -> None:
    """Persist an ineffective attempt's delay without unbounded exponentiation.

    Parameters
    ----------
    receipt, policy, at
        Mutable incident, effective retry settings and completion timestamp.
    """
    count = receipt["failures"] + 1
    delay = float(policy.initial_s)
    if policy.multiplier > 1:
        for _ in range(count - 1):
            delay = min(policy.maximum_s, delay * policy.multiplier)
            if delay >= policy.maximum_s:
                break
    receipt.update(
        failures=count,
        delay_s=delay,
        retry_boot=at.boot,
        retry_ns=at.elapsed_ns + int(delay * NS),
        next_eligible_at=at.utc + delay,
    )


def cooling(receipt: Document, at: Instant) -> bool:
    """Keep the original boot deadline or conservatively renew after reboot."""
    if not receipt.get("failures"):
        return False
    if receipt["retry_boot"] != at.boot:
        delay = receipt["delay_s"]
        receipt.update(
            retry_boot=at.boot,
            retry_ns=at.elapsed_ns + int(delay * NS),
            next_eligible_at=at.utc + delay,
        )
    return bool(at.elapsed_ns < receipt["retry_ns"])


def incident(uuid: str, handler: str, at: Instant) -> Document:
    """Create one open incident, independent of the lifetime of a scheduler."""
    return {
        "host": socket.gethostname(),
        "uuid": uuid,
        "handler": handler,
        "incident_id": uuid4().hex,
        "created_at": at.utc,
        "boot_id": at.boot,
        "disposition": "observed",
        "reason": "candidate",
        "failures": 0,
        "next_eligible_at": None,
        "triggers": [],
        "attempts": [],
        "held": False,
    }


def resolved(receipt: Document, reason: str, at: Instant) -> None:
    """Close the incident only after verified return to ordinary eligibility."""
    receipt.update(
        disposition="recovered",
        reason=reason,
        resolved_at=at.utc,
        failures=0,
        next_eligible_at=None,
        held=False,
    )
    for key in ("retry_boot", "retry_ns", "delay_s"):
        receipt.pop(key, None)


class History:
    """Serialize public receipts and private execution identities in the host store.

    Parameters
    ----------
    store
        The host authority's durable document store. One coordinator writes
        a given physical UUID at a time. Readers receive isolated snapshots.
    """

    def __init__(self, store: ManagerStore):
        self.store = store
        self._lock = threading.RLock()
        self._open: dict[tuple[str, str], Document] = {}
        for row in store.documents(_KIND).values():
            if row["disposition"] != "recovered":
                key = row["uuid"], row["handler"]
                if key in self._open:
                    raise ValueError("conflicting workaround incidents")
                self._open[key] = row

    def current(self, uuid: str, handler: str) -> Document | None:
        """Read the latest outstanding incident across allocation generations."""
        with self._lock:
            return deepcopy(self._open.get((uuid, handler)))

    def poll_delay(self, at: Instant) -> float:
        """Wake for the nearest due observation without busy-waiting on a slow probe."""
        with self._lock:
            delay = min(
                (
                    (row["attempts"][-1]["next_poll_ns"] - at.elapsed_ns) / NS
                    for row in self._open.values()
                    if row["attempts"]
                    and row["attempts"][-1].get("verification") == "pending"
                ),
                default=0.5,
            )
            return max(0.05, min(0.5, delay))

    def publish(self, row: Document, at: Instant) -> None:
        """Commit each material transition together with its audit event."""
        key = row["uuid"], row["handler"]
        with self._lock:
            prev = self._open.get(key)
            if prev is not None and prev["incident_id"] != row["incident_id"]:
                raise ValueError("concurrent workaround incident")
            if prev == row:
                return
            row["updated_at"] = at.utc
            self.store.put_documents(
                {(_KIND, row["incident_id"]): row},
                "workaround_transition",
                incident_id=row["incident_id"],
                disposition=row["disposition"],
                gpu_uuid=row["uuid"],
                handler=row["handler"],
            )
            if row["disposition"] == "recovered":
                self._open.pop(key, None)
            else:
                self._open[key] = deepcopy(row)

    def inspect(self, filters: Document) -> Document:
        """Return only allowlisted operator evidence, never raw executor state."""
        if set(filters) - {"uuid", "handler", "incident_id"} or any(
            not isinstance(v, str) or not v for v in filters.values()
        ):
            raise ValueError("invalid incident filter")
        results = []
        for item in self.store.documents(_KIND).values():
            if any(item.get(k) != v for k, v in filters.items()):
                continue
            for attempt in item["attempts"]:
                attempt.pop("token", None)
                attempt.pop("settings", None)
                target = attempt.pop("target", None)
                if target:
                    attempt["target"] = {
                        k: target[k]
                        for k in (
                            "backend",
                            "pid",
                            "boot_id",
                            "start_ticks",
                            "container_id",
                            "allocation_mib",
                        )
                        if k in target
                    }
            results.append(item)
        return {"incidents": results}
