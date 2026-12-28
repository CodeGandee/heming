"""Host ``/proc`` inspection, PID-namespace verification, and safe process-tree teardown."""

from __future__ import annotations

import contextlib
import os
import signal
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")


@dataclass(frozen=True)
class ProcIdentity:
    """Verified kernel identity for a single host process.

    Attributes
    ----------
    pid
        Host PID in the inspector's PID namespace.
    ppid
        Host parent PID parsed from ``/proc/<pid>/stat``.
    start_ticks
        Kernel process start time in clock ticks (field 22 of ``/proc/<pid>/stat``).
    pid_namespace
        Symlink target of ``/proc/<pid>/ns/pid`` (for example ``"pid:[4026531836]"``),
        or ``None`` if unreadable.
    nspids
        Namespace PID chain parsed from ``NSpid:`` in ``/proc/<pid>/status``, ordered
        from outer (host) namespace to innermost container namespace.
    uid
        Effective UID parsed from ``Uid:`` in ``/proc/<pid>/status``, or ``None``.
    """

    pid: int
    ppid: int
    start_ticks: int
    pid_namespace: str | None = None
    nspids: tuple[int, ...] = ()
    uid: int | None = None


class ProcReader(Protocol):
    """Protocol for reading host process metadata (injectable for deterministic tests)."""

    def boot_id(self) -> str:
        """Return the host kernel boot UUID."""

    def read_process(self, pid: int) -> ProcIdentity | None:
        """Read verified metadata for ``pid``, returning ``None`` if exited/unreadable."""

    def list_processes(self) -> dict[int, ProcIdentity]:
        """Snapshot all readable processes keyed by host PID."""


def read_boot_id() -> str:
    """Read the Linux kernel boot UUID from ``/proc/sys/kernel/random/boot_id``."""
    try:
        return _BOOT_ID_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown-boot"


def parse_proc_stat(stat_text: str) -> tuple[int, int, int] | None:
    """Parse ``(pid, ppid, start_ticks)`` from ``/proc/<pid>/stat`` text.

    Handles process ``comm`` names containing spaces or nested parentheses by
    locating the final ``')'`` delimiter.

    Parameters
    ----------
    stat_text
        Raw contents of ``/proc/<pid>/stat``.

    Returns
    -------
    tuple[int, int, int] | None
        ``(pid, ppid, start_ticks)``, or ``None`` if malformed.
    """
    rparen = stat_text.rfind(")")
    lparen = stat_text.find("(")
    if lparen == -1 or rparen <= lparen:
        return None
    try:
        pid = int(stat_text[:lparen].strip())
        fields = stat_text[rparen + 1 :].split()
        # After ")": field[0] = state (field 3), field[1] = ppid (field 4),
        # field[19] = starttime (field 22).
        if len(fields) < 20:
            return None
        ppid = int(fields[1])
        start_ticks = int(fields[19])
    except ValueError:
        return None
    return pid, ppid, start_ticks


def parse_proc_status(status_text: str) -> tuple[tuple[int, ...], int | None]:
    """Parse ``NSpid`` chain and effective UID from ``/proc/<pid>/status``.

    Parameters
    ----------
    status_text
        Raw contents of ``/proc/<pid>/status``.

    Returns
    -------
    tuple[tuple[int, ...], int | None]
        ``(nspids, effective_uid)``.
    """
    nspids: tuple[int, ...] = ()
    uid: int | None = None
    for line in status_text.splitlines():
        if line.startswith("NSpid:"):
            parts = line.split(":", 1)[1].split()
            try:
                nspids = tuple(int(part) for part in parts)
            except ValueError:
                nspids = ()
        elif line.startswith("Uid:"):
            parts = line.split(":", 1)[1].split()
            if len(parts) >= 2:
                try:
                    uid = int(parts[1])
                except ValueError:
                    uid = None
    return nspids, uid


class LinuxProcReader:
    """Live Linux ``/proc`` reader implementing ``ProcReader``."""

    def __init__(self, proc_root: Path = Path("/proc")) -> None:
        self._proc_root = proc_root

    def boot_id(self) -> str:
        """Return the host kernel boot UUID."""
        boot_file = self._proc_root / "sys/kernel/random/boot_id"
        try:
            return boot_file.read_text(encoding="utf-8").strip()
        except OSError:
            return "unknown-boot"

    def read_process(self, pid: int) -> ProcIdentity | None:
        """Read verified metadata for ``pid`` from ``/proc/<pid>``."""
        if pid <= 0:
            return None
        proc_dir = self._proc_root / str(pid)
        try:
            stat_text = (proc_dir / "stat").read_text(encoding="utf-8")
        except OSError:
            return None
        parsed = parse_proc_stat(stat_text)
        if parsed is None:
            return None
        # A child may await waitpid in its supervisor. It has exited and
        # cannot hold active resources or receive further signals.
        if stat_text.rsplit(")", 1)[1].split()[0] in {"Z", "X", "x"}:
            return None
        parsed_pid, ppid, start_ticks = parsed
        if parsed_pid != pid:
            return None

        pid_ns: str | None = None
        with contextlib.suppress(OSError):
            pid_ns = os.readlink(proc_dir / "ns/pid")

        nspids: tuple[int, ...] = (pid,)
        uid: int | None = None
        with contextlib.suppress(OSError):
            parsed_ns, uid = parse_proc_status(
                (proc_dir / "status").read_text(encoding="utf-8")
            )
            if parsed_ns:
                nspids = parsed_ns

        return ProcIdentity(
            pid=pid,
            ppid=ppid,
            start_ticks=start_ticks,
            pid_namespace=pid_ns,
            nspids=nspids,
            uid=uid,
        )

    def list_processes(self) -> dict[int, ProcIdentity]:
        """Snapshot all readable numeric entries under ``/proc``."""
        result: dict[int, ProcIdentity] = {}
        try:
            entries = os.listdir(self._proc_root)
        except OSError:
            return result
        for name in entries:
            if not name.isdigit():
                continue
            pid = int(name)
            info = self.read_process(pid)
            if info is not None:
                result[pid] = info
        return result

    def tree_snapshot(
        self, root_pid: int, root_start_ticks: int | None
    ) -> dict[int, ProcIdentity]:
        """Collect fresh candidates for one descendant walk.

        Parameters
        ----------
        root_pid
            Anchor host PID.
        root_start_ticks
            Anchor start ticks. A specialized reader may narrow the snapshot
            before the shared parent and start-time checks.
        """
        del root_pid, root_start_ticks
        return self.list_processes()


def process_start_ticks(pid: int, reader: ProcReader | None = None) -> int | None:
    """Return kernel ``starttime`` ticks for ``pid``, or ``None`` if unavailable."""
    proc = (reader or LinuxProcReader()).read_process(pid)
    return None if proc is None else proc.start_ticks


def descendant_pids(
    root_pid: int,
    root_start_ticks: int | None,
    reader: ProcReader,
) -> dict[int, ProcIdentity]:
    """Return ``root_pid`` and all verified host descendants currently alive.

    If ``root_start_ticks`` is provided and does not match the current process
    at ``root_pid``, returns an empty mapping so PID reuse cannot match an
    unrelated process tree.

    Parameters
    ----------
    root_pid
        Ancestor host PID.
    root_start_ticks
        Expected kernel start ticks for ``root_pid`` (or ``None`` to skip tick check).
    reader
        Process table reader.

    Returns
    -------
    dict[int, ProcIdentity]
        Mapping of host PID -> ``ProcIdentity`` for ``root_pid`` and all descendants.
    """
    snapshot = (
        reader.tree_snapshot(root_pid, root_start_ticks)
        if isinstance(reader, LinuxProcReader)
        else reader.list_processes()
    )
    root = snapshot.get(root_pid)
    if root is None or root.pid != root_pid:
        return {}
    if root_start_ticks is not None and root.start_ticks != root_start_ticks:
        return {}

    children_by_ppid: dict[int, list[ProcIdentity]] = {}
    for proc in snapshot.values():
        children_by_ppid.setdefault(proc.ppid, []).append(proc)

    owned: dict[int, ProcIdentity] = {root.pid: root}
    queue: list[int] = [root.pid]
    while queue:
        current = queue.pop()
        for child in children_by_ppid.get(current, ()):
            if (
                child.pid not in owned
                and child.start_ticks >= owned[current].start_ticks
            ):
                owned[child.pid] = child
                queue.append(child.pid)
    return owned


def is_owned_process(
    host_pid: int,
    *,
    lease_host_pid: int | None,
    lease_start_ticks: int | None,
    lease_pid_namespace: str | None,
    lease_nspids: tuple[int, ...],
    descendants_before: dict[int, ProcIdentity],
    descendants_after: dict[int, ProcIdentity],
    known_pids: Iterable[int],
    reader: ProcReader,
    allow_admin_host_known_pids: bool = False,
) -> bool:
    """Determine whether a host process PID belongs to an active lease.

    Uses bracketed host ``/proc`` descendant snapshots plus Linux PID-namespace
    (``/proc/<pid>/ns/pid`` and ``NSpid:``) verification so container-local
    ``known_pids`` can never collide with unrelated host PIDs or processes in
    other containers.

    Parameters
    ----------
    host_pid
        Host PID observed by a resource backend probe.
    lease_host_pid
        Verified host PID of the lease owner (from ``SO_PEERCRED`` or request).
    lease_start_ticks
        Expected start ticks of ``lease_host_pid``.
    lease_pid_namespace
        PID namespace symlink target of ``lease_host_pid``.
    lease_nspids
        ``NSpid`` chain of ``lease_host_pid``.
    descendants_before
        Host descendant snapshot taken immediately before the backend probe.
    descendants_after
        Host descendant snapshot taken immediately after the backend probe.
    known_pids
        Caller-reported PIDs (in the caller's own PID namespace).
    reader
        Process table reader.
    allow_admin_host_known_pids
        When ``True`` (for trusted host-side ``admin.sock`` services), also
        accept ``known_pids`` directly in the host PID namespace when verified alive.

    Returns
    -------
    bool
        ``True`` if ``host_pid`` is verified as belonging to this lease.
    """
    if host_pid in descendants_before or host_pid in descendants_after:
        return True

    known_set = {int(pid) for pid in known_pids if isinstance(pid, int) and pid > 0}
    if not known_set:
        return False

    proc = reader.read_process(host_pid)
    if proc is None:
        return False

    if lease_host_pid is not None and lease_start_ticks is not None:
        anchor = reader.read_process(lease_host_pid)
        if (
            anchor is None or anchor.start_ticks != lease_start_ticks
        ) and not allow_admin_host_known_pids:
            return False

    if lease_pid_namespace is not None and proc.pid_namespace is not None:
        if proc.pid_namespace == lease_pid_namespace:
            depth_idx = max(0, len(lease_nspids) - 1)
            if depth_idx < len(proc.nspids):
                return proc.nspids[depth_idx] in known_set
            return proc.pid in known_set
        return bool(allow_admin_host_known_pids and host_pid in known_set)

    return bool(allow_admin_host_known_pids and host_pid in known_set)


def _signal_verified_targets(
    targets: dict[int, int],
    sig: int,
    reader: ProcReader,
) -> list[int]:
    """Send ``sig`` only to PIDs whose ``start_ticks`` still match."""
    alive: list[int] = []
    for pid, expected_ticks in targets.items():
        proc = reader.read_process(pid)
        if proc is None or proc.start_ticks != expected_ticks:
            continue
        alive.append(pid)
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.kill(pid, sig)
    return alive


def terminate_process_tree(
    root_pid: int,
    root_start_ticks: int | None,
    *,
    use_process_group: bool,
    grace_s: float = 2.0,
    reader: ProcReader | None = None,
    poll_interval_s: float = 0.05,
) -> bool:
    """Terminate a child process and all verified descendants cleanly.

    When ``use_process_group`` is ``True`` (non-TTY mode with ``start_new_session=True``),
    signals both the process group via ``os.killpg`` AND any verified ``/proc``
    descendants (catching grandchildren that called ``setsid()``). When
    ``use_process_group`` is ``False`` (interactive TTY mode), signals only the
    verified ``/proc`` descendant tree so the caller's controlling terminal and
    session are never disrupted.

    Parameters
    ----------
    root_pid
        Child PID to terminate.
    root_start_ticks
        Captured ``starttime`` ticks of ``root_pid``.
    use_process_group
        Whether ``root_pid`` leads a dedicated process group.
    grace_s
        Seconds to wait after ``SIGTERM`` before escalating to ``SIGKILL``.
    reader
        Optional process table reader (defaults to ``LinuxProcReader``).
    poll_interval_s
        Polling interval while waiting for exit.

    Returns
    -------
    bool
        ``True`` if all verified processes in the tree have exited.
    """
    proc_reader = reader or LinuxProcReader()
    targets: dict[int, int] = {}

    def collect_targets() -> dict[int, int]:
        snapshot = proc_reader.list_processes()
        root = snapshot.get(root_pid)
        if (
            not targets
            and root
            and (root_start_ticks is None or root.start_ticks == root_start_ticks)
        ):
            targets[root_pid] = root.start_ticks
        alive = {
            pid: ticks
            for pid, ticks in targets.items()
            if pid in snapshot and snapshot[pid].start_ticks == ticks
        }
        children: dict[int, list[ProcIdentity]] = {}
        for proc in snapshot.values():
            children.setdefault(proc.ppid, []).append(proc)
        queue = list(alive)
        while queue:
            pid = queue.pop()
            for child in children.get(pid, []):
                if child.pid not in targets and child.start_ticks >= alive[pid]:
                    targets[child.pid] = alive[child.pid] = child.start_ticks
                    queue.append(child.pid)
        return alive

    def deliver(current: dict[int, int], sig: signal.Signals) -> None:
        if use_process_group and root_pid in current:
            leader = proc_reader.read_process(root_pid)
            if leader is not None and leader.start_ticks == current[root_pid]:
                with contextlib.suppress(OSError):
                    os.killpg(root_pid, sig)
        _signal_verified_targets(current, sig, proc_reader)

    active = collect_targets()
    if not active:
        return True
    deliver(active, signal.SIGTERM)
    deadline = time.monotonic() + max(0.0, grace_s)
    while time.monotonic() < deadline:
        if not collect_targets():
            return True
        time.sleep(poll_interval_s)

    kill_deadline = time.monotonic() + max(1.0, grace_s)
    while time.monotonic() < kill_deadline:
        active = collect_targets()
        if not active:
            return True
        deliver(active, signal.SIGKILL)
        time.sleep(poll_interval_s)
    return not collect_targets()


def build_fake_proc_identities(
    entries: Sequence[ProcIdentity],
) -> dict[int, ProcIdentity]:
    """Build an index mapping host PID to ``ProcIdentity``."""
    return {entry.pid: entry for entry in entries}
