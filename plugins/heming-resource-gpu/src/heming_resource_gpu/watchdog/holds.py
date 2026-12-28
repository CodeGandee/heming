"""Persistent device holds synchronized with the shared physical UUID lock."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import BinaryIO

from heming_resource_gpu.gpu_bookings import BookingExclusion, gpu_booking_exclusion

from .lease_journal import check_gpu_uuid


@dataclass(frozen=True)
class DeviceHold:
    """Watchdog reservation for a particular host, UUID and incident.

    Attributes
    ----------
    incident_id
        Durable incident allowed to reconcile this hold.
    token
        Unique identity also persisted in the incident before publication.
    """

    host: str
    gpu_uuid: str
    incident_id: str
    token: str


@dataclass(frozen=True)
class ScopeHold:
    """Persistent GPU reservation until a registered workload's scope exits.

    Attributes
    ----------
    job_id, generation, boot_id
        Exact workload generation and host boot allowed to release the hold.
    """

    host: str
    gpu_uuid: str
    job_id: str
    generation: str
    boot_id: str


class DeviceLock:
    """Paths and exclusive lock for a physical GPU shared by all claimants.

    Parameters
    ----------
    root
        Existing shared lease directory.
    gpu_uuid
        Full physical UUID from host inventory.
    """

    def __init__(self, root: Path, gpu_uuid: str) -> None:
        self._gpu_uuid = check_gpu_uuid(gpu_uuid)
        key = hashlib.sha256(self._gpu_uuid.encode()).hexdigest()
        self.lock_path = root / f"{key}.lock"
        self.hold_path = root / f"{key}.watchdog-maintenance"
        self.scheduler_path = root / f"{key}.scheduler-owner"
        self.scope_path = root / f"{key}.watchdog-scope"

    @contextmanager
    def try_lock(self) -> Iterator[BinaryIO | None]:
        """Yield an exclusive descriptor, or None when another owner holds it."""
        fd = os.open(self.lock_path, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW, 0o666)
        with os.fdopen(fd, "rb") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield None
                return
            yield handle

    @property
    def scheduler_reserved(self) -> bool:
        """Report a scheduler-owned reservation requiring independent cleanup."""
        return os.path.lexists(self.scheduler_path)

    @property
    def held(self) -> bool:
        """Report the presence of a watchdog hold, including unreadable holds."""
        return os.path.lexists(self.hold_path)

    @property
    def scope_reserved(self) -> bool:
        """Report a workload reservation awaiting verified scope exit."""
        return os.path.lexists(self.scope_path)

    def booking_reservation(self, owner_uid: int | None) -> BookingExclusion | None:
        """Check the external booking exclusion while holding the GPU lock.

        Parameters
        ----------
        owner_uid
            The configured local executor UID, or None when bookings are disabled.

        Returns
        -------
        BookingExclusion or None
            The active booking or authority error that prevents use, if any.
        """
        if owner_uid is None:
            return None
        return gpu_booking_exclusion(self.lock_path.parent, self._gpu_uuid, owner_uid)

    def read_hold(self) -> DeviceHold | None:
        """Read the marker if it is intact and carries a known format."""
        data = self._read(self.hold_path)
        try:
            return DeviceHold(**data) if data is not None else None
        except TypeError:
            return None

    def read_scope(self) -> ScopeHold | None:
        """Read the exact workload reservation if the marker is intact."""
        data = self._read(self.scope_path)
        try:
            return ScopeHold(**data) if data is not None else None
        except TypeError:
            return None

    @staticmethod
    def _read(path: Path) -> dict[str, str] | None:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as file:
                data = json.loads(file.read(4096))
            if isinstance(data, dict) and all(
                isinstance(value, str) for value in data.values()
            ):
                return data
        except (OSError, TypeError, ValueError):
            pass
        return None

    def publish(self, hold: DeviceHold) -> None:
        """Publish under the shared lock without replacing another reservation.

        Parameters
        ----------
        hold
            Identity committed to the journal before publishing the file.
        """
        self._publish(self.hold_path, asdict(hold))

    def publish_scope(self, hold: ScopeHold) -> None:
        """Persist a scope hold while the launcher still owns its GPU lease."""
        self._publish(self.scope_path, asdict(hold))

    def _publish(self, path: Path, data: dict[str, str]) -> None:
        if self._read(path) == data:
            return
        with tempfile.NamedTemporaryFile(
            mode="w", dir=path.parent, delete=False
        ) as file:
            temporary = Path(file.name)
            try:
                json.dump(data, file)
                file.flush()
                os.fsync(file.fileno())
                os.link(temporary, path)
                self._sync_directory()
            finally:
                temporary.unlink(missing_ok=True)

    def remove(self, verified: DeviceHold) -> bool:
        """Remove exactly the verified hold while the caller owns the lock.

        Parameters
        ----------
        verified
            Identity whose release is already persisted in the journal.

        Returns
        -------
        bool
            Whether this marker was removed.
        """
        return self._remove(self.hold_path, asdict(verified))

    def remove_scope(self, hold: ScopeHold) -> bool:
        """Release precisely this verified scope within the lease cleanup gate."""
        return self._remove(self.scope_path, asdict(hold))

    def _remove(self, path: Path, data: dict[str, str]) -> bool:
        if self._read(path) != data:
            return False
        path.unlink()
        self._sync_directory()
        return True

    def _sync_directory(self) -> None:
        fd = os.open(self.hold_path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
