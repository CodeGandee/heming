"""Read external host executor booking exclusions under the physical GPU lock."""

from __future__ import annotations

import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from typing import Literal

BookingExclusion = Literal["external_booking", "booking_authority_unavailable"]


def gpu_booking_exclusion(
    lock_dir: Path,
    gpu_uuid: str,
    owner_uid: int,
    *,
    registry_name: str = "external-bookings",
) -> BookingExclusion | None:
    """Check a trusted local booking registry without mutating it.

    Parameters
    ----------
    lock_dir
        Host-local shared GPU lock directory.
    gpu_uuid
        Full UUID of the device whose lock the caller holds.
    owner_uid
        Trusted UID of the external booking authority.
    registry_name
        Subdirectory name under ``lock_dir`` holding ``registry.sqlite3``.

    Returns
    -------
    BookingExclusion or None
        The reason the device is excluded, or ``None`` for an unbooked device
        when the registry has a verified policy applied on this boot.
    """
    registry_dir = lock_dir / registry_name
    database = registry_dir / "registry.sqlite3"
    try:
        namespace = lock_dir.stat()
        directory = registry_dir.lstat()
        entry = database.lstat()
        if (
            not stat.S_ISDIR(namespace.st_mode)
            or namespace.st_uid not in {0, owner_uid}
            or namespace.st_mode & 0o022
            or not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != owner_uid
            or stat.S_IMODE(directory.st_mode) != 0o700
            or not stat.S_ISREG(entry.st_mode)
            or entry.st_uid != owner_uid
            or stat.S_IMODE(entry.st_mode) != 0o600
        ):
            return "booking_authority_unavailable"
        boot_id = (
            Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        )
        with closing(
            sqlite3.connect(
                database.absolute().as_uri() + "?mode=ro", uri=True, timeout=0.25
            )
        ) as connection:
            connection.execute("PRAGMA trusted_schema=OFF")
            row = connection.execute(
                """
                SELECT applied_revision, published_boot,
                       EXISTS(SELECT 1 FROM bookings WHERE gpu_uuid = ?)
                FROM policy_state WHERE id = 1
                """,
                (gpu_uuid,),
            ).fetchone()
        if row is None or row[0] is None or row[1] != boot_id:
            return "booking_authority_unavailable"
        return "external_booking" if row[2] else None
    except (OSError, sqlite3.Error):
        return "booking_authority_unavailable"
