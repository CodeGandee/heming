"""Read protected credentials shared by the run manager and host tools."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]{32,512}={0,2}")
_ERROR = "Missing, unsafe or conflicting run administrator credential"


def valid_token(value: str) -> bool:
    """Return whether a single-line bearer has the supported encoding and length."""
    return _TOKEN.fullmatch(value) is not None


def _check_dir(path: Path, *, private: bool = False) -> None:
    info = path.lstat()
    if (
        path.resolve() != path
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or (private and stat.S_IMODE(info.st_mode) != 0o700)
    ):
        raise ValueError(_ERROR)


def read_token_file(path: Path) -> str:
    """Read a trusted owner-only regular file, rejecting links and malformed input."""
    try:
        if path.resolve() != path:
            raise ValueError(_ERROR)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
            ):
                raise ValueError(_ERROR)
            value = os.read(fd, 516).decode("ascii").removesuffix("\n")
        finally:
            os.close(fd)
        if not valid_token(value):
            raise ValueError(_ERROR)
        return value
    except (OSError, RuntimeError, UnicodeError):
        raise ValueError(_ERROR) from None


def admin_token(run: Path) -> str:
    """Read the private bearer for a selected run, without provisioning or repair.

    Parameters
    ----------
    run
        Trusted host run root. Never infer this path from a worker socket.
    """
    support = run.absolute() / "support"
    try:
        _check_dir(support)
        _check_dir(support / "private", private=True)
        return read_token_file(support / "private/admin.token")
    except (OSError, RuntimeError):
        raise ValueError(_ERROR) from None


def bound_admin_token(run: Path, socket: Path) -> str:
    """Load an operator credential only for the selected standalone manager socket."""
    try:
        path = run.absolute() / "run-manifest.json"
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or path.resolve() != path
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or info.st_mode & 0o022
        ):
            raise ValueError(_ERROR)
        data = json.loads(path.read_bytes())
        if (
            socket != Path(data["sockets"]["resource_admin"]["host_path"])
            or socket.resolve() != socket
        ):
            raise ValueError(_ERROR)
        return admin_token(run)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError):
        raise ValueError(_ERROR) from None
