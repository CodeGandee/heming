"""Provision private run manager credentials and authenticate trusted UDS requests."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from collections.abc import Iterable
from pathlib import Path

from heming._run_credentials import (
    _ERROR,
    _check_dir,
    admin_token,
    bound_admin_token,
    read_token_file,
    valid_token,
)

__all__ = [
    "admin_token",
    "authenticates",
    "bound_admin_token",
    "provision_admin",
    "read_token_file",
    "valid_token",
    "verifier",
]


def verifier(token: str) -> str:
    """Return the private verifier of one high-entropy bearer credential."""
    return hashlib.sha256(token.encode()).hexdigest()


def authenticates(header: str, expected: str) -> bool:
    """Compare a single bearer header with the run's pinned verifier."""
    scheme, _, token = header.partition(" ")
    return (
        scheme.lower() == "bearer"
        and valid_token(token)
        and hmac.compare_digest(verifier(token), expected)
    )


def provision_admin(
    run: Path, source: Path | None = None, *, workers: Iterable[str] = ()
) -> str:
    """Initialize or reuse the operator credential and return only its verifier.

    Parameters
    ----------
    run
        Host run root, or the selected local standalone service directory.
    source
        Optional protected input file. A retry must supply the same value.
    workers
        Credentials that cannot also authorize administration.

    Returns
    -------
    str
        SHA-256 hex digest of the provisioned administrator credential.
    """
    run = run.absolute()
    support = run / "support"
    private = support / "private"
    path = private / "admin.token"
    supplied = read_token_file(source) if source is not None else None
    try:
        existing = (run / "manager-state").exists()
        if not existing:
            support.mkdir(mode=0o700, parents=True, exist_ok=True)
            _check_dir(support)
            private.mkdir(mode=0o700, exist_ok=True)
            _check_dir(private, private=True)
        if not existing and not path.exists():
            token = supplied or secrets.token_urlsafe(32)
            if token in workers:
                raise ValueError(_ERROR)
            fd = os.open(
                path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
            )
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write((token + "\n").encode())
                stream.flush()
                os.fsync(stream.fileno())
        token = admin_token(run)
        if token in workers or (
            supplied is not None and not hmac.compare_digest(supplied, token)
        ):
            raise ValueError(_ERROR)
        return verifier(token)
    except (OSError, RuntimeError):
        raise ValueError(_ERROR) from None
