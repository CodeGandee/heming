"""Read-only service probes for explicitly declared host resources."""

from __future__ import annotations

import errno
import http.client
import json
import math
import os
import socket
import stat
from pathlib import Path
from urllib.parse import urlsplit

from heming.mgr.config import StateStoreConfig

from .doctor_types import Http, OpenAICompatible, Outcome, Postgres, UnixSocket

_MAX_TOKEN = 16 * 1024
_MAX_INVENTORY = 1024 * 1024
_TIMEOUT = Outcome("UNVERIFIED", "Service check timed out")


def _bearer(path: Path) -> str:
    if path.resolve(strict=True) != path:
        raise ValueError
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)
        ):
            raise ValueError
        raw = stream.read(_MAX_TOKEN + 1)
    token = raw.decode("ascii").removesuffix("\n").removesuffix("\r")
    if len(raw) > _MAX_TOKEN or not token or not token.isprintable() or " " in token:
        raise ValueError
    return f"Bearer {token}"


def _inventory(response: http.client.HTTPResponse, model: str) -> Outcome:
    raw = response.read(_MAX_INVENTORY + 1)
    if len(raw) > _MAX_INVENTORY:
        return Outcome("UNVERIFIED", "Model inventory exceeds the check size limit")
    try:
        payload = json.loads(raw)
    except (ValueError, RecursionError):
        return Outcome("FAIL", "Invalid model inventory")
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        return Outcome("FAIL", "Invalid model inventory")
    if any(isinstance(m, dict) and m.get("id") == model for m in payload["data"]):
        return Outcome("PASS", "Model listed in inventory")
    return Outcome("FAIL", "Model absent from inventory")


def _http(check: Http | OpenAICompatible) -> Outcome:
    headers: dict[str, str] = {}
    if check.token_file is not None:
        try:
            headers["Authorization"] = _bearer(check.token_file)
        except (OSError, RuntimeError, ValueError):
            return Outcome("FAIL", "Unsafe or unreadable bearer token")
    url = (
        check.url if isinstance(check, Http) else check.base_url.rstrip("/") + "/models"
    )
    parts = urlsplit(url)
    expected = check.expected_status if isinstance(check, Http) else 200
    client = (
        http.client.HTTPSConnection
        if parts.scheme == "https"
        else http.client.HTTPConnection
    )
    assert parts.hostname is not None
    conn = client(parts.hostname, parts.port, timeout=check.timeout_seconds)
    try:
        conn.request("GET", parts.path or "/", headers=headers)
        with conn.getresponse() as response:
            if response.status != expected:
                if response.status in (401, 403):
                    return Outcome("FAIL", "Endpoint denied access")
                return Outcome("FAIL", "Unexpected HTTP status")
            if isinstance(check, OpenAICompatible):
                return _inventory(response, check.model)
            return Outcome("PASS", "Expected HTTP status received")
    finally:
        conn.close()


def _unix(check: UnixSocket) -> Outcome:
    for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET):
        with socket.socket(socket.AF_UNIX, kind) as client:
            client.settimeout(check.timeout_seconds)
            try:
                client.connect(str(check.path))
            except OSError as exc:
                if exc.errno == errno.EPROTOTYPE:
                    continue
                raise
            return Outcome("PASS", "Unix socket accepted a connection")
    return Outcome("FAIL", "Unsupported Unix socket type")


def _postgres(check: Postgres) -> Outcome:
    import psycopg

    try:
        dsn = StateStoreConfig("postgresql", check.dsn_file).read_dsn()
    except ValueError:
        return Outcome("FAIL", "Unsafe or invalid PostgreSQL credential file")
    if dsn.startswith("postgresql+psycopg://"):
        dsn = "postgresql://" + dsn.removeprefix("postgresql+psycopg://")
    milliseconds = math.ceil(1000 * check.timeout_seconds)
    try:
        with psycopg.connect(
            dsn,
            autocommit=True,
            connect_timeout=math.ceil(check.timeout_seconds),
            options=f"-c default_transaction_read_only=on -c statement_timeout={milliseconds}",
        ) as db:
            if db.execute("SELECT 1").fetchone() == (1,):
                return Outcome("PASS", "PostgreSQL read-only query succeeded")
    except (psycopg.errors.ConnectionTimeout, psycopg.errors.QueryCanceled):
        return _TIMEOUT
    except psycopg.Error:
        return Outcome("FAIL", "PostgreSQL connection or query failed")
    return Outcome("FAIL", "Unexpected PostgreSQL response")


def check_network(check: Http | OpenAICompatible | UnixSocket | Postgres) -> Outcome:
    """Probe one selected service without emitting its location or credentials.

    Parameters
    ----------
    check
        A validated host checklist entry. The caller bounds the total wall time.

    Returns
    -------
    Outcome
        A status and a fixed explanation suitable for the operator's report.
    """
    try:
        if isinstance(check, UnixSocket):
            return _unix(check)
        if isinstance(check, Postgres):
            return _postgres(check)
        return _http(check)
    except TimeoutError:
        return _TIMEOUT
    except (http.client.HTTPException, OSError, ValueError):
        return Outcome("FAIL", "Service unavailable or invalid response")
