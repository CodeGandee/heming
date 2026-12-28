"""Validate service URLs without loading provider or authoring dependencies."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote, urlsplit

_SCHEMES = {
    "git": {"http", "https", "ssh"},
    "cccc": {"http", "https"},
    "jmap": {"http", "https"},
    "observer": {"http", "https"},
    "postgresql": {"postgresql"},
}
_LABEL = re.compile(r"[a-zA-Z0-9](?:[A-Za-z0-9-]{0,61}[a-zA-Z0-9])?")


def _host_valid(host: str) -> bool:
    if not host or len(host) > 253 or "%" in host:
        return False
    if ":" in host or re.fullmatch(r"[.0-9]+", host):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return False
        return True
    return all(_LABEL.fullmatch(part) for part in host.rstrip(".").split("."))


def checked_endpoint(url: str, kind: str) -> str:
    """Validate a credential-free service endpoint without resolving the host.

    Parameters
    ----------
    url
        Exact consumer URL.
    kind
        Expected protocol identifier (built-in or extension HTTP/HTTPS service).

    Returns
    -------
    str
        Original URL, preserving any authorized path prefix and port.
    """
    try:
        parts = urlsplit(url)
        port = parts.port
        host = parts.hostname or ""
    except ValueError:
        raise ValueError("endpoint has an invalid host or port") from None
    allowed_schemes = _SCHEMES.get(kind, {"http", "https"})
    if (
        parts.scheme not in allowed_schemes
        or not _host_valid(host)
        or parts.netloc.endswith(":")
        or port == 0
        or parts.password is not None
        or (
            parts.username is not None
            and (
                parts.scheme != "ssh"
                or not re.fullmatch(r"[A-Za-z0-9_.-]+", parts.username)
            )
        )
        or re.search(r"[\\?#\s\x00-\x1f\x7f]", url)
    ):
        raise ValueError(
            "endpoint needs a valid protocol, host and port without credentials or query"
        )
    path = parts.path
    if (
        re.search(r"%(?![A-Fa-f0-9]{2})|%(?:2[fF]|5[cC]|25)", path)
        or "//" in path
        or re.search(r"[\\\x00-\x1f\x7f]", unquote(path))
        or any(part in (".", "..") for part in unquote(path).split("/"))
    ):
        raise ValueError("endpoint contains an unsafe base path")
    if kind == "cccc":
        # Houmao writes a normalized endpoint into the credential. Reject
        # disagreement before the original URL becomes part of a sealed plan.
        authority = f"[{host}]" if ":" in host else host
        if port is not None:
            authority += f":{port}"
        if "%" in path or url != f"{parts.scheme}://{authority}{path.rstrip('/')}":
            raise ValueError(
                "CCCC endpoint requires lowercase scheme and host, a canonical port "
                "and a path without percent escapes or a trailing slash"
            )
    if kind == "postgresql" and (port is None or path):
        raise ValueError(
            "PostgreSQL endpoint requires an explicit port and separate database"
        )
    return url
