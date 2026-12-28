"""Private web search routes. Resolution performs no networking or DNS lookups."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, cast
from urllib.parse import unquote, urlsplit

type Scheme = Literal["http", "socks5", "socks5h"]

HANDOFF_BYTES = 32 * 1024
PROXY_VALUE_BYTES = 16 * 1024
PROXY_ENV = frozenset(
    name
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY")
    for name in (key, key.lower())
)


def _host(value: str) -> str:
    if not value or "%" in value:
        raise ValueError
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    name = value.encode("idna").decode("ascii").lower()
    labels = name.removesuffix(".").split(".")
    if (
        len(name.removesuffix(".")) > 253
        or all(label.isdecimal() for label in labels)
        or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        )
    ):
        raise ValueError
    return name


def _credential(raw: str, *, http: bool) -> str:
    if not raw or re.search(r"%(?![0-9a-fA-F]{2})", raw):
        raise ValueError
    value = unquote(raw, errors="strict")
    if not value.isprintable():
        raise ValueError
    if http:
        value.encode("latin-1")
    elif not value.isascii() or len(value) > 255:
        raise ValueError
    return value


@dataclass(frozen=True, repr=False, slots=True)
class Proxy:
    """One validated tunnel destination and optional authentication pair.

    Parameters
    ----------
    scheme, host, port
        Tunnel protocol and endpoint. Only SOCKS5 without the h resolves locally.
    username, password
        Decoded private credentials for the handshake.
    """

    scheme: Scheme
    host: str
    port: int
    username: str | None = None
    password: str | None = None

    @classmethod
    def parse(cls, value: object) -> Proxy:
        """Parse an operator proxy URL without reflecting input in errors."""
        try:
            if (
                not isinstance(value, str)
                or not value.isprintable()
                or re.search(r"[\s\\?#]", value)
            ):
                raise ValueError
            url = urlsplit(value)
            scheme = url.scheme
            if (
                scheme not in ("http", "socks5", "socks5h")
                or url.path not in ("", "/")
                or url.netloc.count("@") > 1
                or url.netloc.endswith(":")
                or url.port == 0
            ):
                raise ValueError
            host = _host(url.hostname or "")
            authority = url.netloc.rpartition("@")[2]
            if "[" in authority and (
                ":" not in host
                or not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", authority)
            ):
                raise ValueError
            http = scheme == "http"
            port = url.port or (80 if http else 1080)
            username = password = None
            if url.username is not None:
                username = _credential(url.username, http=http)
                password = _credential(url.password or "", http=http)
                if http and ":" in username:
                    raise ValueError
            return cls(cast(Scheme, scheme), host, port, username, password)
        except ValueError:
            raise ValueError("Invalid websearch proxy") from None


def explicit_route(value: object) -> Proxy | None:
    """Parse an explicit setting. Only the operator can request direct access."""
    return None if value == "direct" else Proxy.parse(value)


def _bypass(host: str, entries: str) -> bool:
    for token in entries.split(","):
        name, sep, port = token.strip().lower().partition(":")
        if sep and port != "443":
            continue
        domain = name.removeprefix(".")
        if name == "*" or (domain and (host == domain or host.endswith("." + domain))):
            return True
    return False


class ProxyRoutes:
    """Select a web search proxy from a private startup snapshot and live overrides.

    Parameters
    ----------
    settings
        Explicit routes by provider, using None for the run default.
    environment
        Manager environment at launch. Only relevant proxy names are read.
    """

    def __init__(
        self,
        settings: Mapping[str | None, Proxy | None],
        environment: Mapping[str, str],
    ):
        self._settings = dict(settings)

        def variable(name: str) -> str:
            for spelling in (name.lower(), name):
                value = environment.get(spelling, "")
                if value.strip():
                    return value
            return ""

        self._bypass = variable("NO_PROXY")
        # Both fixed destinations use HTTPS, including when fetching an HTTP page.
        self._inherited = variable("HTTPS_PROXY") or variable("ALL_PROXY")

    def resolve(self, provider: str, host: str) -> Proxy | None:
        """Return the selected route, validating only applicable inherited input."""
        for scope in (provider, None):
            if scope in self._settings:
                return self._settings[scope]
        if not self._inherited or _bypass(host, self._bypass):
            return None
        return Proxy.parse(self._inherited)

    def set(self, scope: str | None, value: object) -> None:
        """Replace one route only after successful validation."""
        self._settings[scope] = explicit_route(value)

    def clear(self, scope: str | None) -> None:
        """Restore inheritance for one scope until restart."""
        self._settings.pop(scope, None)
