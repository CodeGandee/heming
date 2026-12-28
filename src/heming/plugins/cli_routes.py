"""CLI extension SPI (``heming.cli.*``) and UDS route SPI (``heming.mgr.routes``)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import unquote

import click

from .base import CliTarget, PluginError

HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
SocketScope = Literal["agent", "admin"]


class RoutePermissionError(PluginError):
    """Raised when a matched plugin route is invoked on an unauthorized socket."""


@runtime_checkable
class CliPlugin(Protocol):
    """SPI for mounting extra Click commands onto a ``heming-*-mgr`` CLI."""

    @property
    def name(self) -> str:
        """Return the unique CLI plugin identifier."""
        ...

    @property
    def target(self) -> CliTarget:
        """Return the target manager CLI (``fleet``, ``run``, ``host``, ``support``)."""
        ...

    def register(self, group: click.Group) -> None:
        """Attach Click commands or subgroups onto ``group``."""
        ...

    def error_diagnostics(self) -> Mapping[str, str]:
        """Return optional sanitized ``{error_code: remediation_hint}`` entries."""
        ...


class BaseCliPlugin:
    """Convenience base class for ``CliPlugin`` implementations.

    Parameters
    ----------
    name
        Unique CLI plugin identifier.
    target
        Target manager CLI name.
    """

    def __init__(self, name: str, target: CliTarget) -> None:
        self._name = name
        self._target = target

    @property
    def name(self) -> str:
        """Return the unique CLI plugin identifier."""
        return self._name

    @property
    def target(self) -> CliTarget:
        """Return the target manager CLI."""
        return self._target

    def error_diagnostics(self) -> Mapping[str, str]:
        """Return no extra diagnostics by default."""
        return {}


@dataclass(frozen=True)
class RouteContext:
    """Authenticated request context passed to a ``MgrRoute`` handler.

    Attributes
    ----------
    method
        HTTP request method.
    path
        Normalized request path without query string.
    query
        Parsed query parameters mapped to value lists.
    params
        Path parameters extracted from ``{name}`` route template segments.
    scope
        Unix domain socket scope that accepted the connection (``agent`` or ``admin``).
    caller
        Authenticated caller identity (``"admin"`` or agent identifier).
    headers
        Request headers relevant to the handler.
    body
        Decoded JSON object body (empty dict when no body was sent).
    service
        Live run-manager service instance handling the request.
    """

    method: str
    path: str
    query: Mapping[str, list[str]]
    params: Mapping[str, str]
    scope: SocketScope
    caller: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: dict[str, Any] = field(default_factory=dict)
    service: Any = None


@dataclass(frozen=True)
class RouteResponse:
    """Structured JSON HTTP response returned by a ``MgrRoute`` handler.

    Attributes
    ----------
    status_code
        HTTP status code (default ``200``).
    payload
        JSON-serializable response mapping.
    retry_after
        Optional integer ``Retry-After`` header value in seconds.
    """

    status_code: int = 200
    payload: dict[str, Any] = field(default_factory=dict)
    retry_after: int | None = None


@dataclass(frozen=True)
class MgrRoute:
    """One HTTP route registered by a ``MgrRoutePlugin`` on the UDS daemon.

    Attributes
    ----------
    method
        HTTP verb matched by this route.
    path_pattern
        Absolute path pattern using ``{param}`` placeholders for dynamic
        single-segment parameters (for example ``"/v1/resources/{unit_id}"``).
    scopes
        Allowed socket scopes (``frozenset({"admin"})`` for privileged routes).
        Enforced fail-closed before calling ``handler``.
    handler
        Callable accepting :class:`RouteContext` and returning :class:`RouteResponse`.
    strict_json
        When ``True``, reject duplicate keys when parsing JSON request bodies.
    """

    method: HttpMethod
    path_pattern: str
    scopes: frozenset[SocketScope]
    handler: Callable[[RouteContext], RouteResponse]
    strict_json: bool = False

    def __post_init__(self) -> None:
        if not self.path_pattern.startswith("/") or "//" in self.path_pattern:
            raise ValueError(f"invalid route path pattern: {self.path_pattern!r}")
        if not self.scopes or not self.scopes <= {"agent", "admin"}:
            raise ValueError(f"invalid route scopes: {self.scopes!r}")


@runtime_checkable
class MgrRoutePlugin(Protocol):
    """SPI for registering additional HTTP/UDS routes on the run manager daemon."""

    @property
    def name(self) -> str:
        """Return the unique route plugin identifier."""
        ...

    def routes(self) -> Sequence[MgrRoute]:
        """Return HTTP routes to mount on the run manager UDS server."""
        ...


def _split_segments(path: str) -> list[str]:
    stripped = path.strip("/")
    return stripped.split("/") if stripped else []


def match_route(
    routes: Sequence[MgrRoute],
    method: str,
    path: str,
) -> tuple[MgrRoute, dict[str, str]] | None:
    """Match an HTTP method and path against registered ``MgrRoute`` templates.

    Parameters
    ----------
    routes
        Registered plugin routes in declaration order.
    method
        HTTP verb (case-insensitive).
    path
        Request path without query string.

    Returns
    -------
    tuple of (MgrRoute, dict of str to str) or None
        Matched route and decoded path parameters, or ``None`` if unmatched.
    """
    upper_method = method.upper()
    path_segments = _split_segments(path)
    for route in routes:
        if route.method != upper_method:
            continue
        pattern_segments = _split_segments(route.path_pattern)
        if len(pattern_segments) != len(path_segments):
            continue
        params: dict[str, str] = {}
        matched = True
        for pat, actual in zip(pattern_segments, path_segments, strict=True):
            if pat.startswith("{") and pat.endswith("}") and len(pat) > 2:
                key = pat[1:-1]
                decoded = unquote(actual)
                if not decoded or "/" in decoded or decoded in (".", ".."):
                    matched = False
                    break
                params[key] = decoded
            elif pat != actual:
                matched = False
                break
        if matched:
            return route, params
    return None


def dispatch_route(
    route: MgrRoute,
    context: RouteContext,
) -> RouteResponse:
    """Enforce socket scope and invoke a matched ``MgrRoute`` handler.

    Parameters
    ----------
    route
        Matched plugin route.
    context
        Authenticated request context.

    Returns
    -------
    RouteResponse
        Handler response payload.

    Raises
    ------
    RoutePermissionError
        If ``context.scope`` is not permitted by ``route.scopes``.
    """
    if context.scope not in route.scopes:
        raise RoutePermissionError(
            f"Route {route.method} {route.path_pattern} is not permitted on {context.scope} socket"
        )
    return route.handler(context)
