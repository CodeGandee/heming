"""Run-local web search policy, private credentials and admission windows."""

from __future__ import annotations

import hmac
import math
import os
import threading
from collections.abc import Mapping
from dataclasses import InitVar, dataclass, field
from typing import Any

from .web_proxy import PROXY_ENV, Proxy, ProxyRoutes, explicit_route

PROVIDERS = ("deepseek", "tavily")
PENALTY_WARNING = (
    "Searching for restricted or disallowed content may violate "
    "the run's collaboration and research rules."
)
OPERATIONS = {
    "generic": ("search", "fetch"),
    "deepseek": ("search", "fetch"),
    "tavily": ("search", "extract", "map", "crawl"),
}
ADMIN_ENDPOINTS = frozenset(
    [
        f"{verb} /{p}/key{suffix}"
        for p in PROVIDERS
        for verb, suffix in (("PUT", ""), ("DELETE", ""), ("POST", "/verify"))
    ]
    + [
        f"{verb} /{prefix}proxy"
        for prefix in ("", *(f"{p}/" for p in PROVIDERS))
        for verb in ("PUT", "DELETE")
    ]
    + ["GET /blacklist", "POST /blacklist"]
    + [f"{verb} /blacklist/{{id}}" for verb in ("GET", "PUT", "DELETE")]
)
ENDPOINTS = ADMIN_ENDPOINTS | frozenset(
    ["GET /capabilities"]
    + [f"GET /{p}/capabilities" for p in OPERATIONS]
    + [f"POST /{p}/{op}" for p, ops in OPERATIONS.items() for op in ops]
    + [
        "GET /generic/results/{uuid}" + part
        for part in ("", "/items/{index}", "/download")
    ]
)


class WebError(Exception):
    """Carry only public failure details to the HTTP handler.

    Parameters
    ----------
    status, code, detail
        HTTP status, stable error identifier and safe description.
    retry_after
        Optional retry delay in seconds.
    extra
        Public constraint information.
    """

    def __init__(
        self,
        status: int,
        code: str,
        detail: str,
        *,
        retry_after: int | None = None,
        **extra: Any,
    ):
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail
        self.retry_after = retry_after
        self.payload = {"error": code, "detail": detail, **extra}
        if retry_after is not None:
            self.payload["retry_after_seconds"] = retry_after


def _mapping(raw: object, allowed: set[str] | frozenset[str]) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw.keys() <= allowed:
        raise ValueError("Unknown or invalid websearch setting")
    return raw


def _positive(value: object) -> int:
    if type(value) is not int or not 1 <= value <= 2**31 - 1:
        raise ValueError("Websearch limits must be positive integers")
    return value


def _names(raw: object) -> tuple[str, ...]:
    if (
        not isinstance(raw, list)
        or any(p not in PROVIDERS for p in raw)
        or len(set(raw)) != len(raw)
    ):
        raise ValueError("Expected a list of distinct supported providers")
    return tuple(raw)


def _valid_key(value: object) -> bool:
    return (
        isinstance(value, str)
        and value.isascii()
        and value.isprintable()
        and bool(value.strip())
        and value == value.strip()
    )


def _private_inputs(
    raw: object,
) -> tuple[dict[str, str], dict[str | None, Proxy | None]]:
    if not isinstance(raw, dict):
        raise ValueError("Invalid websearch configuration")  # noqa: TRY004 - operator input validation
    keys: dict[str, str] = {}
    routes: dict[str | None, Proxy | None] = {}
    if "proxy" in raw:
        routes[None] = explicit_route(raw["proxy"])
    for name, settings in _mapping(raw.get("providers", {}), set(PROVIDERS)).items():
        entry = _mapping(settings, {"api_key", "proxy"})
        if "proxy" in entry:
            routes[name] = explicit_route(entry["proxy"])
        if "api_key" in entry:
            if not _valid_key(entry["api_key"]):
                raise ValueError("Invalid websearch credential")
            keys[name] = entry["api_key"]
    return keys, routes


def extract_keys(raw: object) -> dict[str, str]:
    """Validate private websearch settings and return explicit provider keys."""
    return _private_inputs(raw)[0]


class _StartupInputs:
    # Keep private input out of dataclass fields, repr and the public policy mapping.
    __slots__ = ("_environment", "_initial_keys", "_initial_routes")
    _initial_keys: dict[str, str]
    _initial_routes: dict[str | None, Proxy | None]
    _environment: dict[str, str] | None


@dataclass(frozen=True)
class WebPolicy(_StartupInputs):
    """Public per-run policy. Startup secrets are excluded from dataclass fields.

    Parameters
    ----------
    enabled, provider_order, denied_providers
        Run switch, ordered preferences and exclusions.
    request_limit, max_concurrent_requests
        Optional run allowance and maximum parallel upstream requests.
    capacity, ttl_seconds
        Lifetime and size of the in-memory query buffer.
    default_rpm, endpoints, providers
        Default and specific rolling-minute ceilings.
    startup
        Private startup values consumed only by the service.
    """

    enabled: bool = True
    provider_order: tuple[str, ...] = PROVIDERS
    denied_providers: tuple[str, ...] = ()
    request_limit: int | None = None
    max_concurrent_requests: int = 4
    capacity: int = 256
    ttl_seconds: int = 1800
    default_rpm: int = 60
    endpoints: dict[str, int] = field(default_factory=dict)
    providers: dict[str, int] = field(default_factory=dict)
    startup: InitVar[dict[str, str] | None] = None

    def __post_init__(self, startup: dict[str, str] | None) -> None:
        object.__setattr__(self, "_initial_keys", dict(startup or {}))
        object.__setattr__(self, "_initial_routes", {})
        object.__setattr__(self, "_environment", None)

    @classmethod
    def parse(cls, raw: object) -> WebPolicy:
        """Validate a complete operator-supplied websearch section."""
        c = _mapping(
            raw,
            {
                "enabled",
                "provider_order",
                "denied_providers",
                "request_limit",
                "max_concurrent_requests",
                "retention",
                "rate_limits",
                "providers",
                "proxy",
                "startup_file",
            },
        )
        enabled = c.get("enabled", True)
        if type(enabled) is not bool:
            raise ValueError("websearch.enabled must be boolean")
        order = _names(c.get("provider_order", []))
        retention = _mapping(c.get("retention", {}), {"capacity", "ttl_seconds"})
        rates = _mapping(
            c.get("rate_limits", {}), {"default_rpm", "endpoints", "providers"}
        )
        keys, routes = _private_inputs(c)
        policy = cls(
            enabled=enabled,
            provider_order=order + tuple(p for p in PROVIDERS if p not in order),
            denied_providers=_names(c.get("denied_providers", [])),
            request_limit=_positive(c["request_limit"])
            if "request_limit" in c
            else None,
            max_concurrent_requests=_positive(c.get("max_concurrent_requests", 4)),
            capacity=_positive(retention.get("capacity", 256)),
            ttl_seconds=_positive(retention.get("ttl_seconds", 1800)),
            default_rpm=_positive(rates.get("default_rpm", 60)),
            endpoints={
                k: _positive(v)
                for k, v in _mapping(rates.get("endpoints", {}), ENDPOINTS).items()
            },
            providers={
                k: _positive(v)
                for k, v in _mapping(rates.get("providers", {}), set(PROVIDERS)).items()
            },
            startup=keys,
        )
        policy._initial_routes.update(routes)
        return policy

    def isolate_environment(
        self,
        *,
        environment: Mapping[str, str] | None = None,
        private: object = None,
    ) -> None:
        """Consume manager-only launch values before starting children.

        Parameters
        ----------
        environment
            Verified proxy environment for a managed launch, including an empty
            snapshot. Standalone launches inherit the process environment.
        private
            Explicit operator settings from the protected input, when present.
        """
        if self._environment is not None:
            raise ValueError("Websearch environment already initialized")
        if private is not None:
            keys, routes = _private_inputs(_mapping(private, {"proxy", "providers"}))
            self._initial_keys.update(keys)
            self._initial_routes.update(routes)
        source = os.environ if environment is None else environment
        snapshot = {k: source[k] for k in PROXY_ENV if k in source}
        object.__setattr__(self, "_environment", snapshot)
        for name in PROXY_ENV:
            os.environ.pop(name, None)
        for provider in PROVIDERS:
            value = os.environ.pop(provider.upper() + "_API_KEY", "")
            if _valid_key(value):
                self._initial_keys.setdefault(provider, value)

    def proxy_routes(self) -> ProxyRoutes:
        """Build an independent route table for one manager lifetime."""
        return ProxyRoutes(
            self._initial_routes,
            os.environ if self._environment is None else self._environment,
        )

    def limit(self, name: str) -> int:
        """Return the applicable ceiling for a canonical endpoint or provider."""
        source = self.providers if name in PROVIDERS else self.endpoints
        return source.get(name, self.default_rpm)


class WebKeys:
    """Manage provider credentials and resolve one provider per request.

    Parameters
    ----------
    policy
        Startup settings for the run.
    """

    def __init__(self, policy: WebPolicy):
        self.policy = policy
        self._lock = threading.RLock()
        self._keys = {
            p: val
            for p in PROVIDERS
            if policy._environment is None
            and _valid_key(val := os.environ.get(p.upper() + "_API_KEY", ""))
        }
        self._keys.update(policy._initial_keys)

    def admin(self, provider: str, method: str, body: dict[str, Any]) -> dict[str, Any]:
        """Compare, replace or remove an effective key without returning it."""
        with self._lock:
            if method == "DELETE" and not body:
                self._keys.pop(provider, None)
                return {"cleared": True}
            key = body.get("api_key")
            if (
                body.keys() != {"api_key"}
                or not isinstance(key, str)
                or not _valid_key(key)
            ):
                raise WebError(400, "invalid_request", "Expected an api_key")
            if method == "POST":
                return {
                    "matches": hmac.compare_digest(self._keys.get(provider, ""), key)
                }
            if method == "PUT":
                self._keys[provider] = key
                return {"configured": True}
            raise WebError(400, "invalid_request", "Invalid key operation")

    def status(self) -> dict[str, str | None]:
        """Report unavailability reasons without contacting providers."""
        with self._lock:
            return {
                p: "denied"
                if p in self.policy.denied_providers
                else (None if p in self._keys else "missing_credentials")
                for p in self.policy.provider_order
            }

    def resolve(self, provider: object = None) -> tuple[str, str]:
        """Select an eligible upstream and snapshot its credential."""
        with self._lock:
            reasons = self.status()
            if provider is None:
                provider = next((p for p, r in reasons.items() if r is None), None)
                if provider is None:
                    raise WebError(503, "provider_unavailable", "No eligible provider")
            if not isinstance(provider, str) or provider not in reasons:
                raise WebError(400, "unknown_provider", "Unknown provider")
            if reasons[provider]:
                raise WebError(
                    403 if reasons[provider] == "denied" else 503,
                    "provider_unavailable",
                    "Provider unavailable",
                    provider=provider,
                    reason=reasons[provider],
                )
            return provider, self._keys[provider]


def throttle(
    policy: WebPolicy, windows: dict[str, list[float]], names: set[str], now: float
) -> None:
    """Reserve all applicable rolling windows or leave them uncharged.

    Parameters
    ----------
    policy, windows
        Run policy and a caller-serialized set of recent timestamps.
    names, now
        Applicable counters and service time in seconds.
    """
    wait = 0
    for name in names:
        hits = windows[name] = [t for t in windows.get(name, []) if t > now - 60]
        limit = policy.limit(name)
        if len(hits) >= limit:
            wait = max(wait, math.ceil(hits[-limit] + 60 - now), 1)
    if wait:
        raise WebError(
            429, "rate_limited", "Websearch request rate exceeded", retry_after=wait
        )
    for name in names:
        windows[name].append(now)
