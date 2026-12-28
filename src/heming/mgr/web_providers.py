"""Synchronous, credential-isolated adapters for the run's web search service."""

from __future__ import annotations

import base64
import http.client
import json
import math
import re
import socket
import threading
import time
from contextlib import closing, suppress
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, NoReturn
from urllib.parse import quote

from pydantic import BaseModel, ValidationError

from .config import _unique_json_mapping
from .web_adapter_inputs import GENERIC, NATIVE
from .web_policy import WebError
from .web_proxy import Proxy
from .web_transport import ProviderConnection, ProxyAuthenticationError

type _Body = dict[str, Any]

_ORIGINS = {
    "deepseek": ("api.deepseek.com", "/v1/tools/"),
    "tavily": ("api.tavily.com", "/"),
}
_NATIVE_DESCRIPTIONS = {
    "search": "Search the web using the provider's native filters and options.",
    "fetch": "Fetch one public page as Markdown.",
    "extract": "Extract content from one or more public pages.",
    "map": "List links on a public site without extracting page content.",
    "crawl": "Crawl a public site and extract page content.",
}
_TIMEOUT = 70
_TRAVERSAL_TIMEOUT = 160


def provider_host(provider: str) -> str:
    """Return the fixed API hostname used for routing and TLS.

    Parameters
    ----------
    provider
        Name of an eligible search provider.

    Returns
    -------
    str
        Provider API hostname without a scheme or port.
    """
    if provider not in _ORIGINS:
        _reject("Unknown provider")
    return _ORIGINS[provider][0]


# Only fixed, non-secret field names may appear in diagnostics.
def _reject(message: str) -> NoReturn:
    raise WebError(400, "invalid_request", message) from None


def _contracts(provider: str, generic: bool) -> dict[str, type[BaseModel]]:
    if provider not in NATIVE:
        _reject("Unknown provider")
    return dict(GENERIC if generic else NATIVE[provider])


def capabilities(provider: str, *, generic: bool, filtered: bool = False) -> _Body:
    """Describe supported operations from the same contracts used at admission.

    Parameters
    ----------
    provider
        Selected upstream provider.
    generic
        Whether to describe translated requests or native ones.
    filtered
        Restrict synthesized answers when the service must verify sources.

    Returns
    -------
    dict
        Fields, constraints and defaults, plus worker routes for native calls.
    """
    info: _Body = {}
    for name, contract in _contracts(provider, generic).items():
        schema = contract.model_json_schema()
        properties = schema["properties"]
        if filtered and "include_answer" in properties:
            properties["include_answer"] = {
                "type": "boolean",
                "const": False,
                "default": False,
                "description": "Synthesized answers are unavailable during URL filtering.",
            }
        info[name] = {
            "fields": list(properties),
            "required": schema["required"],
            "parameters": properties,
        }
        if not generic:
            info[name].update(
                method="POST",
                path=f"/v1/websearch/{provider}/{name}",
                description=_NATIVE_DESCRIPTIONS[name],
            )
        if name == "search":
            info[name]["max_results"] = 50 if provider == "deepseek" else 20
            if generic:
                properties["count"]["maximum"] = info[name]["max_results"]
                info[name]["default_count"] = 5
                info[name]["default_include_content"] = True
                if provider == "tavily":
                    properties["include_domains"]["maxItems"] = 300
                    properties["exclude_domains"]["maxItems"] = 150
            if provider == "deepseek":
                info[name].update(
                    max_query_chars=128, query_limit_includes_filters=True
                )
                properties["query"]["maxLength"] = 128
        elif name == "extract":
            info[name]["max_urls"] = 20
        else:
            info[name]["max_url_chars"] = 8192
    return info


def _validate(
    contract: type[BaseModel], body: _Body, *, defaults: bool = False
) -> _Body:
    try:
        obj = contract.model_validate(body)
    except ValidationError as exc:
        issue = exc.errors(
            include_input=False, include_context=False, include_url=False
        )[0]
        field = issue["loc"][0] if issue["loc"] else None
        if field not in contract.model_fields:
            _reject("Unsupported request field")
        raise WebError(
            400, "invalid_request", f"Invalid or missing {field}", field=field
        ) from None
    return obj.model_dump(exclude_unset=not defaults)


def _filters(data: _Body, after: str, before: str) -> None:
    # Generic requests are checked before provider-specific domain count limits.
    # Look up suffixes to avoid a quadratic scan of two large input lists.
    excluded = set(data.get("exclude_domains", []))
    if excluded:
        for host in data.get("include_domains", []):
            while host:
                if host in excluded:
                    _reject("Conflicting include_domains and exclude_domains")
                host = host.partition(".")[2]
    if data.get(after) and data.get(before) and data[after] >= data[before]:
        _reject(f"{after} must precede {before}")


def _translate(provider: str, data: _Body) -> _Body:
    _filters(data, "published_after", "published_before")
    query = data["query"]
    include = data["include_domains"]
    exclude = data["exclude_domains"]
    start, end = data["published_after"], data["published_before"]
    if (
        (include or exclude) and re.search(r"(?:^|\s)-?site:", query, re.IGNORECASE)
    ) or (
        (start or end) and re.search(r"(?:^|\s)(after|before):", query, re.IGNORECASE)
    ):
        _reject("Use structured filters or inline operators separately")
    if provider == "deepseek":
        clauses = [query]
        if include:
            clauses.append(" OR ".join("site:" + d for d in include))
        clauses.extend("-site:" + d for d in exclude)
        if start:
            clauses.append("after:" + start)
        if end:
            clauses.append("before:" + end)
        return {
            "query": " ".join(clauses),
            "count": data["count"],
            "need_content": data["include_content"],
        }
    if data["count"] > 20:
        raise WebError(
            400,
            "invalid_request",
            "Tavily accepts up to 20 results",
            field="count",
            limit=20,
        )
    out: _Body = {
        "query": query,
        "max_results": data["count"],
        "include_raw_content": "markdown" if data["include_content"] else False,
    }
    if include:
        out.update(include_domains=include, include_domains_mode="restrict")
    if exclude:
        out["exclude_domains"] = exclude
    if start:
        out["start_date"] = start
    if end:
        out["end_date"] = end
    if start or end:
        out["filter_by_published_date"] = True
    return out


def _search_options(provider: str, data: _Body) -> None:
    if provider == "deepseek":
        length = len(data["query"])
        if length > 128:
            raise WebError(
                400,
                "query_too_long",
                "DeepSeek query exceeds 128 characters after expansion",
                field="query",
                effective_query_chars=length,
                max_query_chars=128,
            )
        return
    _filters(data, "start_date", "end_date")
    depth = data.get("search_depth")
    if depth == "ultra-fast" and "chunks_per_source" in data:
        _reject("chunks_per_source is unavailable for ultra-fast search")
    if depth in {"fast", "ultra-fast"} and data.get("safe_search"):
        _reject("safe_search is unavailable for this search_depth")
    if data.get("country") and data.get("topic", "general") != "general":
        _reject("country requires general search")
    if data.get("time_range") and (data.get("start_date") or data.get("end_date")):
        _reject("Specify either time_range or date bounds")
    for option, required in (
        ("include_domains_mode", "include_domains"),
        ("filter_by_language", "language"),
        ("include_image_descriptions", "include_images"),
    ):
        if data.get(option) and not data.get(required):
            _reject(f"{option} requires {required}")


def prepare(
    provider: str, operation: str, body: _Body, *, generic: bool
) -> tuple[str, _Body]:
    """Validate and translate one operation before dispatch or accounting.

    Parameters
    ----------
    provider, operation
        A resolved provider and requested operation.
    body
        Request fields excluding presentation and provider selection.
    generic
        Translate generic fields when true.

    Returns
    -------
    tuple
        Native operation name and validated provider arguments.
    """
    contract = _contracts(provider, generic).get(operation)
    if contract is None:
        _reject("Unsupported web search operation")
    data = _validate(contract, body, defaults=generic)
    if generic:
        if operation == "search":
            data = _translate(provider, data)
        elif provider == "tavily":
            operation = "extract"
            data = {"urls": [data["url"]], "format": "markdown"}
        data = _validate(NATIVE[provider][operation], data)
    if operation == "search":
        _search_options(provider, data)
    if operation == "extract" and "chunks_per_source" in data and not data.get("query"):
        _reject("chunks_per_source requires query")
    return operation, data


def _malformed(provider: str) -> NoReturn:
    raise WebError(
        502,
        "invalid_provider_response",
        "Unusable provider response",
        provider=provider,
    )


def validate_response(
    provider: str, operation: str, data: _Body, *, generic: bool
) -> None:
    """Check provider result shape before retaining a native response.

    Parameters
    ----------
    provider, operation
        Selected provider and translated native operation.
    data
        Complete decoded response.
    generic
        Require one successful extraction for a generic Tavily fetch.
    """
    if not isinstance(data, dict):
        _malformed(provider)
    if operation == "fetch":
        if (
            not isinstance(data.get("content"), str)
            or not data["content"].strip()
            or not isinstance(data.get("title", ""), str)
        ):
            _malformed(provider)
        return
    results = data.get("results")
    if not isinstance(results, list):
        _malformed(provider)
    if operation == "map":
        if any(not isinstance(link, str) or not link.strip() for link in results):
            _malformed(provider)
        return
    for item in results:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("url"), str)
            or not item["url"].strip()
        ):
            _malformed(provider)
        for name in ("snippet", "summary", "title", "raw_content", "content"):
            if item.get(name) is not None and not isinstance(item[name], str):
                _malformed(provider)
    if operation == "extract":
        failed = data.get("failed_results", [])
        if not isinstance(failed, list) or any(
            not isinstance(row, dict) or not isinstance(row.get("url"), str)
            for row in failed
        ):
            _malformed(provider)
        if generic and (
            failed
            or len(results) != 1
            or not (results[0].get("raw_content") or "").strip()
        ):
            raise WebError(
                502,
                "extraction_failed",
                "Tavily could not extract this page",
                provider=provider,
            )


def _retry_after(value: str | None) -> int | None:
    if not value:
        return None
    if re.fullmatch("[0-9]{1,9}", value):
        return max(1, int(value))
    try:
        when = parsedate_to_datetime(value)
        return max(1, math.ceil((when - datetime.now(UTC)).total_seconds()))
    except (ValueError, TypeError, OverflowError):
        return None


def _status_error(provider: str, status: int, delay: str | None) -> NoReturn:
    code = "provider_error"
    public = 502
    if status == 429:
        code = "provider_rate_limited"
        public = 429
    elif status in (401, 403):
        code = "provider_auth_error"
    elif status in (408, 504):
        code = "provider_timeout"
        public = 504
    raise WebError(
        public,
        code,
        f"{provider} returned HTTP {status}",
        provider=provider,
        retry_after=_retry_after(delay),
        upstream_status=status,
    )


def _secrets(key: str, proxy: Proxy | None) -> tuple[tuple[str, ...], str | None]:
    if proxy is None or not proxy.password:
        return (key,), None
    pair = f"{proxy.username}:{proxy.password}"
    basic = base64.b64encode(pair.encode("latin1")).decode("ascii")
    escaped = (
        quote(proxy.username or "", safe="") + ":" + quote(proxy.password, safe="")
    )
    fragments = (key, pair, basic, escaped)
    # A one-letter password can appear throughout ordinary URLs and field names.
    # Still reject a short password as a standalone value or within credentials.
    if len(proxy.password) < 12:
        return fragments, proxy.password
    return (*fragments, proxy.password), None


def _unsafe(
    value: object, fragments: tuple[str, ...], exact: str | None = None
) -> bool:
    if isinstance(value, dict):
        return any(
            _unsafe(k, fragments) or _unsafe(v, fragments, exact)
            for k, v in value.items()
        )
    if isinstance(value, list):
        return any(_unsafe(v, fragments, exact) for v in value)
    if isinstance(value, str):
        return (
            value == exact
            or any(s in value for s in fragments)
            or bool(re.search(r"[\ud800-\udfff]", value))
        )
    return isinstance(value, float) and not math.isfinite(value)


def _interrupt(sock: socket.socket) -> None:
    # A socket timeout alone resets on every successful read. Retain a reference
    # to the connected socket even if getresponse transfers it to the reader.
    with suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


def send(
    provider: str, operation: str, body: _Body, key: str, proxy: Proxy | None = None
) -> _Body:
    """Post one verified HTTPS request to a fixed provider origin.

    Parameters
    ----------
    provider, operation
        Resolved native route.
    body
        Validated data from the request translator.
    key
        Service-private bearer credential for this dispatch only.
    proxy
        The selected private route, or None for a direct connection.

    Returns
    -------
    dict
        Original JSON payload, independent of transport headers.
    """
    if operation not in NATIVE.get(provider, {}):
        _reject("Unsupported provider operation")
    host, base = _ORIGINS[provider]
    timeout = _TRAVERSAL_TIMEOUT if operation in {"map", "crawl"} else _TIMEOUT
    deadline = time.monotonic() + timeout
    conn = None
    timer = None
    connected = False
    try:
        conn = ProviderConnection(host, deadline, proxy)
        conn.connect()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        connected = True
        timer = threading.Timer(remaining, _interrupt, (conn.sock,))
        timer.daemon = True
        timer.start()
        conn.request(
            "POST",
            base + operation,
            json.dumps(body, allow_nan=False).encode(),
            {
                "Authorization": "Bearer " + key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        with closing(conn.getresponse()) as response:
            if response.status != 200:
                _status_error(
                    provider, response.status, response.getheader("Retry-After")
                )
            raw = response.read()
        if time.monotonic() >= deadline:
            raise TimeoutError
    except (OSError, http.client.HTTPException, ImportError) as exc:
        timed_out = isinstance(exc, TimeoutError) or time.monotonic() >= deadline
        if proxy is not None and not connected:
            if timed_out:
                raise WebError(
                    504, "proxy_timeout", "Proxy setup timed out", provider=provider
                ) from None
            if isinstance(exc, ProxyAuthenticationError):
                raise WebError(
                    502,
                    "proxy_auth_error",
                    "Proxy authentication rejected",
                    provider=provider,
                ) from None
            raise WebError(
                502,
                "proxy_connection_error",
                "Could not establish a verified tunnel",
                provider=provider,
            ) from None
        if timed_out:
            raise WebError(
                504,
                "provider_timeout",
                f"{provider} request timed out",
                provider=provider,
            ) from None
        raise WebError(
            502, "provider_error", f"Cannot reach {provider}", provider=provider
        ) from None
    finally:
        if timer is not None:
            timer.cancel()
        if conn is not None:
            conn.close()
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_mapping)
        if not isinstance(data, dict) or _unsafe(data, *_secrets(key, proxy)):
            _malformed(provider)
        return data
    except (ValueError, RecursionError):
        raise WebError(
            502, "invalid_provider_response", "Invalid provider data", provider=provider
        ) from None
