"""Short-lived native web results and projections for the worker socket."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

from .web_policy import WebError, WebPolicy

type Row = dict[str, Any]
_VIEWS = {
    "minimal": ("title", "url"),
    "compact": ("title", "url", "snippet"),
    "detailed": ("title", "url", "snippet", "summary", "published_at", "score"),
    "full": ("title", "url", "snippet", "summary", "published_at", "score", "content"),
}
_FIELDS = frozenset(_VIEWS["full"])
_TEXT = {"title", "snippet", "summary", "content"}
_RANGES = {"offset": 0, "limit": 1, "max_chars": 1, "max_content_chars": 1}


def _invalid() -> WebError:
    return WebError(400, "invalid_output", "Invalid result field, range or verbosity")


@dataclass(frozen=True)
class View:
    """Projection options validated before spending an upstream request.

    Parameters
    ----------
    fields, offset, limit
        Names to display, starting index and item count.
    max_chars, max_content_chars
        Text budget and per-page presentation limit.
    """

    fields: tuple[str, ...]
    offset: int = 0
    limit: int | None = None
    max_chars: int | None = None
    max_content_chars: int | None = None

    @staticmethod
    def schema(*, document: bool) -> Row:
        """Describe the presentation controls accepted by a generic request."""
        field = {"type": "string", "enum": list(_VIEWS["full"])}
        return {
            "type": "object",
            "additionalProperties": False,
            "not": {"required": ["field", "fields"]},
            "properties": {
                "verbosity": {
                    "type": "string",
                    "enum": list(_VIEWS),
                    "default": "full" if document else "compact",
                },
                "field": field,
                "fields": {"type": "array", "items": field, "minItems": 1},
                **{
                    key: {"type": "integer", "minimum": minimum}
                    for key, minimum in _RANGES.items()
                },
            },
        }

    @classmethod
    def parse(cls, raw: object, *, document: bool = False, query: bool = False) -> View:
        """Parse either typed JSON output settings or local query parameters."""
        if not isinstance(raw, dict):
            raise _invalid()
        params = raw.copy()
        verbosity = params.pop("verbosity", "full" if document else "compact")
        if not isinstance(verbosity, str) or verbosity not in _VIEWS:
            raise _invalid()
        if "field" in params:
            if "fields" in params:
                raise _invalid()
            params["fields"] = [params.pop("field")]
        names = params.pop("fields", list(_VIEWS[verbosity]))
        if query and isinstance(names, str):
            names = names.split(",")
        if (
            not isinstance(names, list)
            or not names
            or any(not isinstance(n, str) or n not in _FIELDS for n in names)
        ):
            raise _invalid()
        for key, value in params.items():
            if key not in _RANGES:
                raise _invalid()
            if (
                query
                and isinstance(value, str)
                and value.isascii()
                and value.isdecimal()
                and len(value) < 19
            ):
                params[key] = value = int(value)
            if type(value) is not int or value < _RANGES[key]:
                raise _invalid()
        return cls(tuple(dict.fromkeys(names)), **params)


@dataclass(frozen=True)
class Result:
    """One immutable-by-ownership native response, shared by readers in this run.

    Parameters
    ----------
    metadata, params, native, url_revision
        Safe display metadata, original arguments, permitted response and
        the URL policy revision at admission. The revision stays private.
    """

    metadata: Row
    params: Row
    native: Row
    url_revision: int

    def verify(self, url_revision: int) -> None:
        """Withhold a retained response after any URL rule change."""
        if self.url_revision != url_revision:
            raise _unavailable()

    def _items(self) -> list[Any]:
        if (
            self.metadata["operation"] == "fetch"
            and self.metadata["provider"] == "deepseek"
        ):
            return [self.native]
        return self.native.get("results", [])

    def _normalize(self, raw: Any) -> Row:
        if isinstance(raw, str):
            raw = {"url": raw}
        op = self.metadata["operation"]
        deepseek = self.metadata["provider"] == "deepseek"
        content = raw.get("content" if deepseek else "raw_content") or None
        snippet = (
            raw.get("snippet")
            if deepseek
            else (raw.get("content") if op == "search" else None)
        )
        return {
            "title": raw.get("title"),
            "url": raw.get("url", self.params.get("url")),
            "snippet": snippet,
            "summary": raw.get("summary"),
            "score": raw.get("rerank_score" if deepseek else "score"),
            "published_at": raw.get("date" if deepseek else "published_date"),
            "content": content,
        }

    def project(self, view: View, index: int | None = None) -> Row:
        """Render a page or single item. Offsets on documents index Unicode text."""
        items = self._items()
        total = len(items)
        document = self.metadata["operation"] == "fetch"
        single = document or index is not None
        if index is not None and not 0 <= index < total:
            raise WebError(404, "item_unavailable", "Result item does not exist")
        start = (index or 0) if single else view.offset
        end = min(total, start + (1 if single else view.limit or total))
        budget = view.max_chars
        results: list[Row] = []
        clipped = False
        for i in range(start, end):
            data = self._normalize(items[i])
            size = len(data["content"] or "")
            row: Row = {
                "index": i,
                "content_available": bool(size),
                "content_chars": size,
            }
            next_offsets: dict[str, int] = {}
            for name in view.fields:
                value = data[name]
                if (
                    name in _TEXT
                    and isinstance(value, str)
                    and (not document or len(view.fields) == 1 or name == "content")
                ):
                    offset = (
                        view.offset
                        if single and (name == "content" or len(view.fields) == 1)
                        else 0
                    )
                    remaining = value[offset:]
                    if name == "content" and view.max_content_chars:
                        remaining = remaining[: view.max_content_chars]
                    excerpt = remaining[:budget]
                    if budget is not None:
                        budget -= len(excerpt)
                    if offset + len(excerpt) < len(value):
                        next_offsets[name] = offset + len(excerpt)
                    value = excerpt
                row[name] = value
            if next_offsets:
                clipped = True
                row["next_offsets"] = next_offsets
            results.append(row)
        following = end if end < total and not single else None
        if single and results:
            offsets = results[0].get("next_offsets", {})
            following = offsets.get(
                view.fields[0] if len(view.fields) == 1 else "content"
            )
        return {
            **self.metadata,
            "total_results": total,
            "returned_results": len(results),
            "truncated": clipped or following is not None or (not single and start > 0),
            "next_offset": following,
            **({"data": results[0]} if single and results else {"results": results}),
        }


def _unavailable() -> WebError:
    return WebError(
        404,
        "result_unavailable",
        "Unknown, expired, invalidated or overwritten web result",
    )


class ResultBuffer:
    """Retain one native response per completed query in completion order.

    Parameters
    ----------
    policy, clock
        Capacity and lifetime policy and monotonic clock.
    """

    def __init__(self, policy: WebPolicy, clock: Callable[[], float] = time.monotonic):
        self._ttl = policy.ttl_seconds
        self._capacity = policy.capacity
        self._clock = clock
        self._lock = threading.Lock()
        self._slots: dict[str, tuple[float, Result]] = {}

    def _expire(self, now: float) -> None:
        # Insertion order is also expiration order. Reads never reorder slots.
        while self._slots:
            oldest = next(iter(self._slots))
            if self._slots[oldest][0] > now:
                break
            del self._slots[oldest]

    def expire(self) -> None:
        """Release idle expired results."""
        with self._lock:
            self._expire(self._clock())

    def put(self, entry: Result) -> Result:
        """Publish one complete result and replace the oldest slot if full."""
        with self._lock:
            now = self._clock()
            self._expire(now)
            if len(self._slots) == self._capacity:
                del self._slots[next(iter(self._slots))]
            expires = datetime.fromtimestamp(
                time.time() + self._ttl, tz=UTC
            ).isoformat()
            row = replace(
                entry,
                metadata={
                    **entry.metadata,
                    "expires_at": expires,
                    "ttl_seconds": self._ttl,
                },
            )
            self._slots[row.metadata["request_id"]] = (now + self._ttl, row)
            return row

    def get(self, request_id: str, url_revision: int) -> Result:
        """Pin a result for one read without extending its lifetime."""
        with self._lock:
            self._expire(self._clock())
            if request_id not in self._slots:
                raise _unavailable()
            entry = self._slots[request_id][1]
            entry.verify(url_revision)
            return entry
