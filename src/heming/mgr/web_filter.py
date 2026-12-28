"""Project provider results before any worker reply or retained result."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from .web_policy import PENALTY_WARNING, WebError
from .web_rules import RuleSet

type _Row = dict[str, Any]

# Only reviewed, attributable scalar fields can enter a retained result. Keep
# provider-specific names so native downloads and generic views share one copy.
_TEXT = {
    ("deepseek", "search"): ("title", "snippet", "summary", "content", "date"),
    ("deepseek", "fetch"): ("title", "content"),
    ("tavily", "search"): ("title", "content", "raw_content", "published_date"),
    ("tavily", "extract"): ("title", "raw_content", "published_date"),
    ("tavily", "crawl"): ("title", "raw_content", "published_date"),
}
_LOCATIONS = (
    "url",
    "final_url",
    "resolved_url",
    "redirect_url",
    "redirected_url",
    "redirected_to",
    "destination_url",
    "response_url",
    "source_url",
    "canonical_url",
    "effective_url",
    "base_url",
)


def _locations(row: _Row) -> Iterator[object]:
    for source in (row, row.get("metadata")):
        if isinstance(source, dict):
            for field in _LOCATIONS:
                if field in source:
                    yield source[field]


class _Projection:
    def __init__(self, rules: RuleSet):
        self.rules = rules
        self.matched = False

    def _blocked(self, url: str) -> bool:
        if self.rules.blocks_url(url):
            return True
        # Do not echo another explicit blocked URL embedded in a returned link.
        return url.count("://") > 1 and self.rules.strip_links(url)[1]

    def permitted(self, row: _Row, *, single: bool = False) -> bool:
        # A provider may report both the requested URL and a final location.
        # Check all such fields before keeping any content attributed to them.
        valid = True
        for url in _locations(row):
            if not isinstance(url, str):
                valid = False
                continue
            try:
                if self._blocked(url):
                    if single:
                        raise WebError(403, "websearch_blocked", PENALTY_WARNING)
                    self.matched = True
                    return False
            except ValueError:
                valid = False
        if single and not valid:
            raise WebError(
                502, "invalid_provider_response", "Unusable provider destination"
            )
        return valid

    def auxiliary(self, row: _Row) -> None:
        # Auxiliary media and link metadata are never copied. Suppression alone
        # is not evidence of a match, so check their explicit links separately.
        if self.matched:
            return
        for key in ("images", "links", "favicon"):
            values = row.get(key, [])
            for item in values if isinstance(values, list) else [values]:
                if isinstance(item, str):
                    self.permitted({"url": item})
                elif isinstance(item, dict):
                    self.permitted(item)
                if self.matched:
                    return

    def project(
        self, row: _Row, fields: tuple[str, ...], score: str | None = None
    ) -> _Row:
        self.auxiliary(row)
        output = {key: row[key] for key in _LOCATIONS if key in row}
        for key in fields:
            if key not in row:
                continue
            value = row[key]
            if value is None:
                output[key] = None
            elif isinstance(value, str):
                output[key], matched = self.rules.strip_links(value)
                self.matched |= matched
        if (
            score
            and score in row
            and (row[score] is None or type(row[score]) in (int, float))
        ):
            output[score] = row[score]
        return output


def filter_response(
    rules: RuleSet, provider: str, operation: str, params: _Row, data: _Row
) -> tuple[_Row, bool]:
    """Filter a validated provider response against the admitted URL rules.

    Parameters
    ----------
    rules
        Rule snapshot used for admission.
    provider, operation, params
        Selected provider, translated native operation and its validated arguments.
    data
        Complete upstream body after provider shape validation.

    Returns
    -------
    tuple
        Permitted native data and whether URL filtering warrants a caller warning.
    """
    if not rules.has_urls:
        return data, False

    view = _Projection(rules)
    if operation == "fetch":
        # DeepSeek can omit its URL. Check the requested location in that case,
        # without inventing a field in the native download.
        view.permitted({"url": params["url"], **data}, single=True)
        return view.project(data, _TEXT[provider, operation]), view.matched

    view.auxiliary(data)
    output: _Row = {}
    if operation in ("map", "crawl", "extract"):
        view.permitted(data, single=True)
        if operation in ("map", "crawl") and "base_url" in data:
            output["base_url"] = data["base_url"]
    if operation == "map":
        output["results"] = [
            link for link in data["results"] if view.permitted({"url": link})
        ]
        return output, view.matched

    single = False
    if operation == "extract":
        urls = params["urls"]
        single = (isinstance(urls, str) or len(urls) == 1) and (
            len(data["results"]) + len(data.get("failed_results", [])) == 1
        )
        if "failed_results" in data:
            output["failed_results"] = [
                view.project(row, ("error", "reason"))
                for row in data["failed_results"]
                if view.permitted(row, single=single)
            ]
    score = None
    if operation == "search":
        score = "rerank_score" if provider == "deepseek" else "score"
    output["results"] = [
        view.project(row, _TEXT[provider, operation], score)
        for row in data["results"]
        if view.permitted(row, single=single)
    ]
    return output, view.matched
