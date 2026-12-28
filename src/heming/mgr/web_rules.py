"""Bounded managed-search rules shared by admission and result filtering."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from unicodedata import normalize
from urllib.parse import unquote, unquote_plus, urlsplit

from .web_adapter_inputs import _public_url
from .web_policy import PENALTY_WARNING, WebError

_MAX_RULES = 1024
_LIMITS = {"url": 2048, "keyword": 256}
_BAD_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
# Stop at another scheme even when two links share a token. Strip trailing
# sentence punctuation separately so an exact path also matches in prose.
_LINK = re.compile(
    r"""https?://(?:(?!https?://|\]\()[^\s<>"'`|，；：！？）”’])++""", re.IGNORECASE
)


def _fold(text: str) -> str:
    return normalize("NFKC", text).casefold()


def _segments(path: str, *, pattern: bool) -> tuple[str, ...]:
    decoded = _fold(unquote(path, errors="strict"))
    if re.search(r"[\x00-\x1f\x7f\\]|%[0-9a-f]{2}", decoded):
        raise ValueError("Ambiguous URL path")
    if pattern and (
        re.search(r"[\[\]{}|^]", decoded) or decoded.count("*") != path.count("*")
    ):
        raise ValueError("Invalid URL pattern")
    parts: list[str] = []
    for part in decoded.split("/"):
        if part in ("", "."):
            continue
        if pattern and (
            (parts and parts[-1] == "**") or ("*" in part and part not in ("*", "**"))
        ):
            raise ValueError("Invalid URL wildcard")
        if part == "..":
            if parts:
                parts.pop()
        else:
            parts.append(part)
    return tuple(parts)


@dataclass(frozen=True)
class _Pattern:
    host: str
    subdomains: bool
    path: tuple[str, ...]
    subtree: bool

    def matches(self, path: tuple[str, ...]) -> bool:
        if len(path) < len(self.path) or (
            not self.subtree and len(path) != len(self.path)
        ):
            return False
        return all(a == "*" or a == b for a, b in zip(self.path, path))


def _destination(value: str, *, pattern: bool = False) -> _Pattern:
    subdomains = False
    if pattern:
        if "?" in value or "#" in value:
            raise ValueError("URL rules cannot include queries or fragments")
        value = re.sub(r"^https?://", "", value, flags=re.IGNORECASE)
        subdomains = value.startswith("*.")
        value = "https://" + value.removeprefix("*.")
    if _BAD_ESCAPE.search(value):
        raise ValueError("Invalid URL escape")
    parsed = urlsplit(_public_url(value))
    if pattern and parsed.port is not None:
        raise ValueError("URL rules cannot include ports")
    assert parsed.hostname is not None  # Checked by _public_url.
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        host = parsed.hostname.encode("idna").decode("ascii").lower().removesuffix(".")
    else:
        if subdomains:
            raise ValueError("Invalid subdomain wildcard")
        host = str(address)
    path = _segments(parsed.path, pattern=pattern)
    subtree = pattern and (not parsed.path or path[-1:] == ("**",))
    return _Pattern(host, subdomains, path[:-1] if subtree else path, subtree)


@dataclass(frozen=True)
class Rule:
    """One private, operator-supplied rule.

    Parameters
    ----------
    id
        Stable identifier assigned at creation.
    kind, value
        Either a URL pattern or a literal keyword, validated together by RuleSet.
    """

    id: str
    kind: str
    value: str = field(repr=False)


@dataclass(frozen=True)
class RuleSet:
    """Validated rules for one service revision.

    Parameters
    ----------
    rules
        Ordered private rules. Duplicate identifiers or equivalent patterns fail
        validation before any change can become effective.
    """

    rules: tuple[Rule, ...] = field(repr=False)
    _urls: dict[str, list[_Pattern]] = field(init=False, repr=False)
    _keywords: tuple[str, ...] = field(init=False, repr=False)
    _normalized: tuple[tuple[str, _Pattern | str], ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if len(self.rules) > _MAX_RULES:
            raise ValueError("Too many websearch rules")
        urls: dict[str, list[_Pattern]] = {}
        keywords: list[str] = []
        normalized: dict[str, _Pattern | str] = {}
        for rule in self.rules:
            if (
                not isinstance(rule.id, str)
                or not rule.id.strip()
                or rule.id in normalized
                or not isinstance(rule.kind, str)
                or rule.kind not in _LIMITS
                or not isinstance(rule.value, str)
                or not rule.value.strip()
                or len(rule.value) > _LIMITS[rule.kind]
            ):
                raise ValueError("Invalid websearch rule")
            rule.value.encode("utf-8")
            if rule.kind == "url":
                pattern = _destination(rule.value, pattern=True)
                urls.setdefault(pattern.host, []).append(pattern)
                normalized[rule.id] = pattern
            else:
                keyword = _fold(rule.value)
                keywords.append(keyword)
                normalized[rule.id] = keyword
        if len(set(normalized.values())) != len(normalized):
            raise ValueError("Duplicate websearch rule")
        object.__setattr__(self, "_urls", urls)
        object.__setattr__(self, "_keywords", tuple(keywords))
        object.__setattr__(self, "_normalized", tuple(normalized.items()))

    def equivalent(self, other: RuleSet) -> bool:
        """Compare identifiers and normalized values in list order."""
        return self._normalized == other._normalized

    @property
    def has_urls(self) -> bool:
        """Return whether provider data requires URL filtering."""
        return bool(self._urls)

    def blocks_url(self, url: str) -> bool:
        """Match a public destination, raising ValueError on ambiguous input."""
        target = _destination(url)
        # Index by complete labels. A suffix match must use a wildcard rule.
        host = target.host
        while host:
            for pattern in self._urls.get(host, ()):
                if pattern.subdomains == (host != target.host) and pattern.matches(
                    target.path
                ):
                    return True
            host = host.partition(".")[2]
        return False

    def _blocked_link(self, token: str) -> str:
        # A URL may itself end with punctuation. Check both interpretations.
        # An ideographic full stop inside the hostname is an IDNA separator.
        path = token.find("/", len("https://"))
        end = token.find("。", path) if path >= 0 else -1
        trimmed = (token if end < 0 else token[:end]).rstrip(".,;:!?)]}*。")
        valid = False
        for candidate in (trimmed, token) if trimmed != token else (token,):
            try:
                if self.blocks_url(candidate):
                    return candidate
                valid = True
            except ValueError:
                continue  # The closing bracket of an IPv6 literal may be required.
        if not valid:
            raise ValueError("Unverifiable link")
        return ""

    def strip_links(self, text: str) -> tuple[str, bool]:
        """Remove blocked or unverifiable absolute links from permitted text.

        Returns
        -------
        tuple
            The remaining text and whether any link matched a URL rule.
        """
        matched = False

        def replace(match: re.Match[str]) -> str:
            nonlocal matched
            try:
                if blocked := self._blocked_link(match[0]):
                    matched = True
                    return match[0][len(blocked) :]
            except ValueError:
                return ""
            return match[0]

        return _LINK.sub(replace, text), matched

    def _check_words(self, text: str) -> None:
        folded = _fold(text)
        if any(word in folded for word in self._keywords):
            raise WebError(403, "websearch_blocked", PENALTY_WARNING)

    def _check_target(self, url: str, *, inline: bool = False) -> None:
        if self._keywords:
            if not inline:  # Already checked the entire caller text.
                self._check_words(url)
            if "%" in url:
                self._check_words(unquote(url))
            query = url.partition("?")[2].partition("#")[0]
            if "+" in query:
                self._check_words(unquote_plus(query))
        if self.has_urls:
            try:
                blocked = (
                    bool(self._blocked_link(url)) if inline else self.blocks_url(url)
                )
                if blocked:
                    raise WebError(403, "websearch_blocked", PENALTY_WARNING)
            except ValueError:
                raise WebError(
                    400, "invalid_request", "Ambiguous websearch URL"
                ) from None

    def check_request(self, body: dict[str, Any]) -> None:
        """Check validated caller fields before service-generated search syntax.

        Parameters
        ----------
        body
            Original request parameters, before adapting to the native route.

        Raises
        ------
        WebError
            A redacted policy refusal or unsupported option.
        """
        if not self.rules:
            return
        for name in ("query", "ori_question", "instructions"):
            text = body.get(name)
            if text:
                if self._keywords:
                    self._check_words(text)
                for match in _LINK.finditer(text):
                    self._check_target(match[0], inline=True)
        for name in ("url", "urls"):
            targets = body.get(name, [])
            for url in [targets] if isinstance(targets, str) else targets:
                self._check_target(url)
        if self.has_urls and body.get("include_answer"):
            raise WebError(
                400,
                "invalid_request",
                "Synthesized answers are unavailable",
                field="include_answer",
            )
