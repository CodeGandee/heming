"""Strict request contracts and public destination checks for web search."""

from __future__ import annotations

import ipaddress
import re
from datetime import date
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def _domain(host: str) -> str:
    # Checking syntax never performs DNS lookups on behalf of an agent.
    name = host.removesuffix(".").encode("idna").decode("ascii").lower()
    labels = name.split(".")
    if (
        len(name) > 253
        or len(labels) < 2
        or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        )
        or re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", labels[-1])
        or name.endswith(
            (
                ".local",
                ".localhost",
                ".internal",
                ".home.arpa",
                ".lan",
                ".localdomain",
                ".onion",
            )
        )
    ):
        raise ValueError("Expected a public domain")
    return name


def _public_url(value: str) -> str:
    if "\\" in value or re.search(r"[\x00-\x20\x7f\s]", value):
        raise ValueError("Invalid URL characters")
    parsed = urlsplit(value)
    host = parsed.hostname
    if (
        parsed.scheme not in {"http", "https"}
        or not host
        or parsed.username is not None
        or "%" in host
        or parsed.port == 0
        or parsed.netloc.endswith(":")
        or (
            "]" in parsed.netloc
            and not re.fullmatch(r"\[[^]]+\](?::[0-9]+)?", parsed.netloc)
        )
    ):
        raise ValueError("Expected an HTTP(S) URL without credentials")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        _domain(host)
    else:
        if not address.is_global or address.is_multicast:
            raise ValueError("Expected a public address")
    return value


def _day(value: str) -> str:
    if date.fromisoformat(value).isoformat() != value:
        raise ValueError("Expected YYYY-MM-DD")
    return value


def _localization(value: str) -> str:
    if value:
        ipaddress.ip_address(value)
    return value


_Text = Annotated[str, Field(pattern=r"\S")]
_Day = Annotated[str, AfterValidator(_day)]
_URL = Annotated[str, Field(min_length=1, max_length=8192), AfterValidator(_public_url)]
_Domain = Annotated[str, AfterValidator(_domain)]
_Format = Literal["markdown", "text"]
_Depth = Literal["basic", "advanced"]


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class GenericSearch(_Request):
    """Parameters common to both search adapters."""

    query: _Text
    count: int = Field(default=5, ge=1, le=50)
    include_domains: list[_Domain] = Field(default_factory=list)
    exclude_domains: list[_Domain] = Field(default_factory=list)
    published_after: _Day | None = None
    published_before: _Day | None = None
    include_content: bool = True


class _Fetch(_Request):
    url: _URL


class _DeepSeekSearch(_Request):
    query: _Text
    count: int = Field(default=10, ge=1, le=50)
    ori_question: Annotated[_Text, Field(max_length=128)] | None = None
    localization: Annotated[str, AfterValidator(_localization)] = ""
    need_content: bool = False


class _TavilySearch(_Request):
    query: _Text
    max_results: int = Field(default=10, ge=0, le=20)
    search_depth: Literal["basic", "advanced", "fast", "ultra-fast"] = "basic"
    chunks_per_source: int = Field(default=3, ge=1, le=3)
    topic: Literal["general", "news", "finance"] = "general"
    time_range: Literal["day", "week", "month", "year", "d", "w", "m", "y"] | None = (
        None
    )
    start_date: _Day | None = None
    end_date: _Day | None = None
    include_published_date: bool = False
    filter_by_published_date: bool = False
    max_age_hours: int | None = Field(default=None, ge=-1, le=720)
    include_answer: bool | _Depth = False
    include_raw_content: bool | _Format = False
    include_images: bool = False
    include_image_descriptions: bool = False
    include_favicon: bool = False
    include_domains: list[_Domain] = Field(default_factory=list, max_length=300)
    exclude_domains: list[_Domain] = Field(default_factory=list, max_length=150)
    include_domains_mode: Literal["restrict", "prefer"] = "restrict"
    country: _Text | None = None
    language: _Text | None = None
    filter_by_language: bool = False
    auto_parameters: bool = False
    exact_match: bool = False
    include_usage: bool = False
    safe_search: bool = False


class _Extraction(_Request):
    chunks_per_source: int = Field(default=3, ge=1, le=5)
    extract_depth: _Depth = "basic"
    format: _Format = "markdown"
    include_images: bool = False
    include_favicon: bool = False
    include_usage: bool = False


class _TavilyExtract(_Extraction):
    urls: _URL | Annotated[list[_URL], Field(min_length=1, max_length=20)]
    query: _Text | None = None
    include_published_date: bool = False
    timeout: float | None = Field(default=None, ge=1, le=60)


class _TavilyMap(_Fetch):
    instructions: _Text | None = None
    max_depth: int = Field(default=1, ge=1, le=5)
    max_breadth: int = Field(default=20, ge=1, le=500)
    limit: int = Field(default=50, ge=1)
    select_paths: list[_Text] | None = None
    select_domains: list[_Text] | None = None
    exclude_paths: list[_Text] | None = None
    exclude_domains: list[_Text] | None = None
    allow_external: bool = True
    timeout: float = Field(default=150, ge=10, le=150)
    include_usage: bool = False


class _TavilyCrawl(_TavilyMap, _Extraction):
    pass


GENERIC: dict[str, type[_Request]] = {"search": GenericSearch, "fetch": _Fetch}
NATIVE: dict[str, dict[str, type[_Request]]] = {
    "deepseek": {"search": _DeepSeekSearch, "fetch": _Fetch},
    "tavily": {
        "search": _TavilySearch,
        "extract": _TavilyExtract,
        "map": _TavilyMap,
        "crawl": _TavilyCrawl,
    },
}
