"""Closed set of declarative checks accepted by the Heming host doctor."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    model_validator,
)

from heming.python_env import EnvironmentName, Identifier


def _text(value: str) -> str:
    if not value.isprintable() or not value or value.strip() != value:
        raise ValueError("invalid text")
    return value


def _path(value: object) -> Path:
    if isinstance(value, Path):
        return value
    if not isinstance(value, str):
        raise TypeError("invalid path")
    return Path(_text(value))


def _url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.port == 0
        or parsed.netloc.endswith(":")
        or any(c in value for c in " ?#\\")
        or not value.isascii()
    ):
        raise ValueError("invalid HTTP endpoint")
    return value


_Text = Annotated[str, AfterValidator(_text)]
_Endpoint = Annotated[_Text, AfterValidator(_url)]
_File = Annotated[Path, BeforeValidator(_path)]


class _Probe(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    enabled: bool = True
    timeout_seconds: float = Field(default=5.0, gt=0, le=300, allow_inf_nan=False)


class Docker(_Probe):
    """Inspect the daemon and optionally require registered runtimes."""

    kind: Literal["docker"] = "docker"
    required_runtimes: list[Identifier] = Field(default_factory=list)


class DockerImage(_Probe):
    """Check whether a named image is already present locally."""

    kind: Literal["docker-image"] = "docker-image"
    image: _Text = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_./:@-]*$")


class ResourceBackend(_Probe):
    """Inspect a registered ``ResourceBackendPlugin`` without hardcoding hardware."""

    kind: Literal["resource-backend"] = "resource-backend"
    backend: Identifier
    units: list[_Text] = Field(default_factory=list)

    @model_validator(mode="after")
    def _distinct(self) -> Self:
        if len(set(self.units)) != len(self.units):
            raise ValueError("duplicate unit identifier")
        return self


class Pixi(_Probe):
    """Inspect a named environment in a local Pixi project."""

    kind: Literal["pixi"] = "pixi"
    manifest: _File
    environment: EnvironmentName = "default"


class Http(_Probe):
    """Read a declared health endpoint with an optional bearer credential."""

    kind: Literal["http"] = "http"
    url: _Endpoint
    expected_status: int = Field(default=200, ge=200, le=599)
    token_file: _File | None = None


class OpenAICompatible(_Probe):
    """Look up an exact model ID in an OpenAI-compatible model inventory."""

    kind: Literal["openai-compatible"] = "openai-compatible"
    base_url: _Endpoint
    model: _Text
    token_file: _File | None = None


class UnixSocket(_Probe):
    """Check a local socket listener without sending application traffic."""

    kind: Literal["unix-socket"] = "unix-socket"
    path: _File


class Postgres(_Probe):
    """Check database access with connection information from a private file."""

    kind: Literal["postgresql"] = "postgresql"
    dsn_file: _File


type Probe = Annotated[
    Docker
    | DockerImage
    | ResourceBackend
    | Pixi
    | Http
    | OpenAICompatible
    | UnixSocket
    | Postgres,
    Field(discriminator="kind"),
]


class Checklist(BaseModel):
    """Validate all named resources before selecting any of them."""

    model_config = ConfigDict(extra="forbid", strict=True)
    resources: dict[Identifier, Probe]


@dataclass(frozen=True)
class Outcome:
    """Safe result for one check, with no endpoint, path or provider text."""

    status: Literal["PASS", "FAIL", "WARN", "UNVERIFIED", "SKIP"]
    detail: str
