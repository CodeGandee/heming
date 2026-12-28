"""Configuration models and pure-stdlib YAML/JSON parsing for ``heming-run-mgr``."""

from __future__ import annotations

import json
import math
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qs, unquote, urlsplit

from heming.plugins import DEFAULT_ROLE_PRIORITIES

from .web_policy import WebPolicy

ContentionPolicy = Literal["ignore", "wait_idle", "wait_and_retry", "find_another"]
IdleProfile = Literal["normal", "strict"]

_DURATION_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(ms|s|m|h)?\s*$", re.IGNORECASE)
_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(
    r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+(?:[eE][+-]?[0-9]+)|[0-9]+\.[0-9]*[eE][+-]?[0-9]+)$"
)
_ROLE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$")


class ConfigError(ValueError):
    """Raised when a configuration file or parameter value is invalid."""


def parse_duration_s(value: str | float) -> float:
    """Parse a duration specification into seconds.

    Parameters
    ----------
    value
        Duration in seconds as a number or a suffixed string such as ``"500ms"``,
        ``"30s"``, ``"5m"``, or ``"1h"``.

    Returns
    -------
    float
        Finite, non-negative duration in seconds.

    Raises
    ------
    ConfigError
        If the duration is malformed, non-finite or negative.
    """
    if isinstance(value, bool):
        raise ConfigError(f"Invalid duration value: {value!r}")
    if isinstance(value, (int, float)):
        seconds = float(value)
    else:
        match = _DURATION_RE.match(value)
        if match is None:
            raise ConfigError(f"Invalid duration syntax: {value!r}")
        unit = (match.group(2) or "s").lower()
        multiplier = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}[unit]
        seconds = float(match.group(1)) * multiplier
    if not math.isfinite(seconds) or seconds < 0:
        raise ConfigError(f"Duration must be finite and non-negative: {value!r}")
    return seconds


def _strip_yaml_comment(line: str) -> str:
    """Strip an unquoted trailing YAML comment starting with ``#``."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.rstrip()


def _split_top_level(text: str, delimiter: str = ",") -> list[str]:
    """Split an inline YAML sequence or mapping on top-level commas."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "'":
            in_single = True
            buf.append(ch)
        elif ch in "[{":
            depth += 1
            buf.append(ch)
        elif ch in "]}":
            depth -= 1
            buf.append(ch)
        elif ch == delimiter and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _find_mapping_colon(text: str) -> int:
    """Find the index of a key/value separator ``:`` outside quotes and brackets."""
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif (
            ch == ":"
            and depth == 0
            and (idx + 1 == len(text) or text[idx + 1].isspace())
        ):
            return idx
    return -1


def _parse_yaml_scalar(token: str) -> Any:
    """Parse a single YAML scalar or inline collection."""
    raw = token.strip()
    if not raw:
        return None
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            raise ConfigError("Invalid double-quoted string in YAML") from None
    if raw.startswith("'") and raw.endswith("'") and len(raw) >= 2:
        return raw[1:-1].replace("''", "'")
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in _split_top_level(inner)]
    if raw.startswith("{") and raw.endswith("}"):
        inner = raw[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for part in _split_top_level(inner):
            colon = _find_mapping_colon(part)
            if colon == -1:
                colon = part.find(":")
            if colon == -1:
                raise ConfigError("Malformed inline mapping entry in YAML")
            key = str(_parse_yaml_scalar(part[:colon].strip()))
            if key in result:
                raise ConfigError("Duplicate YAML mapping key")
            result[key] = _parse_yaml_scalar(part[colon + 1 :].strip())
        return result
    lowered = raw.lower()
    if lowered in {"null", "~"}:
        return None
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if _INT_RE.match(raw):
        return int(raw)
    if _FLOAT_RE.match(raw):
        return float(raw)
    return raw


def _parse_yaml_block(
    lines: list[tuple[int, str]],
    index: int,
    base_indent: int,
) -> tuple[Any, int]:
    """Recursively parse an indented YAML mapping or sequence block."""
    if index >= len(lines):
        return None, index
    indent, first_text = lines[index]
    if indent < base_indent:
        return None, index

    if first_text == "-" or first_text.startswith("- "):
        items: list[Any] = []
        while index < len(lines):
            cur_indent, text = lines[index]
            if cur_indent < indent:
                break
            if cur_indent > indent or not (text == "-" or text.startswith("- ")):
                raise ConfigError("Unexpected YAML indentation")
            rest = text[1:].strip()
            index += 1
            if not rest:
                if index < len(lines) and lines[index][0] > cur_indent:
                    child, index = _parse_yaml_block(lines, index, lines[index][0])
                    items.append(child)
                else:
                    items.append(None)
                continue
            colon = _find_mapping_colon(rest)
            if colon != -1 and not rest.startswith(("{", "[")):
                key = str(_parse_yaml_scalar(rest[:colon].strip()))
                val_str = rest[colon + 1 :].strip()
                item_indent = cur_indent + 2
                item_map: dict[str, Any] = {}
                if val_str:
                    item_map[key] = _parse_yaml_scalar(val_str)
                elif index < len(lines) and lines[index][0] > item_indent:
                    child, index = _parse_yaml_block(lines, index, lines[index][0])
                    item_map[key] = child
                else:
                    item_map[key] = None
                if index < len(lines) and lines[index][0] >= item_indent:
                    extra, index = _parse_yaml_block(lines, index, lines[index][0])
                    if not isinstance(extra, dict):
                        raise ConfigError("Expected mapping continuation in YAML list")
                    item_map.update(extra)
                items.append(item_map)
            else:
                items.append(_parse_yaml_scalar(rest))
        return items, index

    mapping: dict[str, Any] = {}
    while index < len(lines):
        cur_indent, text = lines[index]
        if cur_indent < indent:
            break
        if cur_indent > indent:
            raise ConfigError("Unexpected YAML indentation")
        if text == "-" or text.startswith("- "):
            break
        colon = _find_mapping_colon(text)
        if colon == -1:
            raise ConfigError("Expected 'key: value' entry in YAML")
        key_raw = text[:colon].strip()
        key = str(_parse_yaml_scalar(key_raw))
        if key in mapping:
            raise ConfigError("Duplicate YAML mapping key")
        val_str = text[colon + 1 :].strip()
        index += 1
        if val_str:
            mapping[key] = _parse_yaml_scalar(val_str)
        elif index < len(lines) and lines[index][0] > cur_indent:
            child, index = _parse_yaml_block(lines, index, lines[index][0])
            mapping[key] = child
        elif (
            index < len(lines)
            and lines[index][0] == cur_indent
            and (lines[index][1] == "-" or lines[index][1].startswith("- "))
        ):
            child, index = _parse_yaml_block(lines, index, cur_indent)
            mapping[key] = child
        else:
            mapping[key] = None
    return mapping, index


def _unique_json_mapping(items: list[tuple[str, Any]]) -> dict[str, Any]:
    mapping = dict(items)
    if len(mapping) != len(items):
        raise ConfigError("Duplicate JSON object key")
    return mapping


def load_yaml_or_json(text: str) -> dict[str, Any]:
    """Parse a YAML-subset or JSON configuration document using only the stdlib.

    Parameters
    ----------
    text
        Raw configuration document text.

    Returns
    -------
    dict[str, Any]
        Top-level mapping parsed from the document.

    Raises
    ------
    ConfigError
        If the content cannot be parsed or does not represent a mapping.
    """
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{"):
        try:
            loaded = json.loads(stripped, object_pairs_hook=_unique_json_mapping)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Invalid JSON configuration: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError("Configuration root must be a JSON object")
        return loaded

    prepared: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ConfigError("Tabs are not allowed in YAML indentation")
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        if cleaned.strip() in {"---", "..."}:
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        prepared.append((indent, cleaned.lstrip(" ")))

    if not prepared:
        return {}
    parsed, next_idx = _parse_yaml_block(prepared, 0, prepared[0][0])
    if next_idx != len(prepared):
        raise ConfigError("Trailing unparsed YAML")
    if not isinstance(parsed, dict):
        raise ConfigError("Configuration root must be a mapping")
    return parsed


def load_config_file(path: Path) -> dict[str, Any]:
    """Read and parse a YAML or JSON configuration file.

    Parameters
    ----------
    path
        Path to the configuration file.

    Returns
    -------
    dict[str, Any]
        Parsed configuration mapping.
    """
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Could not read configuration file {path}: {exc}") from exc
    return load_yaml_or_json(content)


@dataclass(frozen=True)
class StateStoreConfig:
    """Host-only database selection for one run manager.

    Attributes
    ----------
    backend
        SQLAlchemy dialect selected by the host.
    dsn_file
        Protected PostgreSQL connection URL file. Never serialized to workers.
    """

    backend: Literal["sqlite", "postgresql"] = "sqlite"
    dsn_file: Path | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.backend not in ("sqlite", "postgresql"):
            raise ConfigError("state_store.backend must be sqlite or postgresql")
        if self.backend == "sqlite" and self.dsn_file is not None:
            raise ConfigError("SQLite does not accept state_store.dsn_file")
        if self.backend == "postgresql" and (
            not isinstance(self.dsn_file, Path) or not self.dsn_file.is_absolute()
        ):
            raise ConfigError("PostgreSQL requires an absolute state_store.dsn_file")

    @classmethod
    def from_mapping(cls, raw: object) -> StateStoreConfig:
        """Validate the host storage selection and check the credential file.

        Parameters
        ----------
        raw
            Parsed ``state_store`` configuration section.

        Returns
        -------
        StateStoreConfig
            Backend and file reference without any connection URL.
        """
        if not isinstance(raw, Mapping) or set(raw) - {"backend", "dsn_file"}:
            raise ConfigError("state_store accepts only backend and dsn_file")
        path = raw.get("dsn_file")
        if "dsn_file" in raw and (not isinstance(path, str) or not path):
            raise ConfigError("state_store.dsn_file must be an absolute path")
        config = cls(raw.get("backend", "sqlite"), Path(path) if path else None)
        if config.backend == "postgresql":
            config.read_dsn()
        return config

    def to_dict(self) -> dict[str, str]:
        """Serialize for the host serve file."""
        values: dict[str, str] = {"backend": self.backend}
        if self.dsn_file is not None:
            values["dsn_file"] = str(self.dsn_file)
        return values

    def read_dsn(self) -> str:
        """Read the current PostgreSQL URL from the protected file.

        Returns
        -------
        str
            PostgreSQL URL for the manager's SQLAlchemy engine.

        Raises
        ------
        ConfigError
            If the location, ownership, mode or URL is invalid.
        """
        path = self.dsn_file
        if path is None:
            raise ConfigError("PostgreSQL requires state_store.dsn_file")
        try:
            if path.resolve(strict=True) != path:
                raise ConfigError(
                    "state_store.dsn_file must be canonical without symlinks"
                )
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)
                    or info.st_nlink != 1
                ):
                    raise ConfigError(
                        "state_store.dsn_file must be a private regular file owned "
                        "by the manager user with mode 0400 or 0600"
                    )
                dsn = (
                    stream.read().decode("utf-8").removesuffix("\n").removesuffix("\r")
                )
            parts = urlsplit(dsn)
            if (
                not dsn.startswith(("postgresql://", "postgresql+psycopg://"))
                or any(ch.isspace() or ord(ch) < 32 for ch in dsn)
                or "#" in dsn
                or not parts.path.strip("/")
            ):
                raise ConfigError(
                    "state_store.dsn_file requires a PostgreSQL URL with a database name"
                )
            query = parse_qs(parts.query, keep_blank_values=True)
            if parts.hostname:
                query.setdefault("host", []).append(unquote(parts.hostname))
            if parts.port is not None:
                query.setdefault("port", []).append(str(parts.port))
            if "service" in query or any(
                len(values) > 1 or any("," in value for value in values)
                for key, values in query.items()
                if key in {"host", "hostaddr", "port"}
            ):
                raise ConfigError(
                    "state_store.dsn_file must select one PostgreSQL instance"
                )
        except ConfigError:
            raise
        except (OSError, RuntimeError, ValueError):
            raise ConfigError(
                "Cannot read a valid PostgreSQL URL from state_store.dsn_file"
            ) from None
        return dsn


@dataclass(frozen=True)
class PinConfig:
    """Static pin restricting a managed resource to a role and/or specific holder.

    Attributes
    ----------
    role
        Optional required lease role (for example ``"agent"`` or a plugin role).
    owner
        Optional required holder identity (for example ``"agent-01"``).
    """

    role: str | None = None
    owner: str | None = None

    def __post_init__(self) -> None:
        if self.role is not None and not _ROLE_RE.fullmatch(self.role):
            raise ConfigError(f"Invalid pin role: {self.role!r}")
        if self.owner is not None and (not self.owner.strip() or "\x00" in self.owner):
            raise ConfigError(f"Invalid pin owner: {self.owner!r}")


@dataclass
class ServeConfig:
    """Configuration for a per-run ``heming-run-mgr service serve`` instance.

    Attributes
    ----------
    run_id
        Unique identifier of the run.
    slots
        Countable named concurrency slots and their capacities.
    role_priorities
        Configurable mapping from lease role name to integer priority.
    pins
        Optional per-resource static pins keyed by resource identifier.
    resource_backend
        Optional ``ResourceBackendPlugin`` name to attach to this run manager.
    resource_config
        Plugin-specific configuration dictionary forwarded to ``resource_backend``.
    agent_tokens
        Per-agent bearer tokens mapping ``agent_id -> secret_token``.
    external_busy_cooldown_s
        Default cooldown duration in seconds when a resource enters ``EXTERNAL_BUSY``.
    heartbeat_timeout_s
        Liveness timeout in seconds for active leases without a hard TTL.
    max_reserve_ttl_s
        Maximum allowed TTL in seconds for manual ``reserve`` calls.
    monitor_interval_s
        Background monitoring polling interval in seconds.
    recovery_clean_scans
        Consecutive clean scans required to recover from ``EXTERNAL_BUSY``.
    long_poll_max_s
        Maximum server-side long-poll wait in seconds on ``POST /v1/leases`` before returning 202.
    shutdown_drain_s
        Maximum time in seconds to drain active HTTP handlers on shutdown.
    socks_dir
        Optional override for ``<system-tmp>/socks``.
    agent_socket_path
        Optional explicit path override for ``agent.sock``.
    admin_socket_path
        Optional explicit path override for ``admin.sock``.
    admin_token_sha256
        Verifier for the host-only manager credential.
    agent_container_socket_path
        Container-side mount path recorded in ``run-manifest.json``.
    host_binding
        Optional host deployment metadata for managed runs.
    state_store
        Private host database configuration, defaulting to per-run SQLite.
    websearch
        Run-wide web search provider selection and throttling policy.
    websearch_state_dir
        Optional private service directory for websearch rules.
    websearch_instance_id
        Optional expected websearch instance identity.
    """

    run_id: str = "default-run"
    slots: dict[str, int] = field(default_factory=dict)
    role_priorities: dict[str, int] = field(
        default_factory=lambda: dict(DEFAULT_ROLE_PRIORITIES)
    )
    pins: dict[str, PinConfig] = field(default_factory=dict)
    resource_backend: str | None = None
    resource_config: dict[str, Any] = field(default_factory=dict)
    agent_tokens: dict[str, str] = field(default_factory=dict)
    external_busy_cooldown_s: float = 30.0
    heartbeat_timeout_s: float = 300.0
    max_reserve_ttl_s: float = 3600.0
    monitor_interval_s: float = 2.0
    recovery_clean_scans: int = 2
    long_poll_max_s: float = 5.0
    shutdown_drain_s: float = 5.0
    socks_dir: str | None = None
    agent_socket_path: str | None = None
    admin_socket_path: str | None = None
    admin_token_sha256: str | None = field(default=None, repr=False)
    agent_container_socket_path: str = "/run/heming/agent.sock"
    host_binding: dict[str, Any] | None = None
    state_store: StateStoreConfig = field(default_factory=StateStoreConfig)
    websearch: WebPolicy = field(default_factory=WebPolicy)
    websearch_state_dir: str | None = field(default=None, repr=False)
    websearch_instance_id: str | None = field(default=None, repr=False)

    @classmethod
    def from_mapping(
        cls, raw: Mapping[str, Any], *, default_run_id: str = "default-run"
    ) -> ServeConfig:
        """Construct a validated ``ServeConfig`` from a parsed mapping.

        Parameters
        ----------
        raw
            Parsed YAML or JSON configuration mapping.
        default_run_id
            Fallback run identifier if not set in ``raw``.

        Returns
        -------
        ServeConfig
            Validated service configuration instance.
        """
        run_id = str(raw.get("run_id") or default_run_id)
        if "admin_token" in raw:
            raise ConfigError("Use a protected admin token file at initialization")
        admin_hash = raw.get("admin_token_sha256")
        if admin_hash is not None and (
            not isinstance(admin_hash, str)
            or not re.fullmatch("[a-f0-9]{64}", admin_hash)
        ):
            raise ConfigError("Invalid manager credential verifier")
        if {"backend", "dsn", "dsn_file", "database_url"}.intersection(raw):
            raise ConfigError(
                "Use the state_store section to configure manager storage"
            )

        role_priorities = dict(DEFAULT_ROLE_PRIORITIES)
        raw_priorities = raw.get("role_priorities")
        if raw_priorities is not None:
            if not isinstance(raw_priorities, Mapping):
                raise ConfigError("role_priorities must be a mapping of role -> int")
            for role_name, prio in raw_priorities.items():
                role_str = str(role_name)
                if not _ROLE_RE.fullmatch(role_str):
                    raise ConfigError(f"Invalid role name {role_str!r}")
                if isinstance(prio, bool) or not isinstance(prio, int):
                    raise ConfigError(
                        f"Priority for role {role_str!r} must be an integer"
                    )
                role_priorities[role_str] = prio

        pins: dict[str, PinConfig] = {}
        raw_pins = raw.get("pins", {})
        if raw_pins is not None:
            if not isinstance(raw_pins, Mapping):
                raise ConfigError(
                    "pins must be a mapping of resource_id -> {role, owner}"
                )
            for resource_id, pin_data in raw_pins.items():
                if not isinstance(pin_data, Mapping):
                    raise ConfigError(f"Pin for {resource_id!r} must be a mapping")
                role = (
                    str(pin_data["role"]) if pin_data.get("role") is not None else None
                )
                owner = (
                    str(pin_data["owner"])
                    if pin_data.get("owner") is not None
                    else None
                )
                pins[str(resource_id)] = PinConfig(role=role, owner=owner)

        slots: dict[str, int] = {}
        raw_slots = raw.get("slots", {})
        if raw_slots is not None:
            if not isinstance(raw_slots, Mapping):
                raise ConfigError("slots must be a mapping of slot_name -> capacity")
            for slot_name, cap in raw_slots.items():
                if isinstance(cap, bool) or not isinstance(cap, int):
                    raise ConfigError(f"Slot {slot_name!r} capacity must be an integer")
                if cap < 0:
                    raise ConfigError(
                        f"Slot {slot_name!r} capacity must be non-negative"
                    )
                slots[str(slot_name)] = cap

        agent_tokens: dict[str, str] = {}
        raw_tokens = raw.get("agent_tokens", {})
        if raw_tokens is not None:
            if not isinstance(raw_tokens, Mapping):
                raise ConfigError("agent_tokens must be a mapping of agent_id -> token")
            for agent_id, token in raw_tokens.items():
                token_str = str(token).strip()
                if not token_str:
                    raise ConfigError(f"Empty token for agent {agent_id!r}")
                agent_tokens[str(agent_id)] = token_str

        resource_backend_raw = raw.get("resource_backend")
        resource_backend = (
            str(resource_backend_raw) if resource_backend_raw is not None else None
        )
        raw_resource_cfg = raw.get("resource_config", {})
        if not isinstance(raw_resource_cfg, Mapping):
            raise ConfigError("resource_config must be a mapping")
        resource_config = dict(raw_resource_cfg)

        try:
            websearch = WebPolicy.parse(raw.get("websearch", {}))
        except ValueError as exc:
            raise ConfigError(str(exc)) from None
        directory = raw.get("websearch_state_dir")
        instance = raw.get("websearch_instance_id")
        if directory is not None and (
            not isinstance(directory, str)
            or not Path(directory).is_absolute()
            or ".." in Path(directory).parts
            or "\x00" in directory
        ):
            raise ConfigError("Expected an absolute private websearch directory")
        if instance is not None and (
            directory is None
            or not isinstance(instance, str)
            or not re.fullmatch("[0-9a-f]{32}", instance)
        ):
            raise ConfigError("Invalid websearch instance binding")

        return cls(
            run_id=run_id,
            websearch=websearch,
            websearch_state_dir=directory,
            websearch_instance_id=instance,
            state_store=StateStoreConfig.from_mapping(raw.get("state_store", {})),
            slots=slots,
            role_priorities=role_priorities,
            pins=pins,
            resource_backend=resource_backend,
            resource_config=resource_config,
            host_binding=dict(raw["host_binding"])
            if isinstance(raw.get("host_binding"), Mapping)
            else None,
            admin_token_sha256=admin_hash,
            agent_tokens=agent_tokens,
            external_busy_cooldown_s=parse_duration_s(
                raw.get("external_busy_cooldown_s", 30.0)
            ),
            heartbeat_timeout_s=parse_duration_s(raw.get("heartbeat_timeout_s", 300.0)),
            max_reserve_ttl_s=parse_duration_s(raw.get("max_reserve_ttl_s", 3600.0)),
            monitor_interval_s=parse_duration_s(raw.get("monitor_interval_s", 2.0)),
            recovery_clean_scans=max(1, int(raw.get("recovery_clean_scans", 2))),
            long_poll_max_s=parse_duration_s(raw.get("long_poll_max_s", 5.0)),
            shutdown_drain_s=parse_duration_s(raw.get("shutdown_drain_s", 5.0)),
            socks_dir=str(raw["socks_dir"]) if raw.get("socks_dir") else None,
            agent_socket_path=str(raw["agent_socket_path"])
            if raw.get("agent_socket_path")
            else None,
            admin_socket_path=str(raw["admin_socket_path"])
            if raw.get("admin_socket_path")
            else None,
            agent_container_socket_path=str(
                raw.get("agent_container_socket_path", "/run/heming/agent.sock")
            ),
        )


@dataclass(frozen=True)
class ClientConfig:
    """Resolved client connection and default policy settings for ``heming-run-mgr``.

    Attributes
    ----------
    socket
        Path to the target Unix domain socket (``agent.sock`` or ``admin.sock``).
    token
        Optional bearer token sent in ``Authorization: Bearer <token>``.
    agent_id
        Optional agent identifier documented in client config.
    run_id
        Independently provisioned scope for worker discovery.
    on_contention
        Default post-run contention policy for supervised execution.
    max_retries
        Default retry count for retry-capable contention policies.
    wait_idle_timeout_s
        Default idle wait timeout in seconds.
    contention_cooldown_s
        Default cooldown seconds sent on contention reporting.
    timeout_s
        Default HTTP RPC timeout in seconds.
    """

    socket: str | None = None
    token: str | None = None
    agent_id: str | None = None
    run_id: str | None = None
    on_contention: ContentionPolicy = "ignore"
    max_retries: int = 1
    wait_idle_timeout_s: float = 30.0
    contention_cooldown_s: float = 30.0
    timeout_s: float = 15.0

    @classmethod
    def resolve(
        cls,
        *,
        socket_opt: str | None = None,
        token_opt: str | None = None,
        config_path: Path | None = None,
        timeout_opt: float | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ClientConfig:
        """Resolve client settings from CLI flags, environment variables, and config file.

        Parameters
        ----------
        socket_opt
            Explicit ``--socket`` CLI option.
        token_opt
            Explicit ``--token`` CLI option.
        config_path
            Optional ``--config`` path (falls back to ``HEMING_MGR_CONFIG``).
        timeout_opt
            Optional ``--timeout`` CLI option.
        env
            Environment mapping (defaults to ``os.environ``).

        Returns
        -------
        ClientConfig
            Resolved client configuration.
        """
        environ = os.environ if env is None else env
        cfg_file = config_path
        if cfg_file is None and environ.get("HEMING_MGR_CONFIG"):
            cfg_file = Path(environ["HEMING_MGR_CONFIG"])

        raw: dict[str, Any] = load_config_file(cfg_file) if cfg_file is not None else {}

        socket_path = (
            socket_opt
            or environ.get("HEMING_MGR_SOCKET")
            or (str(raw["socket"]) if raw.get("socket") else None)
        )
        token = (
            token_opt
            or environ.get("HEMING_MGR_TOKEN")
            or (str(raw["token"]) if raw.get("token") else None)
        )
        agent_id = str(raw["agent_id"]) if raw.get("agent_id") else None

        raw_policy = str(raw.get("on_contention", "ignore"))
        if raw_policy not in (
            "ignore",
            "wait_idle",
            "wait_and_retry",
            "find_another",
        ):
            raise ConfigError(f"Invalid on_contention policy: {raw_policy!r}")
        policy: ContentionPolicy = raw_policy  # type: ignore[assignment]

        max_retries = int(raw.get("max_retries", 1))
        if max_retries < 0:
            raise ConfigError("max_retries must be non-negative")

        wait_idle_timeout_s = parse_duration_s(raw.get("wait_idle_timeout_s", 30.0))
        contention_cooldown_s = parse_duration_s(raw.get("contention_cooldown_s", 30.0))
        timeout_s = (
            float(timeout_opt)
            if timeout_opt is not None
            else parse_duration_s(raw.get("timeout_s", 15.0))
        )

        return cls(
            socket=socket_path,
            token=token,
            agent_id=agent_id,
            run_id=str(raw["run_id"]) if raw.get("run_id") else None,
            on_contention=policy,
            max_retries=max_retries,
            wait_idle_timeout_s=wait_idle_timeout_s,
            contention_cooldown_s=contention_cooldown_s,
            timeout_s=timeout_s,
        )
