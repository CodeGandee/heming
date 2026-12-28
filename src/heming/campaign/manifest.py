"""Typed per-run campaign manifest and deterministic short Unix socket builder."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import urlsplit

from heming._run_manifest import update_manifest
from heming.mgr import __version__
from heming.mgr.admin_auth import admin_token, provision_admin, verifier
from heming.mgr.config import (
    ContentionPolicy,
    ServeConfig,
    StateStoreConfig,
    load_config_file,
)

SocketScope = Literal["agent", "admin"]
SocketLogicalName = str
ServiceName = str
ModelTransportMode = Literal["direct_ip", "cloud_api", "ssh_tunnel"]

UNIX_PATH_MAX_BYTES = 107
DEFAULT_MAX_SOCKET_BYTES = 65
ADMIN_DIR_MODE = 0o700
ADMIN_SOCKET_MODE = 0o600
AGENT_DIR_MODE = 0o750
AGENT_SOCKET_MODE = 0o660
MANIFEST_MODE = 0o640
SECRET_FILE_MODE = 0o600
SOCKS_ROOT_MODE = 0o755

_ACCEPT_YES_RE = re.compile(
    r"^\s*Accept\s*=\s*(?:yes|true|1|on)\b", re.IGNORECASE | re.MULTILINE
)
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_CORE_SOCKET_ROLES: dict[str, tuple[str, str, SocketScope, int, int]] = {
    "resource_agent": ("agent", "agent", "agent", AGENT_SOCKET_MODE, AGENT_DIR_MODE),
    "resource_admin": ("admin", "admin", "admin", ADMIN_SOCKET_MODE, ADMIN_DIR_MODE),
}
_VALID_CONTENTION_POLICIES: frozenset[str] = frozenset(
    {"ignore", "wait_idle", "wait_and_retry", "find_another"}
)
_VALID_TRANSPORT_MODES: frozenset[str] = frozenset(
    {"direct_ip", "cloud_api", "ssh_tunnel"}
)


class ManifestError(ValueError):
    """Raised when campaign manifest inputs, sockets, transport, or mounts are invalid."""


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 ``Z`` format."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def socket_hash(run_id: str, role: str) -> str:
    """Compute the deterministic 16-hex-character socket hash for ``(run_id, role)``."""
    return hashlib.sha256(f"{run_id}:{role}".encode()).hexdigest()[:16]


def default_socks_root() -> Path:
    """Return the default ``<system-tmp>/socks`` root directory."""
    env_override = os.environ.get("HEMING_MGR_SOCKS_DIR")
    if env_override:
        return Path(env_override)
    return Path(tempfile.gettempdir()) / "socks"


def _atomic_write_text(path: Path, content: str, *, mode: int) -> Path:
    """Write ``content`` to ``path`` atomically with exact permissions."""
    resolved = path.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{resolved.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    tmp_path = resolved.parent / tmp_name
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, resolved)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return resolved


def _ensure_secure_dir(
    directory: Path, mode: int, *, require_owner: bool = True
) -> None:
    """Create and harden a socket directory without following symlinks."""
    directory.parent.mkdir(parents=True, exist_ok=True)
    if directory.exists() or directory.is_symlink():
        st = os.lstat(directory)
        if stat.S_ISLNK(st.st_mode):
            raise ManifestError(
                f"Refusing to use symlink socket directory: {directory}"
            )
        if not stat.S_ISDIR(st.st_mode):
            raise ManifestError(
                f"Socket directory path is not a directory: {directory}"
            )
    else:
        os.makedirs(directory, mode=mode, exist_ok=True)
        st = os.lstat(directory)
    if require_owner and st.st_uid != os.geteuid():
        raise ManifestError(
            f"Socket directory {directory} is owned by uid {st.st_uid}, "
            f"expected {os.geteuid()}"
        )
    os.chmod(directory, mode)


def _validate_http_url(url: str, *, field_name: str) -> str:
    """Validate that ``url`` is an ``http`` or ``https`` URL without embedded credentials."""
    cleaned = url.strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ManifestError(
            f"{field_name} must be a valid http:// or https:// URL, got {url!r}"
        )
    if parsed.username or parsed.password:
        raise ManifestError(
            f"{field_name} must not embed credentials in the URL: {parsed.netloc!r}"
        )
    return cleaned


def _yaml_quote(value: str) -> str:
    """Serialize a string as a safe JSON-compatible YAML scalar."""
    return json.dumps(value)


def _render_simple_yaml(data: Mapping[str, Any], indent: int = 0) -> str:
    """Render a mapping into clean YAML compatible with ``heming-run-mgr``'s stdlib parser."""
    lines: list[str] = []
    prefix = " " * indent
    for key, value in data.items():
        if value is None:
            lines.append(f"{prefix}{key}: null")
        elif isinstance(value, bool):
            lines.append(f"{prefix}{key}: {'true' if value else 'false'}")
        elif isinstance(value, (int, float)):
            lines.append(f"{prefix}{key}: {value}")
        elif isinstance(value, str):
            lines.append(f"{prefix}{key}: {_yaml_quote(value)}")
        elif isinstance(value, (list, tuple)):
            if not value:
                lines.append(f"{prefix}{key}: []")
            else:
                lines.append(f"{prefix}{key}:")
                for item in value:
                    if isinstance(item, str):
                        lines.append(f"{prefix}  - {_yaml_quote(item)}")
                    elif isinstance(item, bool):
                        lines.append(f"{prefix}  - {'true' if item else 'false'}")
                    else:
                        lines.append(f"{prefix}  - {item}")
        elif isinstance(value, Mapping):
            if not value:
                lines.append(f"{prefix}{key}: {{}}")
            else:
                lines.append(f"{prefix}{key}:")
                lines.append(_render_simple_yaml(value, indent=indent + 2).rstrip("\n"))
        else:
            raise ManifestError(
                f"Unsupported value type {type(value).__name__} for YAML key {key!r}"
            )
    return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class ModelTransportConfig:
    """Validated model endpoint transport record.

    Enforces that SSH-backed model endpoints use persistent port-forwarding
    tunnels rather than per-connection ``Accept=yes`` socket launchers.
    """

    mode: ModelTransportMode
    endpoint_url: str
    model: str
    ssh_persistent: bool | None = None
    systemd_socket_accept: bool = False
    systemd_unit_text: str | None = None
    ssh_command: tuple[str, ...] = ()
    server_alive_interval_s: int | None = 30
    max_concurrent_requests: int = 8

    def __post_init__(self) -> None:
        validate_model_transport(self)

    def to_dict(self) -> dict[str, Any]:
        """Serialize model transport metadata for ``run-manifest.json``."""
        return {
            "mode": self.mode,
            "endpoint_url": self.endpoint_url,
            "model": self.model,
            "ssh_persistent": self.ssh_persistent,
            "systemd_socket_accept": self.systemd_socket_accept,
            "ssh_command": list(self.ssh_command),
            "server_alive_interval_s": self.server_alive_interval_s,
            "max_concurrent_requests": self.max_concurrent_requests,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ModelTransportConfig:
        """Deserialize and validate a :class:`ModelTransportConfig` from a mapping."""
        raw_mode = str(data.get("mode", ""))
        if raw_mode not in _VALID_TRANSPORT_MODES:
            raise ManifestError(f"Unsupported model transport mode: {raw_mode!r}")
        raw_cmd = data.get("ssh_command", ())
        if not isinstance(raw_cmd, (list, tuple)) or not all(
            isinstance(item, str) for item in raw_cmd
        ):
            raise ManifestError("ssh_command must be a sequence of strings")
        raw_alive = data.get("server_alive_interval_s", 30)
        alive_s = int(raw_alive) if raw_alive is not None else None
        raw_persistent = data.get("ssh_persistent")
        if raw_persistent is not None and not isinstance(raw_persistent, bool):
            raise ManifestError("ssh_persistent must be a boolean or null")
        raw_accept = data.get("systemd_socket_accept", False)
        if not isinstance(raw_accept, bool):
            raise ManifestError("systemd_socket_accept must be a boolean")
        return cls(
            mode=cast(ModelTransportMode, raw_mode),
            endpoint_url=str(data.get("endpoint_url", "")),
            model=str(data.get("model", "")),
            ssh_persistent=raw_persistent,
            systemd_socket_accept=raw_accept,
            systemd_unit_text=(
                str(data["systemd_unit_text"])
                if data.get("systemd_unit_text") is not None
                else None
            ),
            ssh_command=tuple(raw_cmd),
            server_alive_interval_s=alive_s,
            max_concurrent_requests=int(data.get("max_concurrent_requests", 8)),
        )


def validate_model_transport(config: ModelTransportConfig) -> None:
    """Validate model endpoint transport rules and reject per-connection SSH launchers."""
    if config.mode not in _VALID_TRANSPORT_MODES:
        raise ManifestError(f"Unsupported model transport mode: {config.mode!r}")
    _validate_http_url(config.endpoint_url, field_name="model_transport.endpoint_url")
    if not config.model or not config.model.strip():
        raise ManifestError("model_transport.model must be a non-empty string")
    if (
        isinstance(config.max_concurrent_requests, bool)
        or config.max_concurrent_requests < 1
    ):
        raise ManifestError("model_transport.max_concurrent_requests must be >= 1")
    if config.server_alive_interval_s is not None and (
        isinstance(config.server_alive_interval_s, bool)
        or config.server_alive_interval_s <= 0
    ):
        raise ManifestError("model_transport.server_alive_interval_s must be positive")

    if config.mode == "ssh_tunnel":
        if config.systemd_socket_accept:
            raise ManifestError(
                "Per-connection systemd socket activation (Accept=yes) is forbidden "
                "for ssh_tunnel model transport; configure a persistent SSH "
                "port-forwarding tunnel instead"
            )
        if config.systemd_unit_text:
            active_lines = "\n".join(
                line
                for line in config.systemd_unit_text.splitlines()
                if not line.lstrip().startswith(("#", ";"))
            )
            if _ACCEPT_YES_RE.search(active_lines):
                raise ManifestError(
                    "Systemd unit enables Accept=yes per-connection SSH activation, "
                    "which is forbidden for ssh_tunnel model transport"
                )
        if config.ssh_persistent is not True:
            raise ManifestError(
                "ssh_tunnel model transport requires ssh_persistent=True "
                "(supervised persistent ssh -N -L/-R port forwarding)"
            )
        if config.ssh_command:
            tokens = set(config.ssh_command)
            has_no_cmd = "-N" in tokens or any(
                tok.startswith("-") and not tok.startswith("--") and "N" in tok[1:]
                for tok in config.ssh_command
            )
            has_forward = any(
                tok in {"-L", "-R"}
                or tok.startswith(("-L", "-R"))
                or (
                    tok.startswith("-")
                    and not tok.startswith("--")
                    and ("L" in tok[1:] or "R" in tok[1:])
                )
                for tok in config.ssh_command
            )
            if not (has_no_cmd and has_forward):
                raise ManifestError(
                    "ssh_tunnel ssh_command must use persistent port forwarding "
                    "(-N with -L or -R)"
                )


@dataclass(frozen=True)
class ExternalEndpoints:
    """External campaign service endpoints recorded in ``run-manifest.json``."""

    model_transport: ModelTransportConfig
    git_url: str | None = None
    mail_jmap_url: str | None = None
    chat_url: str | None = None
    database_host: str | None = None
    extra_urls: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for field_name, value in (
            ("git_url", self.git_url),
            ("mail_jmap_url", self.mail_jmap_url),
            ("chat_url", self.chat_url),
        ):
            if value is not None:
                _validate_http_url(value, field_name=field_name)
        for name, value in self.extra_urls.items():
            _validate_http_url(value, field_name=f"extra_urls.{name}")
        if self.database_host is not None and "@" in self.database_host:
            raise ManifestError(
                "database_host must not embed credentials; record host:port only"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize external endpoints to a JSON-compatible dictionary."""
        return {
            "model_transport": self.model_transport.to_dict(),
            "git_url": self.git_url,
            "mail_jmap_url": self.mail_jmap_url,
            "chat_url": self.chat_url,
            "database_host": self.database_host,
            **({"extra_urls": dict(self.extra_urls)} if self.extra_urls else {}),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExternalEndpoints:
        """Deserialize :class:`ExternalEndpoints` from a manifest dictionary."""
        if "search_mcp_url" in data:
            raise ManifestError(
                "Configure websearch in the private run manager settings"
            )
        raw_transport = data.get("model_transport")
        if not isinstance(raw_transport, Mapping):
            raise ManifestError("endpoints.model_transport must be a mapping")
        raw_extra = data.get("extra_urls", {})
        if not isinstance(raw_extra, Mapping):
            raise ManifestError("endpoints.extra_urls must be a mapping")
        return cls(
            model_transport=ModelTransportConfig.from_dict(raw_transport),
            git_url=cast(str | None, data.get("git_url")),
            mail_jmap_url=cast(str | None, data.get("mail_jmap_url")),
            chat_url=cast(str | None, data.get("chat_url")),
            database_host=cast(str | None, data.get("database_host")),
            extra_urls={str(k): str(v) for k, v in raw_extra.items()},
        )


@dataclass(frozen=True)
class SocketBinding:
    """Single logical Unix domain socket binding recorded in ``run-manifest.json``."""

    logical_name: SocketLogicalName
    host_path: Path
    container_path: str | None
    scope: SocketScope
    mode: str
    dir_mode: int

    @property
    def mode_int(self) -> int:
        """Return ``mode`` parsed as an integer octal permission bitmask."""
        return int(self.mode, 8)

    @property
    def dir_mode_str(self) -> str:
        """Return ``dir_mode`` formatted as a 4-digit octal string."""
        return f"{self.dir_mode:04o}"

    @property
    def path_bytes(self) -> int:
        """Return the UTF-8 byte length of ``host_path``."""
        return len(os.fsencode(str(self.host_path)))

    def to_dict(self) -> dict[str, Any]:
        """Serialize this socket binding for ``run-manifest.json``."""
        return {
            "host_path": str(self.host_path),
            "container_path": self.container_path,
            "scope": self.scope,
            "mode": self.mode,
            "dir_mode": self.dir_mode_str,
        }

    @classmethod
    def from_dict(
        cls, logical_name: SocketLogicalName, data: Mapping[str, Any]
    ) -> SocketBinding:
        """Deserialize a :class:`SocketBinding` from ``run-manifest.json``."""
        raw_path = data.get("host_path")
        if not isinstance(raw_path, str) or not raw_path:
            raise ManifestError(f"Socket {logical_name!r} is missing host_path")
        raw_scope = str(data.get("scope", "admin"))
        if raw_scope == "host_admin":
            raw_scope = "admin"
        if raw_scope not in {"agent", "admin"}:
            raise ManifestError(
                f"Invalid scope {raw_scope!r} for socket {logical_name!r}"
            )
        scope = cast(SocketScope, raw_scope)
        default_mode = (
            f"{AGENT_SOCKET_MODE:04o}"
            if scope == "agent"
            else f"{ADMIN_SOCKET_MODE:04o}"
        )
        default_dir_mode = AGENT_DIR_MODE if scope == "agent" else ADMIN_DIR_MODE
        raw_mode = str(data.get("mode") or default_mode)
        raw_dir_mode = data.get("dir_mode")
        if raw_dir_mode is None:
            dir_mode = default_dir_mode
        elif isinstance(raw_dir_mode, int):
            dir_mode = raw_dir_mode
        else:
            dir_mode = int(str(raw_dir_mode), 8)
        container_path = data.get("container_path")
        if container_path is not None and not isinstance(container_path, str):
            raise ManifestError(f"Invalid container_path for socket {logical_name!r}")
        return cls(
            logical_name=logical_name,
            host_path=Path(raw_path),
            container_path=container_path,
            scope=scope,
            mode=raw_mode,
            dir_mode=dir_mode,
        )


@dataclass(frozen=True)
class AgentConfigSpec:
    """Non-secret manifest metadata for one agent's ``heming-run-mgr.yaml`` config."""

    agent_id: str
    config_path: Path
    container_config_path: str
    socket: str
    on_contention: ContentionPolicy
    max_retries: int
    wait_idle_timeout_s: float
    contention_cooldown_s: float
    token_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize non-secret agent config metadata for ``run-manifest.json``."""
        return {
            "agent_id": self.agent_id,
            "config_path": str(self.config_path),
            "container_config_path": self.container_config_path,
            "socket": self.socket,
            "on_contention": self.on_contention,
            "max_retries": self.max_retries,
            "wait_idle_timeout_s": self.wait_idle_timeout_s,
            "contention_cooldown_s": self.contention_cooldown_s,
            "token_sha256": self.token_sha256,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AgentConfigSpec:
        """Deserialize an :class:`AgentConfigSpec` from ``run-manifest.json``."""
        policy = str(data.get("on_contention", "ignore"))
        if policy not in _VALID_CONTENTION_POLICIES:
            raise ManifestError(f"Invalid on_contention policy: {policy!r}")
        return cls(
            agent_id=str(data["agent_id"]),
            config_path=Path(str(data["config_path"])),
            container_config_path=str(
                data.get("container_config_path", data["config_path"])
            ),
            socket=str(data["socket"]),
            on_contention=cast(ContentionPolicy, policy),
            max_retries=int(data.get("max_retries", 1)),
            wait_idle_timeout_s=float(data.get("wait_idle_timeout_s", 30.0)),
            contention_cooldown_s=float(data.get("contention_cooldown_s", 30.0)),
            token_sha256=str(data["token_sha256"]),
        )


@dataclass(frozen=True)
class ServiceProcessSpec:
    """Process launch and health-check specification for one per-run service."""

    name: ServiceName
    argv: tuple[str, ...]
    socket_key: SocketLogicalName
    health_path: str = "/v1/health"
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    log_path: str = ""
    required: bool = True
    version: str = __version__
    generation: int = 1

    def to_dict(self) -> dict[str, Any]:
        """Serialize this service process specification for ``run-manifest.json``."""
        return {
            "name": self.name,
            "version": self.version,
            "generation": self.generation,
            "argv": list(self.argv),
            "socket_key": self.socket_key,
            "health_path": self.health_path,
            "env": dict(self.env),
            "cwd": self.cwd,
            "log_path": self.log_path,
            "required": self.required,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ServiceProcessSpec:
        """Deserialize a :class:`ServiceProcessSpec` from ``run-manifest.json``."""
        raw_name = str(data.get("name", ""))
        if not raw_name or not _SAFE_ID_RE.fullmatch(raw_name):
            raise ManifestError(f"Unsupported service name: {raw_name!r}")
        raw_socket_key = str(data.get("socket_key", ""))
        if not raw_socket_key or not _SAFE_ID_RE.fullmatch(raw_socket_key):
            raise ManifestError(f"Unsupported socket_key: {raw_socket_key!r}")
        raw_argv = data.get("argv")
        if (
            not isinstance(raw_argv, (list, tuple))
            or not raw_argv
            or not all(isinstance(item, str) for item in raw_argv)
        ):
            raise ManifestError(
                f"Service {raw_name!r} argv must be a non-empty string list"
            )
        generation = data.get("generation", 1)
        if type(generation) is not int or generation < 1:
            raise ManifestError("Service generation must be a positive integer")
        if raw_name == "manager" and raw_socket_key != "resource_admin":
            raise ManifestError("Manager service must target resource_admin socket")
        raw_env = data.get("env", {})
        if not isinstance(raw_env, Mapping):
            raise ManifestError(f"Service {raw_name!r} env must be a mapping")
        return cls(
            name=raw_name,
            version=str(data.get("version", __version__)),
            generation=generation,
            argv=tuple(raw_argv),
            socket_key=raw_socket_key,
            health_path=str(data.get("health_path", "/v1/health")),
            env={str(k): str(v) for k, v in raw_env.items()},
            cwd=cast(str | None, data.get("cwd")),
            log_path=str(data.get("log_path", "")),
            required=bool(data.get("required", True)),
        )


@dataclass(frozen=True)
class PinSpec:
    """Static pin restricting a managed resource to a role and/or specific holder."""

    role: str | None = None
    owner: str | None = None

    def to_dict(self) -> dict[str, str | None]:
        """Serialize pin settings for ``heming-run-mgr-serve.yaml``."""
        return {"role": self.role, "owner": self.owner}


@dataclass(frozen=True)
class SupportReceiptRef:
    """Immutable reference to a versioned, non-secret host support receipt."""

    path: Path
    sha256: str
    schema_version: int = 1

    def __post_init__(self) -> None:
        if (
            type(self.schema_version) is not int
            or self.schema_version != 1
            or not self.path.is_absolute()
            or ".." in self.path.parts
            or not re.fullmatch(r"[a-f0-9]{64}", self.sha256)
        ):
            raise ManifestError("Invalid support receipt reference")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the supported reference fields only."""
        return {
            "path": str(self.path),
            "sha256": self.sha256,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, data: object) -> SupportReceiptRef:
        """Reject unknown fields, including accidentally embedded credentials."""
        if not isinstance(data, dict) or set(data) != {
            "path",
            "sha256",
            "schema_version",
        }:
            raise ManifestError("Invalid support receipt fields")
        if not isinstance(data["path"], str) or not isinstance(data["sha256"], str):
            raise ManifestError("Invalid support receipt values")
        return cls(Path(data["path"]), data["sha256"], data["schema_version"])

    def read(self, run_id: str) -> dict[str, Any]:
        """Read the receipt and verify the exact digest, schema and run identity."""
        raw = self.path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != self.sha256:
            raise ManifestError("Support receipt digest mismatch")
        data = json.loads(raw)
        if (
            not isinstance(data, dict)
            or data.get("run_id") != run_id
            or type(data.get("schema_version")) is not int
            or data["schema_version"] != self.schema_version
        ):
            raise ManifestError("Foreign or incompatible support receipt")
        return data


@dataclass(frozen=True)
class RunConfig:
    """Validated input model used to generate both preflight and production manifests."""

    run_id: str
    run_dir: Path
    endpoints: ExternalEndpoints
    slots: Mapping[str, int] = field(default_factory=dict)
    role_priorities: Mapping[str, int] = field(default_factory=dict)
    pins: Mapping[str, PinSpec] = field(default_factory=dict)
    resource_backend: str | None = None
    resource_config: Mapping[str, Any] = field(default_factory=dict)
    agent_ids: tuple[str, ...] = ()
    agent_tokens: Mapping[str, str] = field(default_factory=dict)
    agent_on_contention: ContentionPolicy = "ignore"
    agent_max_retries: int = 1
    agent_wait_idle_timeout_s: float = 30.0
    agent_contention_cooldown_s: float = 30.0
    agent_config_dir: Path | None = None
    agent_container_socket_path: str = "/run/heming/agent.sock"
    socks_root: Path | None = None
    uid: int | None = None
    extra_services: tuple[ServiceProcessSpec, ...] = ()
    python_executable: str | None = None
    max_socket_path_bytes: int | None = None
    state_store: StateStoreConfig = field(default_factory=StateStoreConfig, repr=False)

    def __post_init__(self) -> None:
        if not self.run_id or not self.run_id.strip():
            raise ManifestError("run_id must be a non-empty string")
        if "\x00" in self.run_id or "\n" in self.run_id:
            raise ManifestError("run_id contains invalid control characters")
        if not isinstance(self.state_store, StateStoreConfig):
            raise ManifestError("Expected a typed manager state_store")
        if self.state_store.backend == "postgresql":
            self.state_store.read_dsn()
            dsn_file = self.state_store.dsn_file
            if dsn_file is None or any(
                dsn_file.is_relative_to(self.run_dir.resolve() / name)
                for name in (
                    "support",
                    "worker-control",
                    "worker-runtime",
                    "houmao-registry",
                    "agent-configs",
                    "bundles",
                    "jobs",
                    "logs",
                    "manager-state",
                    "run-manifest.json",
                    "heming-run-mgr-serve.yaml",
                    "resource-events.jsonl",
                )
            ):
                raise ManifestError(
                    "Keep the manager credential in a private host location"
                )
        for slot_name, cap in self.slots.items():
            if not slot_name.strip() or isinstance(cap, bool) or cap < 0:
                raise ManifestError(
                    f"Invalid slot {slot_name!r}={cap!r}; expected non-empty name and non-negative capacity"
                )
        if self.agent_on_contention not in _VALID_CONTENTION_POLICIES:
            raise ManifestError(
                f"Unsupported agent_on_contention: {self.agent_on_contention!r}"
            )
        if self.agent_max_retries < 0:
            raise ManifestError("agent_max_retries must be non-negative")
        if self.agent_wait_idle_timeout_s < 0 or self.agent_contention_cooldown_s < 0:
            raise ManifestError("agent contention timeouts must be non-negative")
        if len(set(self.agent_ids)) != len(self.agent_ids):
            raise ManifestError("agent_ids must be unique")
        for agent_id in self.agent_ids:
            if not _SAFE_ID_RE.fullmatch(agent_id):
                raise ManifestError(f"Invalid agent_id: {agent_id!r}")
        for agent_id, token in self.agent_tokens.items():
            if agent_id not in self.agent_ids:
                raise ManifestError(
                    f"agent_tokens contains unknown agent_id {agent_id!r}"
                )
            if not token.strip():
                raise ManifestError(f"Empty bearer token for agent {agent_id!r}")
        if self.max_socket_path_bytes is not None and not (
            1 <= self.max_socket_path_bytes <= UNIX_PATH_MAX_BYTES
        ):
            raise ManifestError(
                f"max_socket_path_bytes must be between 1 and {UNIX_PATH_MAX_BYTES}"
            )


@dataclass(frozen=True)
class RunManifest:
    """Materialized per-run campaign manifest persisted at ``<run-dir>/run-manifest.json``."""

    schema_version: int
    run_id: str
    run_dir: Path
    socks_root: Path
    created_at: str
    mgr_config_path: Path
    sockets: dict[SocketLogicalName, SocketBinding]
    agents: dict[str, AgentConfigSpec]
    endpoints: ExternalEndpoints
    services: tuple[ServiceProcessSpec, ...]
    slots: dict[str, int]
    pins: dict[str, PinSpec] = field(default_factory=dict)
    resource_backend: str | None = None
    support: SupportReceiptRef | None = None

    def __post_init__(self) -> None:
        if self.support is not None:
            self._check_support_path(self.support)

    def _check_support_path(self, ref: SupportReceiptRef) -> None:
        if ref.path.resolve() != ref.path or not ref.path.is_relative_to(
            self.run_dir / "support" / "receipts"
        ):
            raise ManifestError(
                "Support receipt must be in this run's support/receipts directory"
            )

    def publish_support(self, ref: SupportReceiptRef) -> None:
        """Publish only the verified support reference, preserving concurrent service state."""
        self._check_support_path(ref)
        ref.read(self.run_id)
        with update_manifest(self.manifest_path, self.run_id) as data:
            if data.get("run_dir") != str(self.run_dir):
                raise ManifestError("Support requires this run's initialized manifest")
            expected = self.support.to_dict() if self.support else None
            if data.get("support") not in (expected, ref.to_dict()):
                raise ManifestError("Support reference changed during publication")
            data["support"] = ref.to_dict()

    @property
    def manifest_path(self) -> Path:
        """Return ``<run_dir>/run-manifest.json``."""
        return self.run_dir / "run-manifest.json"

    def socket_path(self, logical_name: SocketLogicalName) -> Path:
        """Return the host Unix socket path for ``logical_name``."""
        return self.sockets[logical_name].host_path

    def manager_config(self) -> ServeConfig:
        """Read and validate this run's private host configuration."""
        path = self.mgr_config_path
        try:
            info = path.stat()
            if (
                path != self.run_dir / "heming-run-mgr-serve.yaml"
                or path.resolve() != path
                or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or info.st_nlink != 1
            ):
                raise ManifestError("Invalid manager file")
            raw = load_config_file(path)
            cfg = ServeConfig.from_mapping(raw)
            if cfg.admin_token_sha256 != verifier(admin_token(self.run_dir)):
                raise ManifestError("Administrator credential changed")
        except (ValueError, OSError, RuntimeError):
            raise ManifestError("Invalid private manager configuration") from None
        if cfg.run_id != self.run_id:
            raise ManifestError("Manager configuration belongs to a different run")
        return cfg

    def check_manager_isolation(
        self, sources: Sequence[Path], *, planned_store: StateStoreConfig | None = None
    ) -> None:
        """Reject host paths that could expose private manager files."""
        store = planned_store or self.manager_config().state_store
        directory = self.run_dir / "manager-state"
        protected = {
            directory,
            self.mgr_config_path,
            self.run_dir / "support/private",
        }
        if store.dsn_file is not None:
            protected.add(store.dsn_file)
        if directory.resolve() != directory or (
            directory.is_dir()
            and any(
                p.is_symlink() or p.lstat().st_nlink != 1
                for p in directory.glob("manager.sqlite3*")
            )
        ):
            raise ManifestError("Redirected private manager state")
        for source in sources:
            if source.resolve() != source or any(
                source.is_relative_to(private) or private.is_relative_to(source)
                for private in protected
            ):
                raise ManifestError(
                    "Redirected input or exposure of private manager configuration or state"
                )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete run manifest to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "run_dir": str(self.run_dir),
            "socks_root": str(self.socks_root),
            "created_at": self.created_at,
            "mgr_config_path": str(self.mgr_config_path),
            "sockets": {
                name: binding.to_dict() for name, binding in self.sockets.items()
            },
            "agents": {
                agent_id: spec.to_dict() for agent_id, spec in self.agents.items()
            },
            "endpoints": self.endpoints.to_dict(),
            "services": [service.to_dict() for service in self.services],
            "slots": dict(self.slots),
            "pins": {u: p.to_dict() for u, p in self.pins.items()},
            "resource_backend": self.resource_backend,
            **({"support": self.support.to_dict()} if self.support else {}),
        }

    def write(self, path: Path | None = None) -> Path:
        """Atomically persist this manifest to ``<run_dir>/run-manifest.json``."""
        target = (path or self.manifest_path).resolve()
        with update_manifest(target, self.run_id) as existing:
            payload = self.to_dict()
            if "support" in existing:
                payload.pop("support", None)
            sockets = existing.setdefault("sockets", {})
            for name, binding in payload.pop("sockets").items():
                sockets.setdefault(name, {}).update(binding)
            existing.update(payload)
        return target

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RunManifest:
        """Deserialize and validate a :class:`RunManifest` from JSON data."""
        raw_sockets = data.get("sockets")
        if not isinstance(raw_sockets, Mapping):
            raise ManifestError("run-manifest.json is missing 'sockets' mapping")
        for required_sock in _CORE_SOCKET_ROLES:
            if required_sock not in raw_sockets:
                raise ManifestError(
                    f"run-manifest.json is missing required socket {required_sock!r}"
                )
        sockets: dict[SocketLogicalName, SocketBinding] = {}
        for logical_name, raw_binding in raw_sockets.items():
            if not isinstance(raw_binding, Mapping):
                raise ManifestError(f"Invalid socket entry for {logical_name!r}")
            sockets[str(logical_name)] = SocketBinding.from_dict(
                str(logical_name), raw_binding
            )

        raw_agents = data.get("agents", {})
        if not isinstance(raw_agents, Mapping):
            raise ManifestError("run-manifest.json 'agents' must be a mapping")
        agents = {
            str(agent_id): AgentConfigSpec.from_dict(spec_data)
            for agent_id, spec_data in raw_agents.items()
            if isinstance(spec_data, Mapping)
        }
        if len(agents) != len(raw_agents):
            raise ManifestError("Every agent entry in run-manifest.json must be a mapping")

        raw_endpoints = data.get("endpoints")
        if not isinstance(raw_endpoints, Mapping):
            raise ManifestError("run-manifest.json is missing 'endpoints' mapping")
        endpoints = ExternalEndpoints.from_dict(raw_endpoints)

        raw_services = data.get("services", ())
        if not isinstance(raw_services, (list, tuple)):
            raise ManifestError("run-manifest.json 'services' must be a sequence")
        services = tuple(
            ServiceProcessSpec.from_dict(item)
            for item in raw_services
            if isinstance(item, Mapping)
        )
        if len(services) != len(raw_services):
            raise ManifestError(
                "Every service entry in run-manifest.json must be a mapping"
            )

        raw_slots = data.get("slots", {})
        if not isinstance(raw_slots, Mapping) or any(
            type(v) is not int or v < 0 for v in raw_slots.values()
        ):
            raise ManifestError("invalid manifest slots")
        try:
            pins = {k: PinSpec(**pin) for k, pin in data.get("pins", {}).items()}
        except (AttributeError, TypeError) as exc:
            raise ManifestError("invalid manifest pins") from exc
        return cls(
            schema_version=int(data.get("schema_version", 1)),
            run_id=str(data["run_id"]),
            run_dir=Path(str(data["run_dir"])),
            socks_root=Path(str(data["socks_root"])),
            created_at=str(data.get("created_at", "")),
            mgr_config_path=Path(str(data["mgr_config_path"])),
            sockets=sockets,
            agents=agents,
            endpoints=endpoints,
            services=services,
            slots={str(k): int(v) for k, v in raw_slots.items()},
            pins=pins,
            resource_backend=cast(str | None, data.get("resource_backend")),
            support=SupportReceiptRef.from_dict(data["support"])
            if "support" in data
            else None,
        )


def _resolve_sockets(
    config: RunConfig,
) -> tuple[Path, dict[SocketLogicalName, SocketBinding]]:
    """Resolve and length-check deterministic per-run Unix socket paths."""
    root = (config.socks_root or default_socks_root()).resolve()
    effective_uid = os.geteuid() if config.uid is None else config.uid
    max_bytes = (
        config.max_socket_path_bytes
        if config.max_socket_path_bytes is not None
        else (
            DEFAULT_MAX_SOCKET_BYTES
            if config.socks_root is None
            else UNIX_PATH_MAX_BYTES
        )
    )

    sockets: dict[SocketLogicalName, SocketBinding] = {}
    for logical_name, (
        hash_role,
        suffix,
        scope,
        sock_mode,
        dir_mode,
    ) in _CORE_SOCKET_ROLES.items():
        subdir = f"agt-{effective_uid}" if scope == "agent" else f"adm-{effective_uid}"
        digest = socket_hash(config.run_id, hash_role)
        host_path = root / subdir / f"{digest}-{suffix}.sock"
        path_bytes = len(os.fsencode(str(host_path)))
        if path_bytes > UNIX_PATH_MAX_BYTES:
            raise ManifestError(
                f"Resolved socket path for {logical_name!r} is {path_bytes} bytes, "
                f"exceeding Linux AF_UNIX limit ({UNIX_PATH_MAX_BYTES}): {host_path}"
            )
        if path_bytes >= max_bytes and max_bytes < UNIX_PATH_MAX_BYTES:
            raise ManifestError(
                f"Resolved socket path for {logical_name!r} is {path_bytes} bytes, "
                f"not strictly below {max_bytes}-byte budget: {host_path}"
            )
        container_path: str | None = (
            config.agent_container_socket_path
            if logical_name == "resource_agent"
            else None
        )
        sockets[logical_name] = SocketBinding(
            logical_name=logical_name,
            host_path=host_path,
            container_path=container_path,
            scope=scope,
            mode=f"{sock_mode:04o}",
            dir_mode=dir_mode,
        )
    return root, sockets


def prepare_manifest_socket_dirs(manifest: RunManifest) -> None:
    """Create and enforce least-privilege permissions on all manifest socket directories."""
    manifest.socks_root.mkdir(parents=True, exist_ok=True)
    root_st = os.lstat(manifest.socks_root)
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise ManifestError(f"Invalid socks root directory: {manifest.socks_root}")
    if root_st.st_uid == os.geteuid():
        os.chmod(manifest.socks_root, SOCKS_ROOT_MODE)

    seen: set[Path] = set()
    for binding in manifest.sockets.values():
        parent = binding.host_path.parent
        if parent in seen:
            continue
        seen.add(parent)
        _ensure_secure_dir(parent, binding.dir_mode)


def resolve_heming_mgr_command(py: str | None = None) -> tuple[str, ...]:
    """Select the installed run service command without a source fallback."""
    sibling = Path(py or sys.executable).with_name("heming-run-mgr")
    return (str(sibling) if sibling.is_file() else "heming-run-mgr",)


def _build_services(
    config: RunConfig,
    run_dir: Path,
    mgr_config_path: Path,
) -> tuple[ServiceProcessSpec, ...]:
    """Build ordered per-run service launch specifications."""
    py = config.python_executable or sys.executable
    logs_dir = run_dir / "logs"

    mgr_argv = (
        *resolve_heming_mgr_command(py),
        "service",
        "serve",
        "--run-dir",
        str(run_dir),
        "--config",
        str(mgr_config_path),
    )
    manager_spec = ServiceProcessSpec(
        name="manager",
        argv=mgr_argv,
        socket_key="resource_admin",
        health_path="/v1/health",
        log_path=str(logs_dir / "manager.log"),
        required=True,
    )
    return (manager_spec, *config.extra_services)


def build_run_manifest(
    config: RunConfig,
    *,
    write_files: bool = True,
    container_workers: bool = False,
) -> RunManifest:
    """Materialize a validated :class:`RunManifest` and its private config files.

    Parameters
    ----------
    config
        Validated campaign run configuration.
    write_files
        When ``True``, write ``heming-run-mgr-serve.yaml``, per-agent configs,
        and ``run-manifest.json`` atomically to disk.
    container_workers
        Write the mounted agent socket in worker clients. Local clients use
        the host socket by default. The manager retains both bindings.

    Returns
    -------
    RunManifest
        Constructed and optionally persisted run manifest.
    """
    run_dir = config.run_dir.resolve()
    socks_root, sockets = _resolve_sockets(config)
    mgr_config_path = run_dir / "heming-run-mgr-serve.yaml"
    agent_cfg_root = (
        config.agent_config_dir.resolve()
        if config.agent_config_dir is not None
        else run_dir / "agent-configs"
    )

    resolved_tokens: dict[str, str] = {}
    agents: dict[str, AgentConfigSpec] = {}
    for agent_id in config.agent_ids:
        token = config.agent_tokens.get(agent_id) or secrets.token_urlsafe(32)
        resolved_tokens[agent_id] = token
        agent_cfg_path = agent_cfg_root / agent_id / "heming-run-mgr.yaml"
        agents[agent_id] = AgentConfigSpec(
            agent_id=agent_id,
            config_path=agent_cfg_path,
            container_config_path=str(agent_cfg_path),
            socket=config.agent_container_socket_path,
            on_contention=config.agent_on_contention,
            max_retries=config.agent_max_retries,
            wait_idle_timeout_s=config.agent_wait_idle_timeout_s,
            contention_cooldown_s=config.agent_contention_cooldown_s,
            token_sha256=hashlib.sha256(token.encode("utf-8")).hexdigest(),
        )

    services = _build_services(config, run_dir, mgr_config_path)
    manifest = RunManifest(
        schema_version=1,
        run_id=config.run_id,
        run_dir=run_dir,
        socks_root=socks_root,
        created_at=utc_now_iso(),
        mgr_config_path=mgr_config_path,
        sockets=sockets,
        agents=agents,
        endpoints=config.endpoints,
        services=services,
        slots=dict(config.slots),
        pins=dict(config.pins),
        resource_backend=config.resource_backend,
    )

    if write_files:
        run_dir.mkdir(parents=True, exist_ok=True)
        admin_hash = provision_admin(run_dir, workers=resolved_tokens.values())
        serve_yaml: dict[str, Any] = {
            "run_id": config.run_id,
            "admin_token_sha256": admin_hash,
            "socks_dir": str(socks_root),
            "agent_socket_path": str(sockets["resource_agent"].host_path),
            "admin_socket_path": str(sockets["resource_admin"].host_path),
            "agent_container_socket_path": config.agent_container_socket_path,
            "state_store": config.state_store.to_dict(),
            "slots": dict(config.slots),
            "agent_tokens": dict(resolved_tokens),
        }
        if config.role_priorities:
            serve_yaml["role_priorities"] = dict(config.role_priorities)
        if config.pins:
            serve_yaml["pins"] = {
                rid: pin.to_dict() for rid, pin in config.pins.items()
            }
        if config.resource_backend is not None:
            serve_yaml["resource_backend"] = config.resource_backend
        if config.resource_config:
            serve_yaml["resource_config"] = dict(config.resource_config)

        _atomic_write_text(
            mgr_config_path,
            _render_simple_yaml(serve_yaml),
            mode=SECRET_FILE_MODE,
        )
        for agent_id, spec in agents.items():
            agent_yaml = {
                "run_id": config.run_id,
                "agent_id": agent_id,
                "socket": spec.socket
                if container_workers
                else str(sockets["resource_agent"].host_path),
                "token": resolved_tokens[agent_id],
                "on_contention": spec.on_contention,
                "max_retries": spec.max_retries,
                "wait_idle_timeout_s": spec.wait_idle_timeout_s,
                "contention_cooldown_s": spec.contention_cooldown_s,
            }
            _atomic_write_text(
                spec.config_path,
                _render_simple_yaml(agent_yaml),
                mode=SECRET_FILE_MODE,
            )
        manifest.write()

    return manifest


def load_run_manifest(path: Path) -> RunManifest:
    """Load and validate a :class:`RunManifest` from a run directory or file."""
    target = path / "run-manifest.json" if path.is_dir() else path
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestError(f"Could not read run manifest at {target}: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise ManifestError(f"Run manifest at {target} is not a JSON object")
    return RunManifest.from_dict(raw)


def agent_socket_bind_mount(manifest: RunManifest) -> tuple[Path, str]:
    """Return the exact single-file bind mount ``(host_socket, container_path)``."""
    binding = manifest.sockets["resource_agent"]
    if not binding.container_path:
        raise ManifestError("resource_agent socket is missing container_path")
    return binding.host_path, binding.container_path


def validate_agent_container_mounts(
    manifest: RunManifest,
    mounts: Sequence[tuple[Path, str]],
) -> None:
    """Verify agent container mounts expose only ``agent.sock`` and never host-only sockets."""
    expected_host, expected_target = agent_socket_bind_mount(manifest)
    resolved_expected = expected_host.resolve()
    admin_paths = {
        binding.host_path.resolve()
        for name, binding in manifest.sockets.items()
        if binding.scope == "admin" or name != "resource_agent"
    }
    admin_dirs = {p.parent for p in admin_paths}
    socks_root = manifest.socks_root.resolve()
    seen_agent_sock = False

    for raw_src, dst in mounts:
        src = raw_src.resolve()
        if src == resolved_expected and dst == expected_target:
            seen_agent_sock = True
            continue
        if src == socks_root or src in admin_paths or src in admin_dirs:
            raise ManifestError(
                f"Agent container mount exposes privileged socket path: {raw_src}"
            )
        for admin_path in admin_paths:
            if admin_path.is_relative_to(src):
                raise ManifestError(
                    f"Agent container mount exposes admin socket parent: {raw_src}"
                )
        if src == manifest.run_dir.resolve() or manifest.mgr_config_path.resolve().is_relative_to(
            src
        ):
            raise ManifestError(
                f"Agent container mount exposes private host run directory: {raw_src}"
            )
    if not seen_agent_sock:
        raise ManifestError(
            f"Agent container mounts are missing single-file bind for {expected_host} -> {expected_target}"
        )
