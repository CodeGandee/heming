"""Deterministic short Unix socket naming and atomic ``run-manifest.json`` management."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
import struct
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from heming.mgr import __version__

SocketScope = Literal["agent", "admin"]

UNIX_PATH_MAX_BYTES = 107
ADMIN_DIR_MODE = 0o700
ADMIN_SOCKET_MODE = 0o600
AGENT_DIR_MODE = 0o750
AGENT_SOCKET_MODE = 0o660
MANIFEST_MODE = 0o640
SOCKS_ROOT_MODE = 0o755


class SocketPathError(ValueError):
    """Raised when a Unix socket path or directory violates safety or length limits."""


@dataclass(frozen=True)
class SocketBinding:
    """Metadata describing a single logical Unix socket binding for a run.

    Attributes
    ----------
    logical_name
        Logical manifest key, such as ``"resource_agent"`` or ``"resource_admin"``.
    host_path
        Absolute path to the Unix domain socket on the host.
    container_path
        Mount path inside fleet containers, or ``None`` for host-only sockets.
    scope
        Privilege scope (``"agent"`` or ``"admin"``).
    mode
        Octal file permission string (for example ``"0660"`` or ``"0600"``).
    dir_mode
        Required octal mode of the socket's immediate parent directory.
    """

    logical_name: str
    host_path: Path
    container_path: str | None
    scope: SocketScope
    mode: str
    dir_mode: int

    @property
    def mode_int(self) -> int:
        """Return ``mode`` parsed as an integer octal permission bitmask."""
        return int(self.mode, 8)

    def to_manifest_dict(self) -> dict[str, Any]:
        """Serialize this socket binding for ``run-manifest.json``."""
        return {
            "host_path": str(self.host_path),
            "container_path": self.container_path,
            "scope": self.scope,
            "mode": self.mode,
        }


@dataclass(frozen=True)
class RunSocketLayout:
    """Resolved dual-socket layout for one ``heming-run-mgr service serve`` run.

    Attributes
    ----------
    run_id
        Run identifier used to compute deterministic socket hashes.
    socks_root
        Base temporary socket directory (typically ``<system-tmp>/socks``).
    agent
        Unprivileged fleet-container agent socket binding.
    admin
        Host-only privileged admin socket binding.
    """

    run_id: str
    socks_root: Path
    agent: SocketBinding
    admin: SocketBinding


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted in ISO-8601 ``Z`` notation."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def socket_hash(run_id: str, role: str) -> str:
    """Compute the deterministic 16-hex-character socket hash for ``(run_id, role)``.

    Parameters
    ----------
    run_id
        Unique run identifier.
    role
        Socket role label (such as ``"agent"`` or ``"admin"``).

    Returns
    -------
    str
        First 16 lowercase hexadecimal characters of ``sha256(f"{run_id}:{role}")``.
    """
    return hashlib.sha256(f"{run_id}:{role}".encode()).hexdigest()[:16]


def default_socks_root() -> Path:
    """Return the default ``<system-tmp>/socks`` root directory."""
    env_override = os.environ.get("HEMING_MGR_SOCKS_DIR")
    if env_override:
        return Path(env_override)
    return Path(tempfile.gettempdir()) / "socks"


def validate_unix_socket_path(path: Path) -> None:
    """Ensure ``path`` fits strictly inside Linux's 107-byte ``AF_UNIX`` path limit.

    Parameters
    ----------
    path
        Resolved or absolute path intended for a Unix domain socket.

    Raises
    ------
    SocketPathError
        If the UTF-8 encoded path exceeds ``UNIX_PATH_MAX_BYTES``.
    """
    encoded = os.fsencode(str(path))
    if len(encoded) > UNIX_PATH_MAX_BYTES:
        raise SocketPathError(
            f"Unix socket path is {len(encoded)} bytes, exceeding Linux limit "
            f"{UNIX_PATH_MAX_BYTES}: {path}"
        )


def resolve_run_socket_layout(
    run_id: str,
    *,
    socks_root: Path | None = None,
    agent_socket_override: Path | None = None,
    admin_socket_override: Path | None = None,
    agent_container_path: str = "/run/heming/agent.sock",
    uid: int | None = None,
) -> RunSocketLayout:
    """Compute deterministic short socket paths for a run.

    Parameters
    ----------
    run_id
        Unique run identifier (may be arbitrarily long; only its SHA-256 prefix
        appears in socket file names).
    socks_root
        Optional base socket root (defaults to ``<system-tmp>/socks``).
    agent_socket_override
        Optional explicit host path for ``agent.sock``.
    admin_socket_override
        Optional explicit host path for ``admin.sock``.
    agent_container_path
        Container-side mount path recorded for ``resource_agent``.
    uid
        Effective UID embedded in per-user subdirectories (defaults to ``os.geteuid()``).

    Returns
    -------
    RunSocketLayout
        Validated dual-socket layout with resolved paths guaranteed below 107 bytes.
    """
    root = (socks_root or default_socks_root()).resolve()
    effective_uid = os.geteuid() if uid is None else uid

    if agent_socket_override is not None:
        agent_path = agent_socket_override.resolve()
    else:
        agent_digest = socket_hash(run_id, "agent")
        agent_path = root / f"agt-{effective_uid}" / f"{agent_digest}-agent.sock"

    if admin_socket_override is not None:
        admin_path = admin_socket_override.resolve()
    else:
        admin_digest = socket_hash(run_id, "admin")
        admin_path = root / f"adm-{effective_uid}" / f"{admin_digest}-admin.sock"

    validate_unix_socket_path(agent_path)
    validate_unix_socket_path(admin_path)

    return RunSocketLayout(
        run_id=run_id,
        socks_root=root,
        agent=SocketBinding(
            logical_name="resource_agent",
            host_path=agent_path,
            container_path=agent_container_path,
            scope="agent",
            mode=f"{AGENT_SOCKET_MODE:04o}",
            dir_mode=AGENT_DIR_MODE,
        ),
        admin=SocketBinding(
            logical_name="resource_admin",
            host_path=admin_path,
            container_path=None,
            scope="admin",
            mode=f"{ADMIN_SOCKET_MODE:04o}",
            dir_mode=ADMIN_DIR_MODE,
        ),
    )


def ensure_secure_socket_dir(
    directory: Path, mode: int, *, require_owner: bool = True
) -> None:
    """Create and verify permissions on a socket directory without following symlinks.

    Parameters
    ----------
    directory
        Target directory path to create or harden.
    mode
        Exact octal permission mode to apply (such as ``0o700`` or ``0o750``).
    require_owner
        Whether to verify that the directory is owned by ``os.geteuid()``.

    Raises
    ------
    SocketPathError
        If ``directory`` is a symlink, not a directory, or owned by another user.
    """
    directory.parent.mkdir(parents=True, exist_ok=True)
    if directory.exists() or directory.is_symlink():
        st = os.lstat(directory)
        if stat.S_ISLNK(st.st_mode):
            raise SocketPathError(
                f"Refusing to use symlink socket directory: {directory}"
            )
        if not stat.S_ISDIR(st.st_mode):
            raise SocketPathError(
                f"Socket directory path is not a directory: {directory}"
            )
    else:
        os.makedirs(directory, mode=mode, exist_ok=True)
        st = os.lstat(directory)

    if require_owner and st.st_uid != os.geteuid():
        raise SocketPathError(
            f"Socket directory {directory} is owned by uid {st.st_uid}, expected {os.geteuid()}"
        )
    os.chmod(directory, mode)


def operator_acl(owner: int, grants: dict[int, int]) -> bytes:
    """Encode a Linux access ACL with no permissions for group or other."""
    unset = 0xFFFFFFFF
    entries = [
        (1, owner, unset),
        *((2, mode, uid) for uid, mode in sorted(grants.items())),
        (4, 0, unset),
        (16, 7, unset),
        (32, 0, unset),
    ]
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *row) for row in entries)


def prepare_operator_sockets(
    layout: RunSocketLayout, operator: int, worker: int | set[int]
) -> None:
    """Require dedicated bind directories with exactly the expected named access grants."""
    workers = {worker} if isinstance(worker, int) else worker
    if (
        not workers
        or operator == os.geteuid()
        or workers.intersection({operator, os.geteuid()})
    ):
        raise SocketPathError("Overlapping principals")
    for binding in (layout.admin, layout.agent):
        grants = {os.geteuid(): 7}
        if binding.scope == "agent":
            grants.update(dict.fromkeys(workers, 5))
        parent = binding.host_path.parent
        info = parent.lstat()
        if (
            parent.resolve() != parent
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != operator
            or os.getxattr(parent, "system.posix_acl_access", follow_symlinks=False)
            != operator_acl(7, grants)
        ):
            raise SocketPathError("Untrusted run controller directory")


def prepare_socket_directories(layout: RunSocketLayout) -> None:
    """Create and enforce permissions on the root, agent, and admin socket directories.

    Parameters
    ----------
    layout
        Resolved socket layout for the run.
    """
    layout.socks_root.mkdir(parents=True, exist_ok=True)
    root_stat = os.lstat(layout.socks_root)
    if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
        raise SocketPathError(f"Invalid socks root directory: {layout.socks_root}")
    if root_stat.st_uid == os.geteuid():
        os.chmod(layout.socks_root, SOCKS_ROOT_MODE)

    ensure_secure_socket_dir(layout.agent.host_path.parent, layout.agent.dir_mode)
    ensure_secure_socket_dir(layout.admin.host_path.parent, layout.admin.dir_mode)


def write_run_manifest(
    run_dir: Path,
    layout: RunSocketLayout,
    *,
    lifecycle_state: str,
    pid: int | None,
    started_at: str,
    events_log: Path | None = None,
) -> Path:
    """Atomically write or update ``<run-dir>/run-manifest.json``.

    Preserves any unrelated top-level keys or extra entries inside ``sockets``
    written by sibling services while authoritatively updating ``heming-run-mgr``'s
    lifecycle state, PID, events journal path, and ``resource_agent`` /
    ``resource_admin`` socket bindings.

    Parameters
    ----------
    run_dir
        Per-run directory that will hold ``run-manifest.json``.
    layout
        Resolved dual-socket layout.
    lifecycle_state
        Current lifecycle state (``"active"``, ``"paused"``, ``"draining"``, or ``"stopped"``).
    pid
        Live ``heming-run-mgr service serve`` PID, or ``None`` after clean shutdown.
    started_at
        ISO-8601 UTC start timestamp of the run service.
    events_log
        Optional path to ``resource-events.jsonl`` (defaults to ``run_dir / "resource-events.jsonl"``).

    Returns
    -------
    Path
        Path to the written ``run-manifest.json`` file.
    """
    resolved_run_dir = run_dir.resolve()
    resolved_run_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = resolved_run_dir / "run-manifest.json"
    journal_path = (
        events_log or (resolved_run_dir / "resource-events.jsonl")
    ).resolve()

    with manifest_path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        payload = (
            json.loads(manifest_path.read_bytes()) if manifest_path.exists() else {}
        )
        if (
            not isinstance(payload, dict)
            or payload.get("run_id", layout.run_id) != layout.run_id
        ):
            raise SocketPathError(f"Invalid or foreign run manifest at {manifest_path}")
        existing_sockets = payload.get("sockets")
        sockets_map: dict[str, Any] = (
            dict(existing_sockets) if isinstance(existing_sockets, dict) else {}
        )
        sockets_map[layout.agent.logical_name] = layout.agent.to_manifest_dict()
        sockets_map[layout.admin.logical_name] = layout.admin.to_manifest_dict()

        payload.update(
            {
                "schema_version": 1,
                "service": "heming-run-mgr",
                "version": __version__,
                "run_id": layout.run_id,
                "run_dir": str(resolved_run_dir),
                "lifecycle_state": lifecycle_state,
                "pid": pid,
                "started_at": started_at,
                "updated_at": utc_now_iso(),
                "events_log": str(journal_path),
                "sockets": sockets_map,
            }
        )

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=resolved_run_dir,
            prefix=".run-manifest-",
            delete=False,
        ) as stream:
            tmp_path = Path(stream.name)
            try:
                json.dump(payload, stream, indent=2, sort_keys=True, allow_nan=False)
                stream.write("\n")
                stream.flush()
                os.fchmod(stream.fileno(), MANIFEST_MODE)
                os.fsync(stream.fileno())
                os.replace(tmp_path, manifest_path)
            finally:
                tmp_path.unlink(missing_ok=True)
    return manifest_path


def read_run_manifest(run_dir: Path) -> dict[str, Any]:
    """Load and parse ``<run-dir>/run-manifest.json``.

    Parameters
    ----------
    run_dir
        Run directory containing ``run-manifest.json``.

    Returns
    -------
    dict[str, Any]
        Parsed manifest dictionary.
    """
    manifest_path = run_dir / "run-manifest.json"
    loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise TypeError(f"Manifest {manifest_path} did not contain a JSON object")
    return loaded
