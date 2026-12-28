"""Private IPC and role identities for the Heming run init and supervisor."""

from __future__ import annotations

import json
import os
import pwd
import re
import socket
import stat
import struct
from pathlib import Path
from typing import Any

SERVICE = 20001
WORKER = 20002
STATE = Path("/run/heming")
INIT_SOCKET = Path("/run/heming-init/control.sock")
WATCH_SOCKET = STATE / "watchdog.sock"
INIT_CONFIG = Path("/opt/heming/config/init.json")
type Message = dict[str, Any]

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def canonical(data: Any) -> str:
    """Serialize ``data`` into canonical deterministic compact JSON."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)


def identifier(value: object) -> str:
    """Validate and return a safe ASCII identifier string."""
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ValueError(f"Invalid identifier: {value!r}")
    return value


def trusted(path: Path) -> Message:
    """Read operator or service-owned JSON outside all worker writable paths."""
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("Unsafe private configuration")
    for item in (path, *path.parents):
        info = item.stat()
        operator_mount = (
            item.is_relative_to(INIT_CONFIG.parent)
            and info.st_uid != WORKER
            and os.statvfs(item).f_flag & os.ST_RDONLY
        )
        if info.st_mode & 0o022 or (
            info.st_uid not in (0, SERVICE) and not operator_mount
        ):
            raise ValueError("Unsafe private configuration")
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Private configuration must be a file")
    value = json.loads(path.read_bytes())
    if not isinstance(value, dict) or value.get("version") != 1:
        raise ValueError("Invalid configuration version")
    return value


def configuration(path: Path = INIT_CONFIG) -> Message:
    """Load the private container identity and service startup contract."""
    config = trusted(path)
    identifier(config["registration"])
    if type(config.get("generation")) is not int or config["generation"] < 1:
        raise ValueError("Invalid generation")
    stamp = path.with_name("attachment.json")
    if stamp.exists():
        selected = trusted(stamp)
        if (
            selected["registration"] != config["registration"]
            or type(selected["generation"]) is not int
            or selected["generation"] < config["generation"]
        ):
            raise ValueError("Invalid attachment generation")
        config["generation"] = selected["generation"]
    services = config["services"]
    if not isinstance(services, dict) or "manager" not in services:
        raise ValueError("The run manager service is required")
    commands = dict(services)
    if "notice_argv" in config:
        commands["cooperative_notice"] = config["notice_argv"]
    for role, argv in commands.items():
        identifier(role)
        if (
            not isinstance(argv, list)
            or not argv
            or not all(isinstance(s, str) and "\0" not in s for s in argv)
            or not Path(argv[0]).is_absolute()
        ):
            raise ValueError("Invalid service launch arguments")
        executable = Path(argv[0]).resolve(strict=True)
        for item in (executable, *executable.parents):
            info = item.stat()
            if info.st_uid not in (0, SERVICE) or info.st_mode & 0o022:
                raise ValueError("Untrusted service executable")
    for scope in ("worker", "service"):
        env = config.get(f"{scope}_environment", {})
        if not isinstance(env, dict) or any(
            not isinstance(v, str) or not k.isidentifier() or "\0" in v
            for k, v in env.items()
        ):
            raise ValueError("Invalid environment")
        if scope == "service" and any(
            k.startswith(("LD_", "PYTHON", "PIXI_", "UV_", "VIRTUAL_ENV", "PATH"))
            for k in env
        ):
            raise ValueError("Untrusted service environment")
    if not Path(
        config["worker_environment"]["HOUMAO_GLOBAL_REGISTRY_DIR"]
    ).is_absolute():
        raise ValueError("Worker registry must be scoped")
    return config


def worker_identity(config: Message, payload: Message) -> Message:
    """Resolve worker credentials exclusively from the protected account plan.

    Parameters
    ----------
    config, payload
        PID 1's startup settings and a root-authenticated launch message.

    Returns
    -------
    dict
        Verified Linux identity and launch paths.
    """
    forbidden = set(payload) - {"member", "action", "probe", "argv", "cwd", "env"}
    if forbidden:
        raise ValueError("Unexpected launch input")
    accounts = config.get("worker_accounts", {"mode": "shared"})
    if accounts["mode"] == "shared" and not accounts.get("members"):
        return {
            "uid": WORKER,
            "gid": WORKER,
            "name": "heming-worker",
            "groups": [],
            "home": config["worker_environment"].get("HOME", "/home/heming-worker"),
            "cwd": payload.get("cwd") or "/home/heming-worker",
            "registry": config["worker_environment"]["HOUMAO_GLOBAL_REGISTRY_DIR"],
        }
    if accounts["mode"] != "per-agent":
        raise PermissionError("Invalid worker account selection")
    aid = identifier(payload.get("member"))
    member: Message = accounts["members"][aid]
    if payload.get("cwd") not in (None, member["cwd"]):
        raise PermissionError("Unbound working directory")
    from heming.accounts import Identity

    identity = Identity.model_validate(
        {k: member[k] for k in ("name", "uid", "gid", "groups")}
    )
    current = pwd.getpwuid(identity.uid)
    if (
        current.pw_gid != identity.gid
        or current.pw_name != identity.name
        or current.pw_dir != member["home"]
        or set(os.getgrouplist(identity.name, identity.gid))
        != {identity.gid, *identity.groups}
    ):
        raise PermissionError("Worker account drift")
    for field in ("cwd", "home", "registry", "project"):
        path = Path(member[field])
        if (
            not path.is_absolute()
            or path.resolve(strict=True) != path
            or not path.is_dir()
        ):
            raise PermissionError("Invalid member path")
    return member


def verify_account_maps(config: Message) -> None:
    """Check the actual container account database and identity mappings.

    Parameters
    ----------
    config
        Protected PID 1 startup record for this attachment generation.
    """
    members = config.get("worker_accounts", {}).get("members", {})
    if not members:
        return
    for filename in ("passwd", "group"):
        account_file = Path("/etc") / filename
        info = account_file.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o022
            or not os.statvfs(account_file).f_flag & os.ST_RDONLY
        ):
            raise PermissionError("Untrusted image accounts")
    for kind in ("uid", "gid"):
        mapping = [
            tuple(map(int, line.split()))
            for line in Path(f"/proc/self/{kind}_map").read_text().splitlines()
        ]
        principals = {m[kind] for m in members.values()} | {0, SERVICE}
        if kind == "gid":
            principals.update(group for m in members.values() for group in m["groups"])
        if any(
            not any(
                inner == outer and inner <= value < inner + size
                for inner, outer, size in mapping
            )
            for value in principals
        ):
            raise PermissionError("Remapped worker identity")
    for aid in members:
        worker_identity(config, {"member": aid})


def peer(connection: socket.socket) -> tuple[int, int]:
    """Identify the Unix peer using kernel credentials."""
    pid, uid, _ = struct.unpack(
        "3i",
        connection.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        ),
    )
    return pid, uid


def listen(path: Path, mode: int = 0o600) -> socket.socket:
    """Bind the short, private, one-operation-per-connection socket."""
    path.unlink(missing_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.bind(str(path))
    path.chmod(mode)
    server.listen(16)
    return server


def request(path: Path, payload: Message, *, stdio: bool = False) -> Message:
    """Send a local operation and optionally pass the caller's standard streams."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(3)
        client.connect(str(path))
        _, uid = peer(client)
        if uid != (0 if path == INIT_SOCKET else SERVICE):
            raise PermissionError("Unexpected peer")
        data = canonical(payload).encode()
        if stdio:
            socket.send_fds(client, [data], [0, 1, 2])
            client.settimeout(None)
        else:
            client.sendall(data)
        reply: Message = json.loads(client.recv(65536))
        if reply.get("error"):
            raise ValueError("Operation rejected by local supervision")
        return reply


def require_service() -> None:
    """Reject accidental worker-side execution independently of Click help."""
    if os.geteuid() not in (0, SERVICE):
        raise PermissionError("Service identity required")
