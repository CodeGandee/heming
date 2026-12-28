"""Minimal run PID 1 with a narrow worker-only signaling and launch operation."""

from __future__ import annotations

import contextlib
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from urllib.parse import urlsplit

import click

from heming.accounts import worker_uids
from heming.mgr.config import load_config_file
from heming.mgr.sockets import operator_acl
from heming.mgr.web_blacklist import inspect_blacklist
from heming.mgr.web_policy import PROVIDERS, WebError, WebPolicy
from heming.mgr.web_proxy import HANDOFF_BYTES, PROXY_ENV

from . import chat_relay
from .control import (
    INIT_CONFIG,
    INIT_SOCKET,
    SERVICE,
    STATE,
    WORKER,
    Message,
    canonical,
    configuration,
    identifier,
    listen,
    peer,
    request,
    verify_account_maps,
    worker_identity,
)
from .websearch import PrivateCommand
from .websearch_handoff import FD_ENV, decode, descriptor, snapshot

WEBSEARCH_TARGET = "/run/heming/websearch"
_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_PRIVATE_ENV = {name.upper() + "_API_KEY" for name in PROVIDERS} | PROXY_ENV | {FD_ENV}
_HANDOFF = "websearch-environment"
_RELAY = "cccc-relay"
_NOBODY = 65534
_SIGNALS = {
    "interrupt": signal.SIGINT,
    "terminate": signal.SIGTERM,
    "kill": signal.SIGKILL,
}
_ERRORS = (
    OSError,
    ValueError,
    KeyError,
    TypeError,
    IndexError,
    RecursionError,
    subprocess.SubprocessError,
)


def _write_json(path: Path, data: Message) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        dir=path.parent, mode="w", encoding="utf-8", delete=False
    ) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(canonical(data))
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def _all_pids() -> Iterable[int]:
    return (int(name) for name in os.listdir("/proc") if name.isdigit())


def _worker(pid: int, uids: frozenset[int]) -> tuple[int, int] | None:
    root = Path("/proc") / str(pid)
    try:
        stat_fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
        if stat_fields[0] in {"X", "Z"}:
            return None
        ids = next(
            line
            for line in (root / "status").read_text().splitlines()
            if line.startswith("Uid:")
        ).split()[1:]
        if len(ids) != 4 or len(set(ids)) != 1 or int(ids[0]) not in uids:
            return None
        return int(stat_fields[19]), int(stat_fields[11]) + int(stat_fields[12])
    except (ProcessLookupError, FileNotFoundError):
        return None


def _pidfd_call(name: str, *args: int | None) -> int:
    """Use glibc's PID handles on Python builds lacking the optional bindings."""
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    function = getattr(libc, name, None)
    if function is None:
        raise PermissionError("PID handles are unavailable")
    value: int = function(*args)
    if value < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return value


class WorkerScope:
    """Find all living processes of any bound worker in this PID namespace.

    Parameters
    ----------
    enumerate_pids
        Supply the local namespace for inspection.
    uid
        Default shared account UID.
    uids
        All authorized worker UIDs for an isolated deployment.
    """

    def __init__(
        self,
        enumerate_pids: Callable[[], Iterable[int]] = _all_pids,
        uid: int = WORKER,
        *,
        uids: set[int] | None = None,
    ) -> None:
        self.enumerate_pids = enumerate_pids
        self.uids = frozenset({uid} if uids is None else uids)
        if not self.uids or {0, SERVICE}.intersection(self.uids):
            raise ValueError("Invalid worker census")

    def scan(self) -> dict[int, tuple[int, int]]:
        """Include detached children and reparented worker daemons."""
        return {
            pid: identity
            for pid in self.enumerate_pids()
            if (identity := _worker(pid, self.uids)) is not None
        }

    def signal(self, pid: int, ticks: int, sig: int) -> bool:
        """Signal a pidfd only after rechecking the UID and original birth time."""
        if pid <= 1 or pid == os.getpid() or sig not in _SIGNALS.values():
            raise ValueError("Invalid worker target")
        try:
            fd = (
                os.pidfd_open(pid)
                if hasattr(os, "pidfd_open")
                else _pidfd_call("pidfd_open", pid, 0)
            )
            try:
                current = _worker(pid, self.uids)
                if current is None or current[0] != ticks:
                    return False
                if hasattr(signal, "pidfd_send_signal"):
                    signal.pidfd_send_signal(fd, sig)
                else:
                    _pidfd_call("pidfd_send_signal", fd, sig, None, 0)
                return True
            finally:
                os.close(fd)
        except ProcessLookupError:
            return False

    def apply(self, action: str) -> Message:
        """Return aggregate progress and apply at most one worker action."""
        current = self.scan()
        if action != "observe":
            for pid, (ticks, _) in current.items():
                self.signal(pid, ticks, _SIGNALS[action])
            current = self.scan()
        return {
            "workers": len(current),
            "cpu_ticks": sum(values[1] for values in current.values()),
        }


def _verify(scope: WorkerScope) -> None:
    if (
        os.getpid() != 1
        or os.geteuid() != 0
        or os.readlink("/proc/self/ns/pid") != os.readlink("/proc/1/ns/pid")
        or scope.scan()
    ):
        raise PermissionError("Run init requires an isolated, empty worker scope")
    for uid in scope.uids:
        _probe_scope(scope, uid)


def _probe_scope(scope: WorkerScope, uid: int) -> None:
    import pwd

    probe = subprocess.Popen(
        ["/bin/sleep", "3"],
        user=uid,
        group=pwd.getpwuid(uid).pw_gid,
        extra_groups=[],
        env={"PATH": _PATH},
        start_new_session=True,
    )
    try:
        identity = scope.scan().get(probe.pid)
        if (
            identity is None
            or not scope.signal(probe.pid, identity[0], signal.SIGTERM)
            or probe.wait(timeout=1) != -signal.SIGTERM
            or scope.scan()
        ):
            raise PermissionError("Worker containment probe failed")
    finally:
        if probe.poll() is None:
            probe.kill()
            probe.wait()


def _websearch_settings() -> Message:
    """Read the operator's private bind on each manager launch, including retries."""
    source = INIT_CONFIG.parent / "private/websearch.yaml"
    try:
        info = source.stat()
        if (
            source.resolve() != source
            or not source.is_file()
            or info.st_uid == WORKER
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or not os.statvfs(source).f_flag & os.ST_RDONLY
        ):
            raise ValueError
        settings = load_config_file(source).get("websearch")
        if not isinstance(settings, dict):
            raise TypeError
        private = {k: settings[k] for k in ("proxy", "providers") if k in settings}
        if not private:
            raise ValueError
        WebPolicy.parse(private)
        return private
    except (OSError, RuntimeError, TypeError, ValueError):
        raise ValueError("Invalid private websearch input") from None


def _verify_websearch_mount(settings: Message, enabled: bool, mountinfo: str) -> None:
    """Reject an absent bind, a nested mount or a substituted service directory."""
    try:
        target = Path(WEBSEARCH_TARGET)
        rows = [row for row in map(str.split, mountinfo.splitlines()) if row]
        mounts = [row for row in rows if Path(row[4]).is_relative_to(target)]
        if not enabled:
            if (
                mounts
                or "websearch_state_dir" in settings
                or "websearch_instance_id" in settings
            ):
                raise ValueError
            return
        binding = settings["host_binding"]
        parent = target.parent
        parents = [row for row in rows if row[4] == str(parent)]
        info = target.lstat()
        if (
            settings["websearch_state_dir"] != WEBSEARCH_TARGET
            or not settings["websearch_instance_id"]
            or len(mounts) != 1
            or mounts[0][4] != WEBSEARCH_TARGET
            or "rw" not in mounts[0][5].split(",")
            or len(parents) != 1
            or "rw" not in parents[0][5].split(",")
            or parent.lstat().st_uid != binding["operator_uid"]
            or os.getxattr(parent, "system.posix_acl_access", follow_symlinks=False)
            != operator_acl(7, {SERVICE: 7})
            or os.statvfs(target).f_flag & os.ST_RDONLY
            or info.st_uid in (SERVICE, WORKER)
            or info.st_uid != binding["operator_uid"]
            or [info.st_dev, info.st_ino] != binding["websearch_directory"]
            or inspect_blacklist(target, service_uid=SERVICE)
            != settings["websearch_instance_id"]
        ):
            raise ValueError
    except (*_ERRORS, WebError):
        raise PermissionError("Invalid private websearch mount") from None


_CHAT_INPUT = Path("/opt/heming/config/cccc")


def _chat_bytes(path: Path, uid: int, mode: int, size: int | None = None) -> bytes:
    if not path.is_absolute() or path.is_symlink() or path.resolve(strict=True) != path:
        raise PermissionError("Redirected CCCC grant")
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != uid
            or stat.S_IMODE(info.st_mode) != mode
            or info.st_nlink != 1
            or (size is not None and info.st_size != size)
        ):
            raise PermissionError("Unsafe CCCC grant")
        return stream.read(info.st_size + 1)


def _install_chat(config: Message) -> None:
    workers = config.get("chat_workers")
    if not workers:
        return
    directory = Path(config["worker_environment"]["HOME"]) / "cccc"
    owner = directory.lstat()
    if (
        not directory.is_absolute()
        or not stat.S_ISDIR(owner.st_mode)
        or directory.resolve(strict=True) != directory
        or owner.st_uid in (WORKER, SERVICE)
        or owner.st_mode & 0o002
        or (
            owner.st_mode & 0o020
            and (
                not config.get("worker_accounts", {}).get("members")
                or os.getxattr(directory, "system.posix_acl_access")
                != operator_acl(7, dict.fromkeys(worker_uids(config), 1))
            )
        )
    ):
        raise PermissionError("Unsafe CCCC destination")
    for aid in workers:
        account = worker_identity(config, {"member": aid})
        target = directory / (identifier(aid) + ".json")
        raw = _chat_bytes(_CHAT_INPUT / target.name, owner.st_uid, 0o600)
        grant = json.loads(raw)
        if (
            "chat_endpoint" in config
            and grant.get("endpoint") != config["chat_endpoint"]
        ) or (
            "chat_relay" in config
            and grant.get("endpoint") != config["chat_relay"]["endpoint"]
        ):
            raise PermissionError("Mismatched CCCC route")
        if (
            grant["agent_id"] != aid
            or grant["actor_id"] != aid
            or "token" in grant
            or not all(
                isinstance(grant.get(k), str) and grant[k]
                for k in (
                    "service_id",
                    "server_public_key",
                    "private_key",
                    "binding_id",
                    "enrollment_id",
                    "group_id",
                    "group_generation",
                    "actor_generation",
                )
            )
        ):
            raise PermissionError("Foreign CCCC grant")
        if target.exists() or target.is_symlink():
            if _chat_bytes(target, account["uid"], 0o600, len(raw)) != raw:
                raise PermissionError("Changed CCCC grant")
            continue
        pending = directory / (".pending-" + os.urandom(16).hex())
        stream = pending.open("xb")
        try:
            with stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(raw)
                stream.flush()
                os.fchown(stream.fileno(), account["uid"], account["gid"])
            pending.replace(target)
        finally:
            pending.unlink(missing_ok=True)


class RunInit:
    """Launch trusted service processes and serialize worker starts against cutoff.

    Parameters
    ----------
    config
        Read-only deployment configuration selected by the external operator.
    """

    def __init__(self, config: Message) -> None:
        if (
            any(
                _PRIVATE_ENV.intersection(config.get(name, {}))
                for name in ("service_environment", "worker_environment")
            )
            or type(config.get("websearch_startup", False)) is not bool
            or type(config.get("websearch_proxy_handoff", False)) is not bool
            or (
                config.get("websearch_startup")
                and not config.get("websearch_proxy_handoff")
            )
        ):
            raise ValueError("Invalid websearch startup configuration")
        self.config = config
        self._chat_ready = False
        self._commands = dict(config["services"])
        if _RELAY in self._commands or "HEMING_CCCC_RELAY" in config.get(
            "worker_environment", {}
        ):
            raise ValueError("Use an explicit CCCC relay selection")
        if "chat_relay" in config:
            route = config["chat_relay"]
            if not config.get("chat_workers"):
                raise ValueError("Invalid CCCC relay selection")
            grant = chat_relay.selection(route)
            local = urlsplit(grant.endpoint)
            if "chat_endpoint" in config and config["chat_endpoint"] != grant.endpoint:
                raise ValueError("Conflicting CCCC grant endpoint")
            with socket.socket() as probe:
                try:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    probe.bind((str(local.hostname), int(local.port or 0)))
                    probe.listen(1)
                except OSError:
                    raise ValueError("Unavailable CCCC listener") from None
            self._commands[_RELAY] = [
                sys.executable,
                "-I",
                "-m",
                "heming_run_mgr.chat_relay",
                json.dumps(route),
            ]
        elif "chat_endpoint" in config:
            from heming.service_bindings import ServiceProvider

            ServiceProvider(kind="cccc", endpoint=config["chat_endpoint"])
        self._proxy_environment: dict[str, str] | None = None
        self.scope = WorkerScope(uids=worker_uids({**config, "worker_uid": WORKER}))
        self.services: dict[str, subprocess.Popen[bytes]] = {}
        self.workers: dict[int, tuple[subprocess.Popen[bytes], socket.socket]] = {}
        self.failures: dict[str, int] = {}
        self.retry: dict[str, float] = {}

    def _supervise(self) -> None:
        for role, argv in self._commands.items():
            if (
                role in self.services
                or (role == "manager" and self._pending())
                or self.retry.get(role, 0) > time.monotonic()
                or self.failures.get(role, 0) >= 3
            ):
                continue
            try:
                with contextlib.ExitStack() as stack:
                    env = {
                        "HOME": "/home/heming-service",
                        "USER": "heming-service",
                        "PATH": _PATH,
                        "PYTHONNOUSERSITE": "1",
                        **self.config.get("service_environment", {}),
                    }
                    pass_fds: tuple[int, ...] = ()
                    if role == "manager" and self._proxy_environment is not None:
                        settings = (
                            _websearch_settings()
                            if self.config.get("websearch_startup")
                            else {}
                        )
                        fd = stack.enter_context(
                            descriptor(self._proxy_environment, settings)
                        )
                        env[FD_ENV] = str(fd)
                        pass_fds = (fd,)
                    relay = role == _RELAY
                    self.services[role] = subprocess.Popen(
                        argv,
                        user=_NOBODY if relay else SERVICE,
                        group=_NOBODY if relay else SERVICE,
                        extra_groups=[] if relay else [WORKER],
                        start_new_session=True,
                        cwd="/",
                        env={"PATH": _PATH} if relay else env,
                        pass_fds=pass_fds,
                        stdin=subprocess.DEVNULL,
                        umask=0o077,
                    )
            except _ERRORS:
                self._failed(role)

    def _failed(self, role: str) -> None:
        self.failures[role] = self.failures.get(role, 0) + 1
        self.retry[role] = time.monotonic() + 0.5
        if role == "watchdog":
            with contextlib.suppress(*_ERRORS):
                state = STATE / "supervision.json"
                data = json.loads(state.read_text())
                data.update(
                    healthy=False,
                    authoring=False,
                    cleanup="unresolved",
                    observed_at=time.time(),
                )
                _write_json(state, data)
                os.chown(state, SERVICE, SERVICE)

    def _reap(self) -> None:
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if not pid:
                return
            code = os.waitstatus_to_exitcode(status)
            if pid in self.workers:
                child, client = self.workers.pop(pid)
                child.returncode = code
                with client, contextlib.suppress(OSError):
                    client.sendall(canonical({"exit": code}).encode())
                continue
            for role, child in self.services.items():
                if child.pid == pid:
                    child.returncode = code
                    del self.services[role]
                    if code or role in ("watchdog", _RELAY):
                        self._failed(role)
                    else:
                        self.retry[role] = float("inf")
                    break

    def _launch(self, client: socket.socket, payload: Message, fds: list[int]) -> None:
        if (
            len(fds) != 3
            or self._pending()
            or "manager" not in self.services
            or ("watchdog" in self._commands and "watchdog" not in self.services)
            or (_RELAY in self._commands and _RELAY not in self.services)
        ):
            raise PermissionError
        if "watchdog" in self._commands:
            state = json.loads((STATE / "supervision.json").read_text())
            now = time.time()
            if (
                not state["healthy"]
                or state["generation"] != self.config["generation"]
                or state["registration"] != self.config["registration"]
                or not 0 <= now - state["observed_at"] < 5
                or state["supervisor_pid"] != self.services["watchdog"].pid
            ):
                raise PermissionError
            if payload.get("probe"):
                if not state.get("preflight") or state["cutoff"] <= now:
                    raise PermissionError
            elif not state["authoring"] or state["cutoff"] <= now:
                raise PermissionError
        account = worker_identity(self.config, payload)
        command = payload["argv"]
        if (
            not isinstance(command, list)
            or not command
            or not all(isinstance(arg, str) for arg in command)
            or not Path(account["cwd"]).is_absolute()
        ):
            raise ValueError("Invalid launch")
        env = {
            "PATH": _PATH,
            **self.config["worker_environment"],
            "USER": account["name"],
            "LOGNAME": account["name"],
            "HOME": account["home"],
            "HOUMAO_GLOBAL_REGISTRY_DIR": account["registry"],
        }
        for item in payload["env"]:
            key, separator, value = item.partition("=")
            if (
                not separator
                or not key.isidentifier()
                or key in _PRIVATE_ENV
                or key
                in {"HOME", "USER", "LOGNAME", "UID", "GID", "EUID", "GROUPS", "PWD"}
                or (key == "HOUMAO_GLOBAL_REGISTRY_DIR" and value != env[key])
            ):
                raise ValueError("Invalid worker setting")
            env[key] = value
        if not self._chat_ready:
            _install_chat(self.config)
            self._chat_ready = True
        child = subprocess.Popen(
            [
                "/bin/sh",
                "-c",
                'cd "$1" || exit 126; shift; exec "$@"',
                "worker",
                account["cwd"],
                *command,
            ],
            user=account["uid"],
            group=account["gid"],
            extra_groups=account["groups"],
            cwd="/",
            env=env,
            umask=0o077,
            stdin=fds[0],
            stdout=fds[1],
            stderr=fds[2],
            start_new_session=True,
        )
        self.workers[child.pid] = (child, client)

    def _pending(self) -> bool:
        return (
            bool(self.config.get("websearch_proxy_handoff"))
            and self._proxy_environment is None
        )

    def _accept_environment(self, envelope: Message) -> None:
        env = snapshot(envelope)
        if (
            not self.config.get("websearch_proxy_handoff")
            or envelope["registration"] != self.config["registration"]
            or envelope["generation"] != self.config["generation"]
            or (self._proxy_environment is not None and env != self._proxy_environment)
        ):
            raise PermissionError
        self._proxy_environment = env

    def _dispatch(self, client: socket.socket) -> None:
        fds: list[int] = []
        keep = False
        try:
            client.settimeout(0.1)
            pid, uid = peer(client)
            raw, fds, flags, _ = socket.recv_fds(client, 131072, 3)
            payload = decode(raw)
            if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise ValueError("Invalid message")
            action = payload["action"]
            if action == _HANDOFF:
                if uid != 0 or fds or set(payload) != {"action", "envelope"}:
                    raise PermissionError
                self._accept_environment(payload["envelope"])
                client.sendall(b'{"ok":true}')
                return
            if action == "launch" and uid == 0:
                self._launch(client, payload, fds)
                keep = True
                return
            if (
                uid != SERVICE
                or "watchdog" not in self.services
                or pid != self.services["watchdog"].pid
                or fds
                or set(payload) != {"registration", "generation", "action"}
                or payload["registration"] != self.config["registration"]
                or payload["generation"] != self.config["generation"]
            ):
                raise PermissionError
            reply = self.scope.apply(action)
            client.sendall(canonical(reply).encode())
        except _ERRORS:
            with contextlib.suppress(OSError):
                client.sendall(b'{"error":"operation rejected"}')
        finally:
            for fd in fds:
                os.close(fd)
            if not keep:
                client.close()

    def run(self) -> None:
        """Reap adopted children and recover services without a host fallback."""
        verify_account_maps(self.config)
        _verify(self.scope)
        extra_files = tuple(
            str(item)
            for item in self.config.get("service_files", ())
            if isinstance(item, str)
        )
        for name in ("manager.json", "manager.dsn", *extra_files):
            source = Path("/opt/heming/config/private") / name
            if source.exists():
                if (
                    source.resolve() != source
                    or source.stat().st_uid == WORKER
                    or not os.statvfs(source).f_flag & os.ST_RDONLY
                ):
                    raise PermissionError("Untrusted service material")
                staged = STATE / ("." + name + "-" + os.urandom(16).hex())
                with staged.open("xb") as output:
                    os.fchmod(output.fileno(), 0o600)
                    raw = source.read_bytes()
                    if name.endswith(".json"):
                        material = json.loads(raw)
                        if name == "manager.json":
                            _verify_websearch_mount(
                                material,
                                self.config.get("websearch_proxy_handoff", False),
                                Path("/proc/self/mountinfo").read_text(),
                            )
                        binding = (
                            material["host_binding"]
                            if name == "manager.json"
                            else material
                        )
                        if isinstance(binding, dict) and "generation" in binding:
                            binding["provider_generation"] = binding["generation"]
                            binding["generation"] = self.config["generation"]
                            if "resource_attachment" in binding:
                                binding["resource_attachment"]["generation"] = binding[
                                    "generation"
                                ]
                        raw = canonical(material).encode()
                    output.write(raw)
                    os.fchown(output.fileno(), SERVICE, SERVICE)
                staged.replace(STATE / name)
        INIT_SOCKET.parent.mkdir(mode=0o710, exist_ok=True)
        os.chown(INIT_SOCKET.parent, 0, SERVICE)
        INIT_SOCKET.parent.chmod(0o710)
        with listen(INIT_SOCKET, 0o660) as server:
            os.chown(INIT_SOCKET, 0, SERVICE)
            self._serve(server)

    def _serve(self, server: socket.socket) -> None:
        server.settimeout(0.05)
        deadline = time.monotonic() + 60
        while True:
            if self._pending() and time.monotonic() >= deadline:
                raise SystemExit("Missing private web search environment")
            self._reap()
            self._supervise()
            try:
                client, _ = server.accept()
            except TimeoutError:
                continue
            self._dispatch(client)


@click.command(_HANDOFF, cls=PrivateCommand)
def websearch_environment() -> None:
    """Pass a private launcher environment from stdin to this generation's init."""
    try:
        if os.geteuid() != 0:
            raise PermissionError
        raw = sys.stdin.buffer.read(HANDOFF_BYTES + 1)
        if len(raw) > HANDOFF_BYTES:
            raise ValueError
        envelope = decode(raw)
        snapshot(envelope)
        reply = request(INIT_SOCKET, {"action": _HANDOFF, "envelope": envelope})
        if reply.get("ok") is not True:
            raise ValueError
    except _ERRORS:
        raise click.ClickException("Web search handoff denied or unavailable") from None
    click.echo('{"ok":true}')


@click.command("launch")
@click.option("--member", help="Bound instance ID. Required in per-agent mode.")
@click.option("--cwd")
@click.option("--env", multiple=True)
@click.option("--probe", is_flag=True)
@click.argument("argv", nargs=-1, required=True, type=click.UNPROCESSED)
def launch(
    member: str | None,
    cwd: str | None,
    env: tuple[str, ...],
    probe: bool,
    argv: tuple[str, ...],
) -> None:
    """Start a worker command under the run's gated launcher."""
    try:
        if os.geteuid() != 0:
            raise PermissionError
        result = request(
            INIT_SOCKET,
            {
                "action": "launch",
                "member": member,
                "cwd": cwd,
                "env": env,
                "probe": probe,
                "argv": argv,
            },
            stdio=True,
        )
        code = int(result["exit"])
    except _ERRORS:
        raise click.ClickException("Worker launch denied or unavailable") from None
    raise SystemExit(code if code >= 0 else 128 - code)


def main() -> None:
    """Start the fixed PID 1 operation for this image."""
    if sys.argv[1:] not in ([], ["--config", str(INIT_CONFIG)]):
        raise SystemExit("Unexpected init arguments")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    RunInit(configuration()).run()


if __name__ == "__main__":
    main()
