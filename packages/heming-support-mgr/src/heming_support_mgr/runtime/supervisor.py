"""Run the support service tree and expose a private JSON control socket."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

from heming.providers.native import http
from heming.providers.session import CONTROL_SOCKET, Blocked, Paths
from heming.support_installation import (
    ADMIN,
    CONFIG,
    DATA,
    ENV_PREFIX,
    EXTENSIONS,
    KEYS,
    LOGS,
    OPT,
    REGISTRATIONS,
    SERVICES,
    STORES,
    Invalid,
    digest,
    require,
    verify_mounts,
)

from . import cccc
from .proxy import render
from .services import (
    DATABASES,
    PORTS,
    TOOL_BIN,
    _identity,
    _pg_id,
    _probe,
    _provision_databases,
    _run,
    _save,
    _secret,
    _start,
    _state,
    _stop,
)

CONTROL = CONTROL_SOCKET
_FAILURES = (
    Invalid,
    Blocked,
    OSError,
    ValueError,
    KeyError,
    TypeError,
    IndexError,
    StopIteration,
    subprocess.SubprocessError,
    zipfile.BadZipFile,
)
PROJECT = OPT / "admin-env"
type Json = dict[str, Any]


def _diagnose(exc: Exception) -> str:
    if isinstance(exc, Invalid):
        return str(exc)
    if isinstance(exc, OSError) and exc.filename:
        return type(exc).__name__ + "/" + str(exc.filename)
    return type(exc).__name__


class _Runtime:
    def __init__(self) -> None:
        self.processes: dict[str, subprocess.Popen[bytes]] = {}
        self.revisions: dict[tuple[str, str], str] = {}
        self.failed: dict[str, str] = {}
        self.enabled = [
            name
            for name in SERVICES
            if os.environ[f"{ENV_PREFIX}ENABLE_" + name.upper()] == "1"
        ]
        self.enabled.insert(0, "postgres")
        if "stalwart" in self.enabled:
            self.enabled.append("mail-policy")
        self.enabled.append("proxy")
        self.receipt: Json = {}

    def _stores(self) -> None:
        for name in self.enabled:
            if name in {"proxy", "mail-policy"}:
                continue
            marker = DATA / name / ".initialized"
            state = _state(name)
            if marker.exists():
                record = json.loads(marker.read_text())
                require(
                    state.stat().st_ino == record["inode"]
                    and state.stat().st_uid == _identity(name)[0],
                    state,
                )
                require(
                    record["installation"]
                    == os.environ[f"{ENV_PREFIX}INSTALLATION_ID"],
                    marker,
                )
                if name == "cccc":
                    cccc._verify_stores(record, _identity(name)[0])
                for path in record["files"]:
                    require((state / path).exists(), state / path)
                if name == "postgres":
                    require(_pg_id() == record["system_id"], state)
                if name in DATABASES:
                    require(
                        (ADMIN / f"db-{name}.json").is_file()
                        and (ADMIN / f"db-{name}.oid").is_file(),
                        name + "/database",
                    )
                if name != "cccc" and name != "postgres":
                    require((ADMIN / f"{name}.json").is_file(), name + "/admin")
            else:
                require(
                    not state.exists() and not (ADMIN / "started.json").exists(), state
                )
        for name in self.enabled:
            if name in {"proxy", "mail-policy"}:
                continue
            state = _state(name)
            if not state.exists():
                state.mkdir(mode=0o700)
                os.chown(state, *_identity(name))
                if name == "cccc":
                    cccc._prepare(*_identity(name))
            if name in EXTENSIONS:
                _secret(name)

    def _mark(self, name: str) -> None:
        if name in {"proxy", "mail-policy"}:
            return
        marker = DATA / name / ".initialized"
        if marker.exists():
            return
        state = _state(name)
        files = {
            "forgejo": ["app.ini"],
            "stalwart": ["config.json"],
            "postgres": ["cluster/PG_VERSION", "cluster/global/pg_control"],
        }.get(name, [])
        extra: Json = {}
        if name == "cccc":
            files = list(cccc.FILES)
            extra["cccc"] = cccc._inventory(_identity(name)[0])
        _save(
            marker,
            {
                "installation": os.environ[f"{ENV_PREFIX}INSTALLATION_ID"],
                "inode": state.stat().st_ino,
                "files": files,
                **extra,
                "system_id": _pg_id() if name == "postgres" else None,
            },
        )

    def boot(self) -> None:
        """Gate service initialization on trusted mounts, ownership, and software."""
        env = {name: os.environ[ENV_PREFIX + name] for name in KEYS}
        deadline = time.monotonic() + int(env["SETUP_SECONDS"])
        allocation = json.loads((CONFIG / "allocation.json").read_text())
        verify_mounts(allocation, env, Path("/proc/self/mountinfo").read_text())
        self.receipt = {
            "allocation": allocation,
            "container": socket.gethostname(),
            "inventory": json.loads((OPT / "inventory.json").read_text()),
        }
        self.receipt["admin"] = json.loads(
            Path("/run/heming-support-installation.json").read_bytes()
        )
        require(
            shutil.which("heming-support-mgr")
            == self.receipt["admin"]["entrypoint"]
            == sys.argv[0],
            "support entrypoint",
        )
        self._stores()
        self.receipt["extensions"] = {}
        for name in EXTENSIONS:
            if name in self.enabled:
                module = OPT / "extensions" / name / "serve.py"
                help_text = _run(
                    name, [str(TOOL_BIN / "python"), "-I", "-B", str(module), "--help"]
                )
                require(
                    all(
                        option in help_text
                        for option in ("--config", "--host", "--port")
                    ),
                    module,
                )
                self.receipt["extensions"][name] = {
                    "module": str(module),
                    "sha256": digest(module),
                }
        render(self.enabled)
        for name in self.enabled:
            self._launch(name, deadline)
            if name == "postgres":
                _provision_databases(self.enabled)
            self._mark(name)
        for name in EXTENSIONS:
            if name in self.enabled:
                self._restore(name)
        _save(ADMIN / "started.json", self.receipt)
        _save(LOGS / f"startup-{socket.gethostname()}.json", self.receipt)

    def _launch(self, name: str, deadline: float) -> None:
        if name != "cccc":
            self.processes[name] = _start(name, None, deadline)
            return
        cccc.ROUTE.unlink(missing_ok=True)
        marker = DATA / "cccc/.initialized"
        if marker.exists():
            cccc._verify_stores(json.loads(marker.read_bytes()), _identity(name)[0])
        self.processes[name] = _start(name, None, deadline)
        try:
            self.processes["cccc-gateway"] = _start("cccc-gateway", None, deadline)
            self._mark(name)
            require(self._check_chat() is None, "cccc/readiness")
        except BaseException:
            self._stop_service(name)
            raise

    def _stop_service(self, name: str) -> None:
        if name == "cccc":
            cccc.ROUTE.unlink(missing_ok=True)
            gateway = self.processes.pop("cccc-gateway", None)
            if gateway is not None:
                _stop(gateway)
        process = self.processes.pop(name, None)
        if process is not None:
            _stop(process)

    def _check_chat(self) -> str | None:
        for child in ("cccc", "cccc-gateway"):
            if (
                child not in self.processes
                or self.processes[child].poll() is not None
                or not _probe(child, None)
            ):
                cccc.ROUTE.unlink(missing_ok=True)
                return "cccc/native" if child == "cccc" else "cccc/gateway"
        if not cccc.ROUTE.exists():
            cccc.ROUTE.touch(mode=0o600)
        return None

    def _restore(self, name: str) -> None:
        for marker in (ADMIN / name).glob("*.json"):
            registration = marker.stem
            try:
                accepted = json.loads(marker.read_bytes())
                self._activate(
                    name, registration, accepted["revision"], accepted["sha256"]
                )
            except _FAILURES:
                self.failed[name + "/" + registration] = "activation_failed"

    def _activate(
        self, name: str, registration: str, revision: str, expected: str | None = None
    ) -> None:
        require(
            name in EXTENSIONS and re.fullmatch("[a-f0-9]{64}", revision), "revision"
        )
        paths = Paths.selected(registration)
        source = self.receipt["extensions"][name]
        require(digest(Path(source["module"])) == source["sha256"], "extension release")
        file = paths.data / name / "revisions" / revision / "config.json"
        require(file.resolve() == file and file.is_file(), "revision path")
        raw = file.read_bytes()
        sha = digest(file)
        cfg = json.loads(raw)
        require(cfg["revision"] == revision, "revision identity")
        marker = ADMIN / name / (registration + ".json")
        if marker.exists():
            previous = json.loads(marker.read_bytes())
            if previous["revision"] == revision:
                expected = previous["sha256"]
        require(not expected or expected == sha, "activation drift")
        ref = paths.data / "secrets" / Path(cfg["credential_ref"]).name
        require(
            ref.resolve() == ref and ref.is_file() and ref.stat().st_mode & 0o077 == 0,
            "credential",
        )
        http(
            f"http://127.0.0.1:{PORTS[name]}",
            "/admin/activate/" + registration,
            method="POST",
            auth="Bearer " + _secret(name),
            body={"config": cfg, "upstream": ref.read_text().strip()},
        )
        marker.parent.mkdir(exist_ok=True, mode=0o700)
        _save(marker, {"revision": revision, "sha256": sha})
        self.revisions[name, registration] = revision
        self.failed.pop(name + "/" + registration, None)
        _save(
            LOGS / f"activation-{name}-{time.time_ns()}.json",
            {
                "service": name,
                "registration": registration,
                "revision": revision,
                "config_sha256": sha,
                **source,
            },
        )

    def _status(self, name: str, registration: str) -> Json:
        revision = self.revisions.get((name, registration))
        error = self.failed.get(name) or self.failed.get(name + "/" + registration)
        if name not in self.enabled:
            status = "disabled"
        elif name == "cccc":
            error = self._check_chat() or error
            status = "failed" if error else "healthy"
        elif (
            error
            or name not in self.processes
            or self.processes[name].poll() is not None
            or not _probe(name, None)
        ):
            status = "failed"
        elif name in EXTENSIONS and registration and revision is None:
            status = "pending"
        else:
            status = "healthy"
        return {"status": status, "revision": revision, "error_code": error}

    def dispatch(self, args: list[str], registration: str) -> Json:
        """Scope mutations to the validated installation and registration."""
        operation = args[0]
        require(
            operation in {"status", "ready", "activate", "restart", "logs"}, "operation"
        )
        require(
            len(args) == 3
            if operation == "activate"
            else len(args) == 2
            if operation in {"restart", "logs"}
            else len(args) in (1, 2),
            "arguments",
        )
        name = args[1] if len(args) > 1 else ""
        require(not name or name in (*STORES, "proxy", "mail-policy"), "service")
        if registration:
            Paths.selected(registration)
        result: Json = {"schema_version": 1}
        if operation in {"activate", "restart"}:
            require(registration and name in self.enabled, "registration")
            if name in EXTENSIONS:
                revision = (
                    args[2]
                    if operation == "activate"
                    else self.revisions[name, registration]
                )
                if self.processes[name].poll() is not None:
                    self.processes[name] = _start(name, None, time.monotonic() + 90)
                    self._restore(name)
                self._activate(name, registration, revision)
            else:
                require(
                    operation == "restart"
                    and name not in {"postgres", "proxy", "mail-policy"},
                    "dependency",
                )
                require(
                    not any(
                        folder.name != registration
                        for folder in REGISTRATIONS.iterdir()
                        if (folder / "registration.json").is_file()
                        and not (folder / "env-mgr/retired.json").is_file()
                    ),
                    "shared_provider_in_use",
                )
                # A service restart always refers to an initialized installation.
                # Losing the receipt must never turn it into a first launch.
                if name == "cccc":
                    require(
                        (DATA / name / ".initialized").is_file(), "cccc/missing-record"
                    )
                self._stop_service(name)
                self._launch(name, time.monotonic() + 90)
        if operation == "logs":
            result["log_path"] = str(LOGS / f"{name}.log")
            if name == "cccc":
                result["gateway_log_path"] = str(LOGS / "cccc-gateway.log")
        selected = [name] if name else list(self.enabled)
        if operation == "ready":
            selected = [item for item in self.enabled if item not in EXTENSIONS]
        result["services"] = {key: self._status(key, registration) for key in selected}
        if operation == "ready" and any(
            item["status"] != "healthy" for item in result["services"].values()
        ):
            result["error_code"] = "provisioning_failed"
        return result

    def serve(self) -> None:
        """Serialize bounded private operations on the root-only control socket."""
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(CONTROL)
            listener.listen()
            listener.settimeout(3)
            next_check = time.monotonic() + 3
            while True:
                if "cccc" in self.enabled and time.monotonic() >= next_check:
                    self._check_chat()
                    next_check = time.monotonic() + 3
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                with conn:
                    conn.settimeout(5)
                    try:
                        req = json.loads(conn.makefile("rb").read(4096))
                        require(req.get("schema_version") == 1, "protocol")
                        response = self.dispatch(req["args"], req["registration"])
                    except _FAILURES as exc:
                        response = {"schema_version": 1, "error_code": _diagnose(exc)}
                    try:
                        conn.sendall(json.dumps(response).encode())
                    except BrokenPipeError:
                        pass

    def close(self) -> None:
        """Stop dependants before closing their databases."""
        for name in reversed(self.enabled):
            self._stop_service(name)


def _exit(*args: Any) -> None:
    del args
    raise SystemExit(0)


def serve() -> None:
    """Start the private provider supervisor after installation verification."""
    os.umask(0o077)
    signal.signal(signal.SIGTERM, _exit)
    runtime = _Runtime()
    try:
        runtime.boot()
        runtime.serve()
    except _FAILURES as exc:
        code = _diagnose(exc)
        print(code, file=sys.stderr)
        if str(LOGS) in runtime.receipt.get("allocation", {}).get("mounts", {}):
            with (LOGS / "startup.log").open("a") as log:
                os.fchown(log.fileno(), LOGS.stat().st_uid, LOGS.stat().st_gid)
                print(code, file=log)
        raise SystemExit(1) from None
    finally:
        runtime.close()
