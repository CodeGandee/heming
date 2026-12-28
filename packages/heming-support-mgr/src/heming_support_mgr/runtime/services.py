"""Native service startup and health probes, with credentials kept off logs."""

from __future__ import annotations

import base64
import json
import os
import pwd
import re
import secrets
import signal
import subprocess
import time
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

from heming.providers.database import _pg
from heming.providers.session import Blocked
from heming.support_installation import (
    ADMIN,
    CONFIG,
    DATA,
    ENV_PREFIX,
    EXTENSIONS,
    LOGS,
    OPT,
    PG_ROUTE,
    Env,
    Invalid,
    installation_alias,
    require,
)

from . import cccc

TOOL_BIN = OPT / "admin-env/.pixi/envs/default/bin"
PORTS = {
    "forgejo": 13000,
    "cccc": 18849,
    "stalwart": 10080,
    "observer": 18002,
}
HEALTH = {
    "forgejo": "/api/healthz",
    "cccc": "/api/v1/health",
    "stalwart": "/healthz/live",
}
DATABASES = ("forgejo", "stalwart")


def _save(path: Path, record: dict[str, Any]) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(record, sort_keys=True))
    if path.parent == LOGS:
        os.chown(temporary, path.parent.stat().st_uid, path.parent.stat().st_gid)
    temporary.replace(path)


def _state(name: str) -> Path:
    return DATA / name / "state"


def _identity(name: str) -> tuple[int, int]:
    user = pwd.getpwnam(name)
    return user.pw_uid, user.pw_gid


def _secret(name: str, username: str = "admin") -> str:
    path = ADMIN / (name + ".json")
    if not path.exists():
        require(not (DATA / name / ".initialized").exists(), path)
        _save(path, {"username": username, "password": secrets.token_hex(24)})
    return str(json.loads(path.read_text())["password"])


def _run(
    name: str, command: list[str], *, stdin: str | None = None, extra: Env | None = None
) -> str:
    uid, gid = _identity(name)
    result = subprocess.run(
        command,
        check=False,
        cwd=_state(name),
        env=_env(name, extra),
        input=stdin,
        text=True,
        capture_output=True,
        user=uid,
        group=gid,
        extra_groups=[],
        timeout=60,
    )
    require(result.returncode == 0, name + "/" + Path(command[0]).name)
    return result.stdout.strip()


def _env(name: str, extra: Env | None = None) -> Env:
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(_state(name)),
        "USER": name,
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        **(extra or {}),
    }


def _pg_id() -> str:
    raw = _run("postgres", ["pg_controldata", str(_state("postgres") / "cluster")])
    return next(
        line.split(":")[-1].strip()
        for line in raw.splitlines()
        if line.startswith("Database system identifier")
    )


def _provision_databases(enabled: list[str]) -> None:
    _pg("REVOKE ALL ON DATABASE postgres, template1 FROM PUBLIC;")
    for name in DATABASES:
        if name not in enabled:
            continue
        marker = ADMIN / f"db-{name}.oid"
        password = _secret("db-" + name)
        if _pg(f"SELECT 1 FROM pg_roles WHERE rolname='{name}';") != "1":
            require(not marker.exists(), marker)
            _pg(f"CREATE ROLE {name} LOGIN PASSWORD '{password}';")
        if _pg(f"SELECT 1 FROM pg_database WHERE datname='{name}';") != "1":
            require(not marker.exists(), marker)
            _pg(f"CREATE DATABASE {name} OWNER {name};")
            _pg(f"REVOKE ALL ON DATABASE {name} FROM public;")
        identity = _pg(
            f"SELECT oid FROM pg_database WHERE datname='{name}' AND datdba='{name}'::regrole;"
        )
        require(bool(identity), "postgres/" + name)
        if marker.exists():
            require(marker.read_text() == identity, marker)
        else:
            marker.write_text(identity)


def _forgejo() -> list[str]:
    alias = installation_alias(os.environ[f"{ENV_PREFIX}INSTALLATION_ID"])
    state = _state("forgejo")
    conf = state / "app.ini"
    if not conf.exists():
        conf.write_text(f"""APP_NAME = Heming
RUN_USER = forgejo
RUN_MODE = prod
WORK_PATH = {state}
[database]
DB_TYPE = postgres
HOST = 127.0.0.1:5432
NAME = forgejo
USER = forgejo
PASSWD = {_secret("db-forgejo")}
SSL_MODE = disable
[server]
DOMAIN = {alias}
ROOT_URL = http://{alias}:3000/
HTTP_ADDR = 127.0.0.1
HTTP_PORT = 13000
DISABLE_SSH = true
APP_DATA_PATH = {state}/data
[security]
INSTALL_LOCK = true
SECRET_KEY = {secrets.token_hex(32)}
INTERNAL_TOKEN = {secrets.token_hex(64)}
[service]
DISABLE_REGISTRATION = true
REQUIRE_SIGNIN_VIEW = true
[repository]
ROOT = {state}/repos
FORCE_PRIVATE = true
[actions]
ENABLED = false
[mailer]
ENABLED = false
[federation]
ENABLED = false
[log]
MODE = console
""")
        os.chown(conf, *_identity("forgejo"))
    else:
        lines = conf.read_text().splitlines()
        require(
            f"DOMAIN = {alias}" in lines
            and f"ROOT_URL = http://{alias}:3000/" in lines,
            "forgejo/installation origin",
        )
    return ["forgejo", "--work-path", str(state), "--config", str(conf)]


def _admin() -> None:
    name = "forgejo"
    username = "hemingadmin"
    credential = ADMIN / "forgejo.json"
    cmd = [*_forgejo(), "admin", "user"]
    records = _run(name, [*cmd, "list"])
    if not any(username in row.split() for row in records.splitlines()):
        require(not (DATA / name / ".initialized").exists(), "forgejo/missing-admin")
        require(not credential.exists(), "forgejo/orphaned-credential")
        output = _run(
            name,
            [
                *cmd,
                "create",
                "--admin",
                "--username",
                username,
                "--random-password",
                "--random-password-length",
                "48",
                "--email",
                "admin@heming.test",
                "--must-change-password=false",
            ],
        )
        # Forgejo 15.0.12 emits the generated password to captured stdout.
        generated = re.findall(
            r"^generated random password is '(.{48})'$", output, re.MULTILINE
        )
        require(len(generated) == 1, "forgejo/admin-creation")
        _save(credential, {"username": username, "password": generated[0]})
    require(credential.is_file(), "forgejo/missing-credential")
    password = _secret(name, username)
    auth = base64.b64encode(f"{username}:{password}".encode()).decode()
    with urlopen(
        Request(
            "http://127.0.0.1:13000/api/v1/user",
            headers={"Authorization": "Basic " + auth},
        ),
        timeout=5,
    ) as response:
        require(json.load(response)["is_admin"], "forgejo/admin")


def _mail_listeners() -> None:
    auth = base64.b64encode(
        ("bootstrap:" + _secret("stalwart", "bootstrap")).encode()
    ).decode()

    def jmap(action: str, payload: dict[str, Any]) -> dict[str, Any]:
        method = "x:NetworkListener/" + action
        body = {
            "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
            "methodCalls": [[method, payload, "0"]],
        }
        request = Request(
            "http://127.0.0.1:10080/jmap",
            data=json.dumps(body).encode(),
            headers={
                "Authorization": "Basic " + auth,
                "Content-Type": "application/json",
            },
        )
        with urlopen(request, timeout=5) as response:
            returned, data, _ = json.load(response)["methodResponses"][0]
        require(
            returned == method
            and not data.get("notUpdated")
            and not data.get("notDestroyed"),
            "stalwart/listeners/" + action,
        )
        return dict(data)

    ids = jmap("query", {})["ids"]
    rows = jmap("get", {"ids": ids})["list"]
    if not rows:
        result = jmap(
            "set",
            {
                "create": {
                    "http": {
                        "name": "http",
                        "bind": {"127.0.0.1:10080": True},
                        "protocol": "http",
                        "implicitTls": False,
                        "useTls": False,
                    }
                }
            },
        )
        require(result.get("created", {}).get("http"), "stalwart/create-listener")
        return
    http = next(r for r in rows if r["name"] == "http")
    jmap(
        "set",
        {
            "update": {
                http["id"]: {"bind": {"127.0.0.1:10080": True}, "useTls": False}
            },
            "destroy": [r["id"] for r in rows if r != http],
        },
    )


def _probe(name: str, revision: str | None) -> bool:
    del revision
    try:
        if name == "postgres":
            if _pg("SELECT 1;") != "1":
                return False
            for service in DATABASES:
                marker = ADMIN / f"db-{service}.oid"
                if (
                    marker.is_file()
                    and _pg(
                        f"SELECT oid FROM pg_database WHERE datname='{service}' AND datdba='{service}'::regrole;"
                    )
                    != marker.read_text()
                ):
                    return False
            return True
        if name == "cccc-gateway":
            return cccc._gateway_ready()
        if name == "cccc" and not cccc._native_ready():
            return False
        if name == "proxy":
            return (PG_ROUTE / ".s.PGSQL.5432").is_socket()
        if name == "mail-policy":
            with urlopen("http://127.0.0.1:10081/health", timeout=2) as reply:
                return reply.status == 200
        uri = f"http://127.0.0.1:{PORTS[name]}" + HEALTH.get(name, "/health")
        with urlopen(uri, timeout=2) as response:
            if name in EXTENSIONS:
                body = json.load(response)
                return bool(body.get("status") == "ok")
            return response.status == 200
    except (
        Blocked,
        Invalid,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.TimeoutExpired,
    ):
        return False


def _stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=12)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=3)


def _spawn(name: str, args: list[str], env: Env) -> subprocess.Popen[bytes]:
    account = {"mail-policy": "stalwart", "cccc-gateway": "cccc"}.get(name, name)
    uid, gid = _identity(account) if name != "proxy" else (0, 0)
    cwd = _state(account) if name != "proxy" else Path("/run")
    with (LOGS / f"{name}.log").open("ab") as log:
        os.fchown(log.fileno(), LOGS.stat().st_uid, LOGS.stat().st_gid)
        return subprocess.Popen(
            args,
            cwd=cwd,
            user=uid,
            group=gid,
            extra_groups=[],
            start_new_session=True,
            env=_env(account, env),
            stdout=log,
            stderr=log,
            stdin=subprocess.DEVNULL,
        )


def _start(name: str, revision: str | None, deadline: float) -> subprocess.Popen[bytes]:
    state = _state(name)
    env: Env = {}
    first = not (DATA / name / ".initialized").exists()
    if name == "postgres":
        cluster = state / "cluster"
        if not cluster.exists():
            require(first, cluster)
            _run(
                name,
                [
                    "initdb",
                    "-D",
                    str(cluster),
                    "--auth-local=peer",
                    "--auth-host=scram-sha-256",
                    "--locale=C.UTF-8",
                ],
            )
        args = ["postgres", "-D", str(cluster), "-h", "127.0.0.1", "-k", str(state)]
    elif name == "forgejo":
        args = [*_forgejo(), "web"]
    elif name == "cccc":
        env["CCCC_HOME"] = str(state / "native")
        args = ["cccc", "--headless", "--host", "127.0.0.1", "--port", "18849"]
    elif name == "cccc-gateway":
        args = cccc._command()
    elif name == "stalwart":
        conf = state / "config.json"
        if not conf.exists():
            _save(
                conf,
                {
                    "@type": "PostgreSql",
                    "host": "127.0.0.1",
                    "port": 5432,
                    "database": name,
                    "authUsername": name,
                    "authSecret": {
                        "@type": "EnvironmentVariable",
                        "variableName": "STALWART_DB_PASSWORD",
                    },
                    "useTls": False,
                },
            )
            os.chown(conf, *_identity(name))
        env.update(
            STALWART_PUBLIC_URL=f"http://{installation_alias(os.environ[f'{ENV_PREFIX}INSTALLATION_ID'])}:8080",
            STALWART_RECOVERY_ADMIN="bootstrap:" + _secret(name, "bootstrap"),
            STALWART_DB_PASSWORD=_secret("db-" + name),
            STALWART_RECOVERY_MODE_BIND="127.0.0.1",
            STALWART_RECOVERY_MODE_PORT="10080",
        )
        args = ["stalwart", "--config", str(conf)]
        if first:
            recovery = _spawn(name, args, {**env, "STALWART_RECOVERY_MODE": "1"})
            try:
                _wait(name, recovery, None, deadline)
                _mail_listeners()
            finally:
                _stop(recovery)
    elif name == "proxy":
        args = ["nginx", "-g", "daemon off;", "-c", "/run/heming-nginx.conf"]
    else:
        require(name in (*EXTENSIONS, "mail-policy"), name)
        if name != "mail-policy":
            env.update(ADMIN_TOKEN=_secret(name))
        args = [
            str(TOOL_BIN / "python"),
            "-I",
            "-m",
            "heming_support_mgr.runtime.routes",
            name,
        ]
    process = _spawn(name, args, env)
    try:
        _wait(name, process, revision, deadline)
        if name == "forgejo":
            _admin()
        elif name == "proxy":
            time.sleep(0.15)
            require(process.poll() is None, "proxy")
            path = PG_ROUTE / ".s.PGSQL.5432"
            if path.is_socket():
                os.chown(
                    path,
                    int(
                        json.loads((CONFIG / "installation.json").read_bytes()).get(
                            "service_uid", 20001
                        )
                    ),
                    -1,
                )
                path.chmod(0o600)
        return process
    except BaseException:
        _stop(process)
        raise


def _wait(
    name: str, process: subprocess.Popen[bytes], revision: str | None, deadline: float
) -> None:
    while time.monotonic() < deadline:
        require(process.poll() is None, name + "/exited")
        if _probe(name, revision):
            return
        time.sleep(0.25)
    raise Invalid(name + "/timeout")
