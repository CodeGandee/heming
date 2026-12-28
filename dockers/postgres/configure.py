"""Provision the independently deployed PostgreSQL service and client roles."""

from __future__ import annotations

import argparse
import json
import re
import secrets
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_CLIENTS = ("forgejo", "stalwart")
_RESERVED = frozenset({"postgres", "template0", "template1"})


def _read(path: Path) -> dict[str, str]:
    return {
        key: value
        for line in path.read_text().splitlines()
        if line and not line.startswith("#")
        for key, value in [line.split("=", 1)]
    }


def _clients(config: dict[str, str]) -> tuple[str, ...]:
    raw = config.get("HEMING_POSTGRES_CLIENTS", "")
    names = tuple(
        item.strip() for item in raw.split(",") if item.strip()
    ) or DEFAULT_CLIENTS
    for name in names:
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", name) or name in _RESERVED:
            raise ValueError(f"Invalid PostgreSQL client identifier: {name!r}")
    if len(set(names)) != len(names):
        raise ValueError("Duplicate PostgreSQL client identifier")
    return names


def _write(path: Path, content: str) -> None:
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        handle.write(content)
    temporary.chmod(0o600)
    temporary.replace(path)


def _init() -> None:
    for name in (".data/postgres", ".run", ".backups"):
        (ROOT / name).mkdir(parents=True, mode=0o700, exist_ok=True)
    path = ROOT / ".env"
    if not path.exists():
        config = _read(ROOT / "env.example")
        clients = _clients(config)
        for key in (
            "HEMING_POSTGRES_ADMIN_PASSWORD",
            *(f"{name.upper()}_DB_PASSWORD" for name in clients),
        ):
            config[key] = secrets.token_hex(24)
        _write(path, "".join(f"{key}={value}\n" for key, value in config.items()))
    path.chmod(0o600)
    print(
        "Shared PostgreSQL configuration ready; existing secrets preserved.", flush=True
    )


def _psql(sql: str, database: str = "postgres") -> str:
    result = subprocess.run(
        [
            "docker",
            "compose",
            "--project-directory",
            str(ROOT),
            "--env-file",
            str(ROOT / ".env"),
            "-f",
            str(ROOT / "compose.yaml"),
            "exec",
            "-T",
            "postgres",
            "psql",
            "-X",
            "-qAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            database,
        ],
        input=sql,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        # SQL may contain credentials; retain diagnostics only in the private run directory.
        _write(ROOT / ".run" / "psql-error.log", result.stderr)
        raise RuntimeError(
            "PostgreSQL command failed; inspect .run/psql-error.log privately"
        )
    return result.stdout.strip()


def _provision() -> None:
    config = _read(ROOT / ".env")
    clients = _clients(config)
    for client in clients:
        password = config[f"{client.upper()}_DB_PASSWORD"].replace("'", "''")
        if _psql(f"SELECT 1 FROM pg_roles WHERE rolname='{client}';") != "1":
            _psql(
                f"CREATE ROLE {client} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;"
            )
        _psql(f"ALTER ROLE {client} PASSWORD '{password}';")
        if _psql(f"SELECT 1 FROM pg_database WHERE datname='{client}';") != "1":
            _psql(f"CREATE DATABASE {client} OWNER {client};")
        _psql(
            f"REVOKE CONNECT ON DATABASE {client} FROM PUBLIC; GRANT CONNECT ON DATABASE {client} TO {client};"
        )
    print(
        f"Prepared isolated databases and logins: {', '.join(clients)}.",
        flush=True,
    )


def _verify() -> None:
    config = _read(ROOT / ".env")
    clients = _clients(config)
    quoted = ",".join(f"'{name}'" for name in clients)
    rows = _psql(f"""
        SELECT d.datname, r.rolname, r.rolsuper, r.rolcreatedb, r.rolcreaterole
        FROM pg_database d JOIN pg_roles r ON d.datdba=r.oid
        WHERE d.datname IN ({quoted}) ORDER BY d.datname;
    """).splitlines()
    expected = [f"{name}|{name}|f|f|f" for name in sorted(clients)]
    if rows != expected:
        raise RuntimeError(
            "Application database ownership or role privileges differ from the declared policy"
        )
    cross_access = _psql(f"""
        SELECT u.rolname, d.datname FROM pg_roles u CROSS JOIN pg_database d
        WHERE u.rolname IN ({quoted})
        AND d.datname IN ({quoted})
        AND u.rolname <> d.datname AND has_database_privilege(u.oid,d.oid,'CONNECT');
    """)
    if cross_access:
        raise RuntimeError(
            "An application role can connect to another application's database"
        )
    print(
        json.dumps(
            {
                "databases": list(clients),
                "separate_owners": True,
                "superuser_clients": False,
                "cross_database_connect": False,
            }
        ),
        flush=True,
    )


def main() -> None:
    """Initialize, provision, or verify the dedicated PostgreSQL deployment.

    Notes
    -----
    Passwords are generated on the deployment host and written only to the
    private environment file. Provisioning is idempotent and retains data.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("init", "provision", "verify"))
    action = parser.parse_args().command
    {"init": _init, "provision": _provision, "verify": _verify}[action]()


if __name__ == "__main__":
    main()
