"""Manage isolated per-registration PostgreSQL roles and databases."""

from __future__ import annotations

import os
import pwd
import re
import subprocess
from collections.abc import Callable
from urllib.parse import urlsplit

from heming.support_installation import DATA, PG_ROUTE

from .native import consumer
from .session import Blocked, Json, Session, require, sha

DEFAULT_ROLE_PREFIX = "heming"


def _pg(sql: str) -> str:
    user = pwd.getpwnam("postgres")
    root = DATA / "postgres/state"
    result = subprocess.run(
        ["psql", "-h", str(root), "-XAt", "-v", "ON_ERROR_STOP=1", "postgres"],
        cwd=root,
        check=False,
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(root),
            "USER": "postgres",
            "LANG": "C.UTF-8",
        },
        input=sql,
        text=True,
        capture_output=True,
        timeout=60,
        user=user.pw_uid,
        group=user.pw_gid,
        extra_groups=[],
    )
    require(result.returncode == 0, "postgres_command")
    return result.stdout.strip()


def _role_name(registration: str, prefix: str = DEFAULT_ROLE_PREFIX) -> str:
    # PostgreSQL identifiers are case-folded and have a 63-byte limit.
    require(bool(re.fullmatch(r"[a-z][a-z0-9_]{0,15}", prefix)), "database_role_prefix")
    if re.fullmatch("[a-f0-9]{24}", registration):
        return f"{prefix}_{registration}"
    return f"{prefix}_reg_" + sha(registration.encode())[:32]


def provision(s: Session, *, role_prefix: str = DEFAULT_ROLE_PREFIX) -> Json:
    """Verify or create a registered database using a non-administrative login.

    Parameters
    ----------
    s
        Active session with the registration journal locked.
    role_prefix
        Lowercase identifier prefix for managed PostgreSQL role names.

    Returns
    -------
    dict of str to Any
        Private PostgreSQL connection settings, role OID, and database OID.
    """
    name = _role_name(s.paths.registration_id, role_prefix)
    if "postgres" not in s.request.services:
        return _managed(s, name, name, _pg)
    require("postgres" in s.services, "missing_database_service")
    previous = s.service
    s.service = "postgres"
    try:
        if s.existing:
            return _existing(s)
        db = _dbname(s)
        settings = _managed(s, name, db, _administrator(s))
        spec = s.request.services["postgres"]
        if not spec.installation_id:
            account = {k: settings[k] for k in ("user", "password", "dbname")}
            observed = _query(
                {**_address(s), **account},
                "SELECT r.oid,d.oid FROM pg_roles r,pg_database d "
                "WHERE r.rolname=current_user AND d.datname=current_database() AND d.datdba = r.oid",
            )
            require(
                observed == settings["role_oid"] + "|" + settings["database_oid"],
                "database_drift",
            )
        return {**settings, **_address(s, consumer_view=True)}
    finally:
        s.service = previous


def _managed(s: Session, name: str, db: str, query: Callable[[str], str]) -> Json:
    def inspect_role() -> str | None:
        row = query(
            f"SELECT oid, rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole "
            f"OR rolreplication OR rolbypassrls OR EXISTS(SELECT FROM pg_auth_members WHERE member=pg_roles.oid)) "
            f"FROM pg_roles WHERE rolname='{name}';"
        )
        if not row:
            return None
        oid, safe = row.split("|")
        require(safe == "t", "database_role_privilege")
        return oid

    def create_role() -> None:
        password = s.password("db-role", True)
        require(re.fullmatch("[a-zA-Z0-9_-]{32,64}", password), "database_password")
        query(
            f"CREATE ROLE {name} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{password}';"
        )

    role = s.ensure("db-role", inspect_role, create_role, secret=True)

    def inspect_database() -> str | None:
        oid = query(
            f"SELECT oid, datdba='{role}'::oid FROM pg_database WHERE datname='{db}';"
        )
        if not oid:
            return None
        value, owned = oid.split("|")
        require(owned == "t", "database_owner")
        return value

    def create_database() -> None:
        # Database-level grants are committed before enabling new connections.
        query(f'CREATE DATABASE "{db}" OWNER {name} ALLOW_CONNECTIONS false;')

    database = s.ensure("database", inspect_database, create_database, parent=role)
    grants = (
        f"SELECT datallowconn AND NOT EXISTS (SELECT FROM aclexplode(coalesce(datacl,acldefault('d',datdba))) AS a "
        f"WHERE a.grantee<>datdba) FROM pg_database WHERE datname='{db}';"
    )
    if s.applying and query(grants) != "t":
        require(
            query(f"SELECT NOT datallowconn FROM pg_database WHERE oid={database};")
            == "t",
            "database_grants",
        )
        query(
            f'BEGIN; REVOKE ALL ON DATABASE "{db}" FROM PUBLIC; ALTER DATABASE "{db}" ALLOW_CONNECTIONS true; COMMIT;'
        )
    require(
        query(
            f"SELECT count(*) FROM pg_database AS d WHERE datallowconn AND datname<>'{db}' "
            f"AND has_database_privilege('{name}',d.oid,'CONNECT');"
        )
        == "0",
        "database_cross_access",
    )
    require(query(grants) == "t", "database_grants")
    return {
        "host": "/run/heming/postgres",
        "user": name,
        "dbname": db,
        "password": s.password("db-role"),
        "role_oid": role,
        "database_oid": database,
    }


def _dbname(s: Session) -> str:
    name = s.request.services["postgres"].database
    require(
        name
        and re.fullmatch("[A-Za-z_][A-Za-z0-9_]{0,62}", name)
        and name not in {"postgres", "template0", "template1"},
        "database_name",
    )
    return str(name)


def _address(s: Session, *, consumer_view: bool = False, admin: bool = False) -> Json:
    spec = s.request.services["postgres"]
    if spec.socket_dir:
        return {
            "host": "/run/heming/postgres"
            if consumer_view
            else str(PG_ROUTE)
            if spec.installation_id
            else spec.socket_dir
        }
    raw = (
        spec.admin_endpoint
        if admin
        else spec.endpoint
        if consumer_view
        else consumer(s, "postgres")
    )
    require(raw, "missing_database_endpoint")
    url = urlsplit(str(raw))
    require(
        url.scheme == "postgresql" and url.port and url.hostname,
        "invalid_database_endpoint",
    )
    result: Json = {"host": url.hostname, "port": url.port, "sslmode": "verify-full"}
    if spec.trust_ref:
        result["sslrootcert"] = (
            "/run/heming/trust/" + spec.trust_ref
            if consumer_view
            else str(s.trust("postgres"))
        )
    else:
        result["sslrootcert"] = "system"
    return result


def _query(settings: Json, statement: str) -> str:
    import psycopg

    try:
        return _execute(settings, statement)
    except psycopg.Error as error:
        diagnostic = str(error).lower()
        if "certificate" in diagnostic:
            raise Blocked("database_trust") from None
        if (
            "authentication failed" in diagnostic
            or "no pg_hba.conf entry" in diagnostic
        ):
            raise Blocked("database_access_denied") from None
        if "invalid response" in diagnostic or "does not support ssl" in diagnostic:
            raise Blocked("database_protocol") from None
        if isinstance(error, psycopg.OperationalError):
            raise Blocked("database_unreachable", retryable=True) from None
        raise Blocked("database_query") from None


def _execute(settings: Json, statement: str) -> str:
    import psycopg

    with psycopg.connect(
        **settings,
        autocommit=True,
        gssencmode="disable",
        connect_timeout=8,
        options="-c statement_timeout=12000 -c search_path=pg_catalog",
    ) as db:
        cursor = db.execute(statement)
        if not cursor.description:
            return ""
        row = cursor.fetchone()
        return (
            "|".join(
                ("t" if v else "f") if isinstance(v, bool) else str(v) for v in row
            )
            if row
            else ""
        )


def _administrator(s: Session) -> Callable[[str], str]:
    spec = s.request.services["postgres"]
    if spec.socket_dir and spec.installation_id:
        return _pg
    user = s.inputs("postgres").get("admin", {})
    require(
        all(
            isinstance(user.get(k), str) and user[k]
            for k in ("username", "password", "dbname")
        ),
        "database_admin",
    )
    settings = dict(
        _address(s, admin=True),
        user=user["username"],
        password=user["password"],
        dbname=user["dbname"],
    )
    return lambda query: _query(settings, query)


def _existing(s: Session) -> Json:
    grant = s.inputs("postgres")
    require(
        grant.get("dbname") == _dbname(s)
        and all(
            isinstance(grant.get(k), str) and grant[k] for k in ("user", "password")
        ),
        "database_login",
    )
    account = {k: grant[k] for k in ("user", "password", "dbname")}
    proof = _query(
        {**_address(s), **account},
        """
        SELECT r.oid, d.oid, r.rolcanlogin AND NOT (r.rolsuper OR r.rolcreatedb OR
            r.rolcreaterole OR r.rolreplication OR r.rolbypassrls OR EXISTS
            (SELECT FROM pg_auth_members WHERE member=r.oid)),
            d.datdba=r.oid AND NOT EXISTS
                (SELECT FROM aclexplode(coalesce(d.datacl,acldefault('d',d.datdba))) a WHERE a.grantee<>r.oid),
            NOT EXISTS(SELECT FROM pg_database x WHERE x.datallowconn AND x.oid<>d.oid
                AND has_database_privilege(current_user,x.oid,'CONNECT'))
        FROM pg_roles r, pg_database d
        WHERE r.rolname=current_user AND d.datname=current_database()
    """,
    )
    fields = proof.split("|")
    require(len(fields) == 5 and fields[2] == "t", "database_role_privilege")
    require(fields[3] == "t", "database_owner")
    require(fields[4] == "t", "database_cross_access")
    s.observe("db-role", fields[0], secret=True, attributes=account["user"])
    s.observe("database", fields[1], parent=fields[0], attributes=account["dbname"])
    return {
        **_address(s, consumer_view=True),
        **account,
        "role_oid": fields[0],
        "database_oid": fields[1],
    }


def check(s: Session, *, role_prefix: str = DEFAULT_ROLE_PREFIX) -> None:
    """Verify target authority or consumer role without creating a role or database.

    Parameters
    ----------
    s
        Active session with ``"postgres"`` selected.
    role_prefix
        Lowercase identifier prefix for managed PostgreSQL role names.
    """
    require("postgres" in s.services, "missing_database_service")
    previous = s.service
    s.service = "postgres"
    try:
        _dbname(s)
        if s.existing:
            _existing(s)
            return
        query = _administrator(s)
        require(
            query(
                "SELECT rolsuper OR (rolcreatedb AND rolcreaterole) FROM pg_roles WHERE rolname=current_user"
            )
            == "t",
            "database_admin_permission",
        )
        name = _role_name(s.paths.registration_id, role_prefix)
        db = _dbname(s)
        for key, query_text in (
            ("db-role", f"SELECT oid FROM pg_roles WHERE rolname='{name}'"),
            ("database", f"SELECT oid FROM pg_database WHERE datname='{db}'"),
        ):
            observed = query(query_text)
            row = s.lookup(key)
            require(
                not observed or (row and row[1] in (None, observed)),
                "ownership_conflict",
            )
        require(
            query(
                f"SELECT count(*) FROM pg_database d WHERE datallowconn AND datname<>'{db}' "
                "AND EXISTS (SELECT FROM aclexplode(coalesce(datacl,acldefault('d',datdba))) AS a "
                "WHERE a.grantee=0 AND a.privilege_type='CONNECT')"
            )
            == "0",
            "database_cross_access",
        )
    finally:
        s.service = previous


def retire(s: Session, *, role_prefix: str = DEFAULT_ROLE_PREFIX) -> None:
    """Disable one drained registration's database login while preserving data.

    Parameters
    ----------
    s
        Closeout session.
    role_prefix
        Lowercase identifier prefix for managed PostgreSQL role names.
    """
    name = _role_name(s.paths.registration_id, role_prefix)
    query: Callable[[str], str] = _pg
    previous = s.service
    if "postgres" in s.services:
        s.service = "postgres"
        if s.existing:
            s.detach("db-role")
            s.service = previous
            return
        query = _administrator(s)
    elif not s.service:
        s.service = "postgres"

    def revoke() -> None:
        row = s.lookup("db-role")
        require(
            row
            and row[1] == query(f"SELECT oid FROM pg_roles WHERE rolname='{name}';"),
            "database_role_identity",
        )
        if query(f"SELECT rolcanlogin FROM pg_roles WHERE rolname='{name}';") == "t":
            query(f"ALTER ROLE {name} NOLOGIN;")
        query(
            f"SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity WHERE usename='{name}';"
        )
        require(
            query(f"SELECT count(*) FROM pg_stat_activity WHERE usename='{name}';")
            == "0",
            "database_connections",
        )

    try:
        s.revoke("db-role", revoke)
    finally:
        s.service = previous
