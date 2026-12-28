"""Run-scoped SQLAlchemy Core persistence for the Heming run manager."""

from __future__ import annotations

import contextlib
import copy
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
import threading
import uuid
from collections.abc import Callable, Iterator
from dataclasses import asdict
from pathlib import Path
from typing import Any

import sqlalchemy as sa
from sqlalchemy.engine import Connection, Engine

from heming.mgr.config import ServeConfig
from heming.mgr.sockets import utc_now_iso

type Record = dict[str, Any]
type Resources = dict[str, dict[str, Record]]

_VERSION = 1
_metadata = sa.MetaData()
_schema = sa.Table(
    "heming_manager_schema",
    _metadata,
    sa.Column("version", sa.Integer, primary_key=True),
)
_runs = sa.Table(
    "heming_manager_runs",
    _metadata,
    sa.Column("run_id", sa.String, primary_key=True),
    sa.Column("identity", sa.String, nullable=False, unique=True),
    sa.Column("fingerprint", sa.String, nullable=False),
    sa.Column("generation", sa.BigInteger, nullable=False),
    sa.Column("revision", sa.BigInteger, nullable=False),
    sa.Column("sequence", sa.BigInteger, nullable=False),
    sa.Column("resources_digest", sa.String, nullable=False),
    sa.Column("documents_digest", sa.String, nullable=False),
)


def _run_key() -> sa.Column[str]:
    return sa.Column(
        "run_id",
        sa.String,
        sa.ForeignKey(_runs.c.run_id, ondelete="CASCADE"),
        primary_key=True,
    )


_resources = sa.Table(
    "heming_manager_resources",
    _metadata,
    _run_key(),
    sa.Column("kind", sa.String, primary_key=True),
    sa.Column("key", sa.String, primary_key=True),
    sa.Column("data", sa.JSON, nullable=False),
)
_owners = sa.Table(
    "heming_manager_resource_owners",
    _metadata,
    _run_key(),
    sa.Column("resource_id", sa.String, primary_key=True),
    sa.Column("lease_id", sa.String, nullable=False),
)
_documents = sa.Table(
    "heming_manager_documents",
    _metadata,
    _run_key(),
    sa.Column("kind", sa.String, primary_key=True),
    sa.Column("key", sa.String, primary_key=True),
    sa.Column("revision", sa.BigInteger, nullable=False),
    sa.Column("data", sa.JSON, nullable=False),
    sa.Column("digest", sa.String, nullable=False),
)
_JOURNAL_VERSION = "pool-v1:"
type DocumentIndex = dict[tuple[str, str], tuple[int, str]]
_journal = sa.Table(
    "heming_pool_document_journal",
    _metadata,
    _run_key(),
    sa.Column("revision", sa.BigInteger, primary_key=True),
    sa.Column("previous", sa.String, nullable=False),
    sa.Column("changes", sa.JSON, nullable=False),
)
_operations = sa.Table(
    "heming_manager_operations",
    _metadata,
    _run_key(),
    sa.Column("operation", sa.String, primary_key=True),
    sa.Column("revision", sa.BigInteger, nullable=False),
    sa.Column("sequence", sa.BigInteger, nullable=False),
    sa.UniqueConstraint("run_id", "revision"),
)
_events = sa.Table(
    "heming_manager_events",
    _metadata,
    _run_key(),
    sa.Column("sequence", sa.BigInteger, primary_key=True),
    sa.Column("operation", sa.String, nullable=False),
    sa.Column("data", sa.JSON, nullable=False),
    sa.ForeignKeyConstraint(
        ["run_id", "operation"],
        [_operations.c.run_id, _operations.c.operation],
        ondelete="CASCADE",
    ),
)


class StorageError(RuntimeError):
    """Manager storage is unavailable or could not be verified."""


def _digest(data: object) -> str:
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, allow_nan=False).encode()
    ).hexdigest()


def _private(path: Path, *, directory: bool = False) -> None:
    info = path.lstat()
    kind = (
        stat.S_ISDIR(info.st_mode)
        if directory
        else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    )
    if not kind or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise StorageError("Unsafe manager state file or directory")


def _replace(path: Path, data: Record) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as file:
        tmp = Path(file.name)
        try:
            json.dump(data, file, sort_keys=True)
            file.flush()
            os.fsync(file.fileno())
            os.replace(tmp, path)
            fd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


def _engine(config: ServeConfig, database: Path) -> Engine:
    if config.state_store.backend == "sqlite":
        url = sa.URL.create("sqlite+pysqlite", database=str(database))
        engine = sa.create_engine(
            url,
            hide_parameters=True,
            connect_args={"timeout": 0.6, "autocommit": False},
        )

        @sa.event.listens_for(engine, "connect")
        def _foreign_keys(dbapi: Any, _: object) -> None:
            dbapi.autocommit = True
            dbapi.execute("PRAGMA foreign_keys=ON")
            dbapi.autocommit = False

        return engine

    pg = sa.make_url(config.state_store.read_dsn()).set(drivername="postgresql+psycopg")
    try:
        return sa.create_engine(
            pg,
            hide_parameters=True,
            pool_timeout=2,
            connect_args={
                "connect_timeout": 3,
                "options": "-c lock_timeout=750ms -c statement_timeout=2500ms -c idle_in_transaction_session_timeout=5000",
            },
        )
    except ImportError:
        raise StorageError(
            "Install the postgres extra with Psycopg 3 to use PostgreSQL"
        ) from None


class ManagerStore:
    """Bind a private run to one database and one active writer.

    Parameters
    ----------
    run_dir
        Host directory containing the private binding and derived exports.
    config
        Validated host configuration. Token values are excluded from identity.
    events_log_path
        Optional override of the resource event export for standalone schedulers.
    pool_documents
        Verify or upgrade the private host pool document journal on open.
    """

    def __init__(
        self,
        run_dir: Path,
        config: ServeConfig,
        *,
        events_log_path: Path | None = None,
        pool_documents: bool = False,
    ) -> None:
        self.run_id = config.run_id
        self.backend = config.state_store.backend
        self._root = run_dir / "manager-state"
        self._db = self._root / "manager.sqlite3"
        self._binding = self._root / "binding.json"
        self._intent = self._root / "uncertain.json"
        self._path = events_log_path or run_dir / "resource-events.jsonl"
        self._fd = -1
        self._guard = threading.RLock()
        self._session: Connection | None = None
        self._engine: Engine
        self._failed = False
        self._pool_documents = pool_documents
        self._document_root = ""
        self._document_index: DocumentIndex = {}
        self._previous: Resources = {}
        self._allocations: dict[str, str] = {}
        self._exported = self._offset = 0
        self._fault: Callable[[str], None] = lambda _: None
        try:
            if run_dir.is_symlink():
                raise StorageError("Unsafe manager run directory")
            self._root.mkdir(mode=0o700, parents=True, exist_ok=True)
            _private(self._root, directory=True)
            self._fd = os.open(self._root, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise StorageError("Run already owned by another manager") from None
            self._open(config)
        except BaseException as exc:
            self.close()
            if isinstance(exc, StorageError) or not isinstance(exc, Exception):
                raise
            raise StorageError(
                f"Cannot verify {self.backend} manager storage. Check database access and schema"
            ) from None

    def _open(self, config: ServeConfig) -> None:
        settings = asdict(config)
        settings.pop("state_store")
        for field in ("websearch_state_dir", "websearch_instance_id"):
            if settings[field] is None:
                settings.pop(field)
        if config.host_binding:
            settings["host_binding"] = config.host_binding.get("registration")
            for section in ("task_revision", "task_runtime", "worker_accounts"):
                if section in config.host_binding:
                    settings[section] = config.host_binding[section]
        else:
            settings.pop("host_binding")
        settings["agent_tokens"] = sorted(config.agent_tokens)
        previous_pool_fingerprints: set[str] = set()
        if self._pool_documents:
            previous_pool_fingerprints.add(_digest(settings))
            if config.admin_token_sha256 is None:
                previous_pool_fingerprints.add(
                    _digest(
                        {k: v for k, v in settings.items() if k != "admin_token_sha256"}
                    )
                )
            for policy_field in (
                "monitor_interval_s",
                "recovery_clean_scans",
                "external_busy_cooldown_s",
            ):
                settings.pop(policy_field, None)
        expected = {
            "run_id": self.run_id,
            "backend": self.backend,
            "fingerprint": _digest(settings),
        }
        manifest = self._root.parent / "run-manifest.json"
        info = json.loads(manifest.read_bytes()) if manifest.exists() else {}
        if info.get("run_id", self.run_id) != self.run_id:
            raise StorageError("Foreign run manifest")
        if self._binding.exists() or self._binding.is_symlink():
            _private(self._binding)
            binding = json.loads(self._binding.read_bytes())
            if (
                config.admin_token_sha256 is None
                and binding["fingerprint"] not in previous_pool_fingerprints
                and binding["fingerprint"] != expected["fingerprint"]
            ):
                settings.pop("admin_token_sha256", None)
                expected["fingerprint"] = _digest(settings)
            if (
                any(
                    binding[k] != v
                    and not (
                        k == "fingerprint" and binding[k] in previous_pool_fingerprints
                    )
                    for k, v in expected.items()
                )
                or type(binding["ready"]) is not bool
            ):
                raise StorageError("Run, backend or configuration mismatch")
        else:
            legacy = self._root.parent / "operator-notices.json"
            if (
                any(self._root.iterdir())
                or legacy.exists()
                or legacy.is_symlink()
                or self._path.exists()
                or info.get("service") == "heming-run-mgr"
            ):
                raise StorageError(
                    "Prior manager activity without storage binding. Preserve this run"
                )
            binding = {**expected, "identity": uuid.uuid4().hex, "ready": False}
            _replace(self._binding, binding)
        self._identity = binding["identity"]
        established = binding["ready"]
        if self.backend == "sqlite":
            if not established and not self._db.exists() and not self._db.is_symlink():
                self._db.touch(mode=0o600, exist_ok=False)
            if not self._db.exists():
                raise StorageError("Missing SQLite manager database")
            for item in self._root.glob("manager.sqlite3*"):
                _private(item)
            self._inode = self._db.stat().st_ino
        self._engine = _engine(config, self._db)
        if self.backend == "postgresql":
            self._session = self._engine.connect().execution_options(
                isolation_level="AUTOCOMMIT"
            )
            self._pid = self._session.scalar(sa.select(sa.func.pg_backend_pid()))
            key = int.from_bytes(
                hashlib.sha256(("heming-run-mgr/" + self.run_id).encode()).digest()[:8],
                signed=True,
            )
            if not self._session.scalar(sa.select(sa.func.pg_try_advisory_lock(key))):
                raise StorageError("Run already owned by another manager")
        with self._engine.begin() as conn:
            if self._session is not None:
                conn.execute(sa.select(sa.func.pg_advisory_xact_lock(482179123461)))
            names = set(sa.inspect(conn).get_table_names())
            if not names.intersection(_metadata.tables) and not established:
                _metadata.create_all(conn)
                conn.execute(_schema.insert().values(version=_VERSION))
            elif not (set(_metadata.tables) - {_journal.name}).issubset(
                names
            ) or conn.scalars(sa.select(_schema.c.version)).all() != [_VERSION]:
                raise StorageError("Missing or unsupported manager schema")
            row = (
                conn.execute(
                    sa.select(_runs).where(self._scope(_runs)).with_for_update()
                )
                .mappings()
                .one_or_none()
            )
            if row is None:
                if established:
                    raise StorageError("Original manager run is missing")
                self.generation, self.revision, self.sequence = 1, 0, 0
                conn.execute(
                    _runs.insert().values(
                        run_id=self.run_id,
                        identity=self._identity,
                        fingerprint=expected["fingerprint"],
                        generation=1,
                        revision=0,
                        sequence=0,
                        resources_digest=_digest([{}, {}]),
                        documents_digest=_digest([]),
                    )
                )
            else:
                if row["identity"] != self._identity or row["fingerprint"] not in (
                    binding["fingerprint"],
                    expected["fingerprint"],
                ):
                    raise StorageError("Manager database identity mismatch")
                self.generation = row["generation"] + 1
                self.revision, self.sequence = row["revision"], row["sequence"]
                self._restore(conn, row["resources_digest"])
                if (
                    not self._pool_documents
                    and self._documents_digest(conn) != row["documents_digest"]
                ):
                    raise StorageError("Incomplete manager document history")
                conn.execute(
                    _runs.update()
                    .where(self._scope(_runs))
                    .values(
                        generation=self.generation, fingerprint=expected["fingerprint"]
                    )
                )
            if self._intent.exists():
                _private(self._intent)
                attempt = json.loads(self._intent.read_bytes())
                result = conn.scalar(
                    sa.select(_operations.c.revision).where(
                        self._scope(_operations),
                        _operations.c.operation == attempt["operation"],
                    )
                )
                if (result or attempt["predecessor"]) != self.revision:
                    raise StorageError("Cannot reconcile uncertain manager write")
            if self._pool_documents:
                root = row["documents_digest"] if row else _digest([])
                if root.startswith(_JOURNAL_VERSION):
                    self._document_index = self._audit_journal(conn, root)
                    self._document_root = root
                else:
                    self._seed_journal(conn, root)
        self._intent.unlink(missing_ok=True)
        if not established or binding["fingerprint"] != expected["fingerprint"]:
            _replace(self._binding, {**binding, **expected, "ready": True})
        self._repair_export()

    def _scope(self, table: sa.Table) -> sa.ColumnElement[bool]:
        return table.c.run_id == self.run_id

    def _restore(self, conn: Connection, digest: str) -> None:
        for row in conn.execute(sa.select(_resources).where(self._scope(_resources))):
            self._previous.setdefault(row.kind, {})[row.key] = row.data
        for row in conn.execute(sa.select(_owners).where(self._scope(_owners))):
            self._allocations[row.resource_id] = row.lease_id
        if _digest([self._previous, self._allocations]) != digest:
            raise StorageError("Corrupt resource records")
        count = conn.scalar(
            sa.select(sa.func.count())
            .select_from(_operations)
            .where(self._scope(_operations))
        )
        if count != self.revision:
            raise StorageError("Incomplete manager history")

    def _verify(self, conn: Connection, *, write: bool) -> None:
        if self._session is not None:
            if (
                self._session.invalidated
                or self._session.scalar(sa.select(sa.func.pg_backend_pid()))
                != self._pid
            ):
                raise StorageError("Lost PostgreSQL ownership")
        elif self._db.lstat().st_ino != self._inode:
            raise StorageError("Manager database replaced")
        stmt = sa.select(
            _runs.c.identity,
            _runs.c.generation,
            _runs.c.revision,
            _runs.c.documents_digest,
        ).where(self._scope(_runs))
        found = conn.execute(stmt.with_for_update() if write else stmt).one_or_none()
        if (
            found is None
            or found[:3] != (self._identity, self.generation, self.revision)
            or (self._pool_documents and found.documents_digest != self._document_root)
        ):
            raise StorageError("Lost manager ownership or stale state revision")

    @contextlib.contextmanager
    def _transaction(self, *, write: bool = False) -> Iterator[Connection]:
        with self._guard:
            if self._failed or self._fd < 0:
                raise StorageError(
                    "Storage unavailable. Restart and reconcile the original run"
                )
            try:
                with self._engine.begin() as conn:
                    self._verify(conn, write=write)
                    yield conn
            except Exception:  # noqa: BLE001
                self._failed = True
                raise StorageError(
                    "Storage unavailable. Restart and reconcile the original run"
                ) from None

    def check(self) -> None:
        """Verify database availability and current ownership for readiness."""
        with self._transaction():
            pass

    def status(self) -> Record:
        """Return only non-secret storage evidence for the administrator."""
        with self._guard:
            self.check()
            return {
                "backend": self.backend,
                "ready": True,
                "generation": self.generation,
                "revision": self.revision,
                "export_lag": self.sequence - self._exported,
            }

    def _commit(
        self,
        change: Callable[[Connection], None],
        events: list[Record],
        *,
        committed: Callable[[], None] | None = None,
    ) -> None:
        operation = uuid.uuid4().hex
        entries = [
            {**event, "seq": self.sequence + i} for i, event in enumerate(events, 1)
        ]
        revision = self.revision + 1
        sequence = self.sequence + len(entries)
        uncertain = False
        try:
            with self._transaction(write=True) as conn:
                change(conn)
                conn.execute(
                    _operations.insert().values(
                        run_id=self.run_id,
                        revision=revision,
                        sequence=sequence,
                        operation=operation,
                    )
                )
                if entries:
                    conn.execute(
                        _events.insert(),
                        [
                            {
                                "run_id": self.run_id,
                                "operation": operation,
                                "sequence": e["seq"],
                                "data": e,
                            }
                            for e in entries
                        ],
                    )
                conn.execute(
                    _runs.update()
                    .where(self._scope(_runs))
                    .values(revision=revision, sequence=sequence)
                )
                self._fault("before_commit")
                uncertain = True
            self._fault("after_commit")
        except Exception:  # noqa: BLE001
            self._failed = True
            if uncertain:
                with contextlib.suppress(OSError):
                    _replace(
                        self._intent,
                        {"operation": operation, "predecessor": self.revision},
                    )
            raise StorageError(
                "Manager write failed. Restart to verify the committed outcome"
            ) from None
        self.revision, self.sequence = revision, sequence
        if committed is not None:
            committed()
        if entries:
            try:
                if (
                    self._exported != entries[0]["seq"] - 1
                    or self._path.stat().st_size != self._offset
                ):
                    self._repair_export()
                else:
                    self._append(entries)
            except (OSError, StorageError):
                pass

    def load_resources(self) -> Resources:
        """Return the verified scheduler view from the last committed revision."""
        with self._guard:
            self.check()
            return copy.deepcopy(self._previous)

    def save_resources(
        self, records: Resources, owners: dict[str, str], events: list[Record]
    ) -> None:
        """Commit changed scheduler rows, exclusive resource claims, and audit events together."""
        current = {group: rows for group, rows in records.items() if rows}

        def write(conn: Connection) -> None:
            for kind in current.keys() | self._previous.keys():
                before, after = self._previous.get(kind, {}), current.get(kind, {})
                changed = [key for key in before if before[key] != after.get(key)]
                if changed:
                    conn.execute(
                        _resources.delete().where(
                            self._scope(_resources),
                            _resources.c.kind == kind,
                            _resources.c.key.in_(changed),
                        )
                    )
                inserts = [
                    {"run_id": self.run_id, "kind": kind, "key": k, "data": v}
                    for k, v in after.items()
                    if v != before.get(k)
                ]
                if inserts:
                    conn.execute(_resources.insert(), inserts)
            if owners != self._allocations:
                conn.execute(_owners.delete().where(self._scope(_owners)))
                if owners:
                    conn.execute(
                        _owners.insert(),
                        [
                            {
                                "run_id": self.run_id,
                                "resource_id": rid,
                                "lease_id": lease,
                            }
                            for rid, lease in owners.items()
                        ],
                    )
            conn.execute(
                _runs.update()
                .where(self._scope(_runs))
                .values(resources_digest=_digest([current, owners]))
            )

        with self._guard:
            if current != self._previous or owners != self._allocations or events:
                self._commit(write, events)
                self._previous, self._allocations = (
                    copy.deepcopy(current),
                    owners.copy(),
                )

    def _scan_documents(
        self, conn: Connection, *, pending: bool = False
    ) -> DocumentIndex:
        index: DocumentIndex = {}
        for row in conn.execute(sa.select(_documents).where(self._scope(_documents))):
            if _digest(
                row.data
            ) != row.digest or not 1 <= row.revision <= self.revision + int(pending):
                raise StorageError("Corrupt manager document")
            index[row.kind, row.key] = row.revision, row.digest
        return index

    @staticmethod
    def _entries(index: DocumentIndex) -> list[list[Any]]:
        return [[*key, *index[key]] for key in sorted(index)]

    def _documents_digest(self, conn: Connection) -> str:
        return _digest(self._entries(self._scan_documents(conn, pending=True)))

    def _journal_root(
        self, previous: str, revision: int, changes: list[list[Any]]
    ) -> str:
        return _JOURNAL_VERSION + _digest(
            [_JOURNAL_VERSION, self._identity, previous, revision, changes]
        )

    def _append_journal(
        self, conn: Connection, revision: int, updates: DocumentIndex
    ) -> str:
        changes = self._entries(updates)
        root = self._journal_root(self._document_root, revision, changes)
        conn.execute(
            _journal.insert().values(
                run_id=self.run_id,
                revision=revision,
                previous=self._document_root,
                changes=changes,
            )
        )
        conn.execute(
            _runs.update().where(self._scope(_runs)).values(documents_digest=root)
        )
        return root

    def _seed_journal(self, conn: Connection, legacy_root: str) -> None:
        index = self._scan_documents(conn)
        if _digest(self._entries(index)) != legacy_root:
            raise StorageError("Incomplete manager document history")
        _journal.create(conn, checkfirst=True)
        if (
            conn.scalar(
                sa.select(_journal.c.revision).where(self._scope(_journal)).limit(1)
            )
            is not None
        ):
            raise StorageError("Ambiguous pool document history")
        self._document_root = self._append_journal(conn, self.revision, index)
        self._document_index = index

    def _audit_journal(self, conn: Connection, expected: str) -> DocumentIndex:
        index: DocumentIndex = {}
        root = ""
        for row in conn.execute(
            sa.select(_journal)
            .where(self._scope(_journal))
            .order_by(_journal.c.revision)
        ):
            if row.previous != root or not 0 <= row.revision <= self.revision:
                raise StorageError("Broken pool document journal")
            for kind, key, revision, digest in row.changes:
                if not 1 <= revision <= row.revision or (
                    root and revision != row.revision
                ):
                    raise StorageError("Invalid pool document revision")
                index[kind, key] = revision, digest
            root = self._journal_root(root, row.revision, row.changes)
        if root != expected or index != self._scan_documents(conn):
            raise StorageError("Incomplete pool document history")
        return index

    def audit_documents(self) -> None:
        """Verify the complete stored document set against durable evidence."""
        with self._transaction() as conn:
            if self._pool_documents:
                if (
                    self._audit_journal(conn, self._document_root)
                    != self._document_index
                ):
                    raise StorageError("Stale pool document index")
            elif self._documents_digest(conn) != conn.scalar(
                sa.select(_runs.c.documents_digest).where(self._scope(_runs))
            ):
                raise StorageError("Incomplete manager document history")

    def _read_document(self, conn: Connection, kind: str, key: str) -> Record | None:
        row = conn.execute(
            sa.select(_documents).where(
                self._scope(_documents),
                _documents.c.kind == kind,
                _documents.c.key == key,
            )
        ).one_or_none()
        if self._pool_documents and self._document_index.get((kind, key)) != (
            None if row is None else (row.revision, row.digest)
        ):
            raise StorageError("Unexpected pool document or revision")
        if row is None:
            return None
        if _digest(row.data) != row.digest:
            raise StorageError("Corrupt manager document")
        return dict(row.data)

    def document(self, kind: str, key: str) -> Record | None:
        """Read and verify one document within this run."""
        with self._transaction() as conn:
            return self._read_document(conn, kind, key)

    def documents(self, kind: str) -> dict[str, Record]:
        """Read all records of one kind from this run in commit order."""
        with self._transaction() as conn:
            result = {}
            for row in conn.execute(
                sa.select(_documents)
                .where(self._scope(_documents), _documents.c.kind == kind)
                .order_by(_documents.c.revision, _documents.c.key)
            ):
                if _digest(row.data) != row.digest:
                    raise StorageError("Corrupt manager document")
                if self._pool_documents and self._document_index.get(
                    (kind, row.key)
                ) != (row.revision, row.digest):
                    raise StorageError("Unexpected pool document or revision")
                result[row.key] = row.data
            if self._pool_documents and len(result) != sum(
                k == kind for k, _ in self._document_index
            ):
                raise StorageError("Missing pool document")
            return result

    def put_documents(
        self, records: dict[tuple[str, str], Record], event: str, **fields: Any
    ) -> None:
        """Commit a set of keyed records and one sanitized event atomically."""
        updates: DocumentIndex = {}
        root = ""

        def write(conn: Connection) -> None:
            nonlocal root
            for (kind, key), value in records.items():
                if self._pool_documents:
                    previous = self._read_document(conn, kind, key)
                    if kind == "settled" and previous is not None and previous != value:
                        raise StorageError("Conflicting settlement evidence")
                digest = _digest(value)
                updates[kind, key] = self.revision + 1, digest
                conn.execute(
                    _documents.delete().where(
                        self._scope(_documents),
                        _documents.c.kind == kind,
                        _documents.c.key == key,
                    )
                )
                conn.execute(
                    _documents.insert().values(
                        run_id=self.run_id,
                        kind=kind,
                        key=key,
                        revision=self.revision + 1,
                        data=value,
                        digest=digest,
                    )
                )
            if self._pool_documents:
                root = self._append_journal(conn, self.revision + 1, updates)
                return
            conn.execute(
                _runs.update()
                .where(self._scope(_runs))
                .values(documents_digest=self._documents_digest(conn))
            )

        def publish() -> None:
            self._document_root = root
            self._document_index.update(updates)

        with self._guard:
            self._commit(
                write,
                [dict(ts=utc_now_iso(), event=event, run_id=self.run_id, **fields)],
                committed=publish if self._pool_documents else None,
            )

    def _history(self) -> list[Record]:
        with self._transaction() as conn:
            records = list(
                conn.scalars(
                    sa.select(_events.c.data)
                    .where(self._scope(_events))
                    .order_by(_events.c.sequence)
                )
            )
            if len(records) != self.sequence or any(
                e["seq"] != i for i, e in enumerate(records, 1)
            ):
                raise StorageError("Incomplete manager audit history")
            return records

    def lifecycle(self) -> list[Record]:
        """Read lifecycle transitions directly from the ordered SQL journal."""
        return [
            e
            for e in self._history()
            if e.get("run_id") == self.run_id
            and (
                e["event"] in ("run_initialized", "run_stopped")
                or e["event"].startswith("lifecycle_")
            )
        ]

    @contextlib.contextmanager
    def _export_file(self) -> Iterator[Any]:
        fd = os.open(
            self._path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o640
        )
        with os.fdopen(fd, "r+b") as stream:
            meta = os.fstat(fd)
            if (
                meta.st_nlink != 1
                or not stat.S_ISREG(meta.st_mode)
                or meta.st_uid != os.geteuid()
            ):
                raise StorageError("Unsafe event export")
            yield stream

    def _append(self, records: list[Record]) -> None:
        self._fault("before_export")
        with self._export_file() as out:
            out.seek(0, os.SEEK_END)
            if out.tell() != self._offset:
                raise StorageError("Event export changed during append")
            for record in records:
                out.write((json.dumps(record, sort_keys=True) + "\n").encode())
            out.flush()
            self._fault("after_append")
            self._offset = out.tell()
            self._exported = self.sequence

    def _repair_export(self) -> None:
        history = self._history()
        index = 0
        with self._export_file() as out:
            while line := out.readline():
                expected = (
                    (json.dumps(history[index], sort_keys=True) + "\n").encode()
                    if index < len(history)
                    else b""
                )
                if not line.endswith(b"\n") and expected.startswith(line):
                    out.truncate(out.tell() - len(line))
                    break
                if line != expected:
                    raise StorageError(
                        "Conflicting resource event export. Preserve it for inspection"
                    )
                index += 1
            self._offset = out.seek(0, os.SEEK_END)
        self._exported = index
        self._append(history[index:])

    def flush_export(self) -> None:
        """Verify all committed events reached disk before clean shutdown."""
        with self._guard:
            self._repair_export()
            with self._export_file() as out:
                os.fsync(out.fileno())

    def discard_canary(self) -> None:
        """Remove only an isolated canary's rows while still owning its writer lock."""
        if not re.fullmatch(
            r"canary-[0-9a-f]{16}", self.run_id
        ) or not self._root.parent.name.startswith(self.run_id + "-"):
            raise StorageError("Not an isolated canary")
        with self._transaction(write=True) as conn:
            conn.execute(_runs.delete().where(self._scope(_runs)))
        self.close()

    def close(self) -> None:
        """Release the writer session, connection pool and directory lock."""
        with self._guard:
            if self._session is not None:
                with contextlib.suppress(Exception):
                    self._session.invalidate()
                    self._session.close()
                self._session = None
            if hasattr(self, "_engine"):
                self._engine.dispose()
            if self._fd >= 0:
                os.close(self._fd)
                self._fd = -1
