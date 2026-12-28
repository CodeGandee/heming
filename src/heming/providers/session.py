"""Run-scoped reconciliation, write-ahead intents, and protected state."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import secrets
import socket
import sqlite3
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .chat_admin import Gateway

from heming.plugins import (
    EP_CLI_SUPPORT,
    EP_PROVIDERS,
    ExtensionRef,
    PluginError,
    PluginRegistry,
    managed_registry,
    using_registry,
)
from heming.support import (
    REFERENCE_BRANCH,
    TEST_ACCOUNT,
    Agent,
    Failure,
    PeerDescriptor,
    Receipt,
    Request,
    Resource,
    revision_for,
)
from heming.support_installation import ENV_PREFIX, REGISTRATIONS

type Json = dict[str, Any]

CONTROL_SOCKET = "/run/heming-support.sock"


class Blocked(Exception):
    """A failed precondition with a safe, stable diagnostic code."""

    def __init__(
        self,
        code: str,
        *,
        retryable: bool = False,
        job_id: str | None = None,
        owner: str | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable
        self.job_id = job_id
        self.owner = owner


class Missing(Exception):
    """An inspection reached a prerequisite that has yet to be created."""


def require(condition: object, code: str) -> None:
    """Enforce a precondition without printing provider data.

    Parameters
    ----------
    condition
        Required observation.
    code
        Stable failure name.
    """
    if not condition:
        raise Blocked(code)


def sha(data: bytes) -> str:
    """Compute SHA-256.

    Parameters
    ----------
    data
        Bytes to digest.

    Returns
    -------
    str
        Lowercase hex digest.
    """
    return hashlib.sha256(data).hexdigest()


def private_write(path: Path, content: bytes) -> None:
    """Publish a private file without exposing a partial write.

    Parameters
    ----------
    path
        Destination in a trusted, restricted directory.
    content
        Exact file bytes to write atomically.
    """
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        file.write(content)
        file.flush()
        os.fsync(file.fileno())
    os.replace(file.name, path)


def supervisor(*arguments: str, registration: str = "") -> Json:
    """Call the private container supervisor.

    Parameters
    ----------
    arguments
        Validated supervisor operation and optional service and revision.
    registration
        Optional opaque registration identifier.

    Returns
    -------
    dict of str to Any
        Versioned supervisor response.
    """
    try:
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(110)
            conn.connect(CONTROL_SOCKET)
            conn.sendall(
                json.dumps(
                    {
                        "schema_version": 1,
                        "registration": registration,
                        "args": arguments,
                    }
                ).encode()
            )
            conn.shutdown(socket.SHUT_WR)
            result: Json = json.loads(conn.makefile("rb").read(1048576))
    except (OSError, ValueError):
        raise Blocked("supervisor_unavailable", retryable=True) from None
    require(result["schema_version"] == 1, "supervisor_version")
    require(not result.get("error_code"), "supervisor_rejected")
    return result


@dataclass(frozen=True)
class Paths:
    """Private support-container layout."""

    data: Path
    request: Path
    registration_id: str
    run_dir: Path
    generation: int = 1
    revision: str = ""
    service_names: frozenset[str] | None = None
    registry: PluginRegistry | None = None

    @classmethod
    def selected(cls, registration: str, *, cli: bool = False) -> Paths:
        """Check the immutable operator-staged namespace before opening its journal.

        Parameters
        ----------
        registration
            Explicit opaque registration ID, never a host path.
        cli
            Enable support commands only in the scoped manager invocation.

        Returns
        -------
        Paths
            Verified paths rooted under ``REGISTRATIONS``.
        """
        require(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", registration),
            "invalid_registration",
        )
        return cls._registered(
            REGISTRATIONS / registration,
            registration,
            os.environ[f"{ENV_PREFIX}INSTALLATION_ID"],
            cli=cli,
        )

    def verified_remote(self) -> Paths:
        """Match a URL-only registration to the host's protected invocation.

        Returns
        -------
        Paths
            Validated paths and the provider inventory for this executor.
        """
        return self._registered(self.data, self.registration_id, None, expected=self)

    @classmethod
    def _registered(
        cls,
        root: Path,
        registration: str,
        installation: str | None,
        *,
        cli: bool = False,
        expected: Paths | None = None,
    ) -> Paths:
        request = root / "config/support-request.json"
        for path in (
            root,
            root / "registration.json",
            root / "config",
            request,
            root / "env-mgr",
            root / "exports",
            root / "secrets",
        ):
            require(
                path.resolve() == path and path.stat().st_mode & 0o077 == 0,
                "registration_permissions",
            )
        marker = root / "registration.json"
        for path in (marker, request):
            require(
                path.is_file()
                and path.stat().st_nlink == 1
                and path.stat().st_uid == root.stat().st_uid,
                "registration_permissions",
            )
        mark = json.loads(marker.read_bytes())
        raw = json.loads(request.read_bytes())
        require(
            mark["schema_version"] == 1
            and mark["registration_id"] == registration == raw["registration_id"]
            and mark["installation_id"] == installation
            and mark["fleet_id"] == raw["fleet_id"]
            and mark["run_id"] == raw["run_id"]
            and mark["revision"] == raw["revision"] == revision_for(raw)
            and type(mark["generation"]) is int
            and mark["generation"] > 0,
            "registration_identity",
        )
        selected = frozenset(mark.get("services", raw["services"]))
        require(selected and selected <= raw["services"].keys(), "service_selection")
        if expected is not None:
            require(
                mark["generation"] == expected.generation
                and mark["revision"] == expected.revision
                and mark["run_dir"] == str(expected.run_dir)
                and selected == expected.service_names
                and request == expected.request,
                "registration_identity",
            )
        refs = [
            ExtensionRef.model_validate(item) for item in mark.get("extensions", [])
        ]
        kinds = {raw["services"][key].get("kind") for key in selected}
        require(
            all(
                not ref.members
                and (
                    (ref.group == EP_CLI_SUPPORT and installation is not None)
                    or (ref.group == EP_PROVIDERS and ref.name in kinds)
                )
                for ref in refs
            ),
            "registration_extensions",
        )
        try:
            registry = managed_registry(
                refs, groups=[EP_PROVIDERS, EP_CLI_SUPPORT] if cli else [EP_PROVIDERS]
            )
        except PluginError:
            raise Blocked("registration_extensions") from None
        with using_registry(registry):
            selection = Request.model_validate(raw)
        require(
            all(
                kind is None or registry.get_service_provider(kind) is not None
                for kind in kinds
            ),
            "registration_extensions",
        )
        for service in selected:
            provider = selection.services[service]
            # The installation CA is created by the supervisor at first startup.
            # It is verified against the installation receipt, outside the
            # immutable run-specific input manifest.
            installation_ca = (
                service == "cccc"
                and provider.installation_id
                and provider.trust_ref == "cccc-ca.pem"
            )
            for ref in (
                provider.credential_ref,
                None if installation_ca else provider.trust_ref,
                provider.gateway_admin_ref,
            ):
                if not ref:
                    continue
                name = Path(ref).name
                path = root / "secrets" / name
                require(
                    path.resolve() == path
                    and path.stat().st_mode & 0o077 == 0
                    and sha(path.read_bytes()) == mark["credentials"].get(name),
                    "registration_credential",
                )
        return cls(
            root,
            request,
            registration,
            Path(mark["run_dir"]),
            mark["generation"],
            mark["revision"],
            selected,
            registry,
        )

    @property
    def state(self) -> Path:
        """Return the host-backed administration directory."""
        return self.data / "env-mgr"

    @property
    def exports(self) -> Path:
        """Return the publication root."""
        return self.data / "exports"


@contextmanager
def journal(
    paths: Paths, request: Request, write: bool
) -> Iterator[sqlite3.Connection]:
    """Serialize run mutations and keep inspections read-only.

    Parameters
    ----------
    paths
        Administration layout.
    request
        Validated support request.
    write
        Whether mutations are authorized for this operation.

    Yields
    ------
    sqlite3.Connection
        Run journal in autocommit mode. A first inspection uses memory only.
    """
    require(
        paths.registration_id == request.registration_id
        and paths.revision in {"", request.revision},
        "registration_scope",
    )
    db_path = paths.state / "associations.sqlite3"
    directory = os.open(paths.state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        ephemeral = not write and not db_path.exists()
        target = (
            ":memory:"
            if ephemeral
            else db_path.as_uri() + ("?mode=rwc" if write else "?mode=ro")
        )
        db = sqlite3.connect(target, uri=True, isolation_level=None)
        try:
            if write:
                db_path.chmod(0o600)
            if write or ephemeral:
                db.executescript("""
                    CREATE TABLE IF NOT EXISTS meta(fleet TEXT, run TEXT, version INTEGER, registration TEXT);
                    CREATE TABLE IF NOT EXISTS resources(
                        service TEXT, key TEXT, revision TEXT, status TEXT,
                        native TEXT, parent TEXT, credential TEXT, attributes TEXT,
                        PRIMARY KEY(service,key));
                    CREATE TABLE IF NOT EXISTS chat_mutations(
                        resource TEXT, action TEXT, identifier TEXT, request TEXT,
                        expected_revision INTEGER, committed_revision INTEGER);
                    CREATE TABLE IF NOT EXISTS chat_sends(
                        operation TEXT PRIMARY KEY, namespace TEXT, request TEXT);
                    CREATE TABLE IF NOT EXISTS retirement(
                        agent TEXT PRIMARY KEY, status TEXT, revision TEXT);
                """)
                require(
                    len(db.execute("PRAGMA table_info(meta)").fetchall()) == 4,
                    "journal_identity",
                )
                db.execute(
                    "INSERT INTO meta SELECT ?,?,2,? WHERE NOT EXISTS (SELECT 1 FROM meta)",
                    (request.fleet_id, request.run_id, request.registration_id),
                )
            require(
                db.execute("SELECT * FROM meta").fetchall()
                == [(request.fleet_id, request.run_id, 2, request.registration_id)],
                "journal_identity",
            )
            yield db
        finally:
            db.close()
    finally:
        os.close(directory)


class Session:
    """One CLI operation with scope, private storage, and native receipts."""

    def __init__(
        self,
        request: Request,
        paths: Paths,
        db: sqlite3.Connection,
        command: str,
        receipt: Receipt,
    ) -> None:
        self.request = request
        self.paths = paths
        self.db = db
        self.command = command
        self.receipt = receipt
        self.service = ""
        self.step = "validate"
        self.wrote = False
        self.jmap: dict[str, str] = {}
        self._inputs: dict[str, Json] = {}
        self.chat_gateway: Gateway | None = None

    @property
    def services(self) -> frozenset[str]:
        """Return the verified subset owned by this executor."""
        selected = self.paths.service_names
        return selected if selected is not None else frozenset(self.request.services)

    @property
    def git(self) -> str:
        """Return the logical service name for Git receipts."""
        return "git" if "git" in self.request.services else "forgejo"

    @property
    def existing(self) -> bool:
        """Return whether this selection forbids provisioning or revoking native access."""
        return self.request.services[self.service].provisioning == "existing"

    def protected(self, name: str) -> Path:
        """Resolve a protected operator input within the selected registration."""
        path = self.paths.data / "secrets" / Path(name).name
        require(
            path.resolve() == path
            and path.is_file()
            and not path.stat().st_mode & 0o077
            and path.stat().st_nlink == 1,
            "credential_permissions",
        )
        return path

    def inputs(self, name: str) -> Json:
        """Load private provider settings once for a single operation."""
        require(name in self.services, "service_selection")
        if name not in self._inputs:
            ref = self.request.services[name].credential_ref
            require(ref, "missing_credential_reference")
            data = json.loads(self.protected(str(ref)).read_bytes())
            require(isinstance(data, dict) and data, "invalid_credentials")
            self._inputs[name] = data
        return self._inputs[name]

    def trust(self, name: str) -> Path | None:
        """Return the private trust file for the selected service, if configured."""
        ref = self.request.services[name].trust_ref
        return self.protected(ref) if ref else None

    def pin(self) -> None:
        """Refuse a changed executor selection before contacting any provider."""
        require(self.services <= self.request.services.keys(), "service_selection")
        signature = sha(
            json.dumps(
                {
                    name: self.request.services[name].model_dump(mode="json")
                    for name in sorted(self.services)
                },
                sort_keys=True,
            ).encode()
        )
        row = self.db.execute(
            "SELECT revision,attributes FROM resources WHERE service='' AND key='selection'"
        ).fetchone()
        if row:
            require(row == (self.request.revision, signature), "binding_conflict")
        elif self.applying:
            self.db.execute(
                "INSERT INTO resources VALUES ('','selection',?,'ready',NULL,NULL,NULL,?)",
                (self.request.revision, signature),
            )

    def observe(
        self,
        key: str,
        native: str,
        *,
        parent: str | None = None,
        secret: bool = False,
        attributes: str = "",
    ) -> str:
        """Record verified external ownership without acquiring native mutation rights.

        Parameters
        ----------
        key
            Logical resource key.
        native
            Verified native identifier.
        parent
            Optional parent native identifier.
        secret
            Whether a credential reference accompanies this binding.
        attributes
            Immutable attribute digest payload.

        Returns
        -------
        str
            Verified native identity.
        """
        require(
            self.existing and isinstance(native, str) and native, "external_identity"
        )
        self.step = key
        expected = self._signature(parent, attributes)
        prev = self.lookup(key)
        if prev:
            require(prev == ("ready", native, expected), "binding_conflict")
        if self.applying:
            self.db.execute(
                "INSERT INTO resources VALUES (?,?,?,'ready',?,?,?,?) "
                "ON CONFLICT(service,key) DO UPDATE SET revision=excluded.revision",
                (
                    self.service,
                    key,
                    self.request.revision,
                    native,
                    parent,
                    self.credential(key).name if secret else None,
                    expected,
                ),
            )
        elif self.command not in {"plan", "doctor", "status", "show"}:
            require(prev, "missing_existing_grant")
        self.note(key, native, parent=parent, secret=secret)
        return native

    def detach(self, key: str) -> None:
        """Withdraw a local reference and report retained external access."""
        require(self.existing, "ownership_conflict")
        row = self.lookup(key)
        if not row:
            return
        spec = self.request.services[self.service]
        self.db.execute(
            "UPDATE resources SET status='retired' WHERE service=? AND key=?",
            (self.service, key),
        )
        self.receipt.resources.append(
            Resource(
                service=self.service,
                key=key,
                native_id=row[1],
                owner=spec.owner,
                endpoint=spec.endpoint,
                state="retired",
                parent=self.db.execute(
                    "SELECT parent FROM resources WHERE service=? AND key=?",
                    (self.service, key),
                ).fetchone()[0],
            )
        )

    def control(self, *arguments: str) -> Json:
        """Invoke the supervisor under this registration only."""
        if (
            len(arguments) >= 2
            and arguments[1] == "observer"
            and self.request.services["observer"].mode == "attach"
        ):
            from .observer import control

            return control(self, *arguments)
        return supervisor(*arguments, registration=self.paths.registration_id)

    @property
    def applying(self) -> bool:
        """Return whether the command authorizes provisioning."""
        return self.command in {"apply", "prepare"}

    @property
    def test_account(self) -> Agent:
        """Return the host-only reference Git principal outside the worker roster."""
        host = self.paths.data
        if host.parent == REGISTRATIONS:
            host = (
                Path(os.environ[f"{ENV_PREFIX}INSTALLATION_DIR"])
                / "support/registrations"
                / self.paths.registration_id
            )
        return Agent(
            agent_id=TEST_ACCOUNT,
            worker_dir=str(host / "env-mgr/admin-test"),
            branch=REFERENCE_BRANCH,
        )

    def test_account_retired(self) -> bool:
        """Return whether the last participant's retirement has begun."""
        return {a.agent_id for a in self.request.agents} <= self.withdrawn()

    def fail(self, error: Exception) -> None:
        """Record a safe error with retry guidance and retained native IDs.

        Parameters
        ----------
        error
            Underlying failure. Untrusted exception text stays private.
        """
        known = isinstance(error, Blocked)
        failure = (
            error
            if isinstance(error, Blocked)
            else Blocked("provider_error", retryable=True)
        )
        self.receipt.outcome = (
            "partial" if self.wrote else "blocked" if known else "failed"
        )
        self.receipt.errors.append(
            Failure(
                code=failure.code,
                service=self.service or None,
                step=self.step,
                retryable=failure.retryable,
                action="inspect_then_retry"
                if failure.retryable
                else "resolve_precondition",
                job_id=failure.job_id,
                owner=failure.owner,
            )
        )
        self.receipt.pending.append(f"{self.service}/{self.step}")
        for service, key, native, parent, cred in self.db.execute(
            "SELECT service,key,native,parent,credential FROM resources WHERE status='ready'"
        ):
            if service not in self.services or any(
                r.service == service and r.key == key for r in self.receipt.resources
            ):
                continue
            if self.receipt.scope != "run" and service != self.service:
                continue
            self.receipt.resources.append(
                Resource(
                    service=service,
                    key=key,
                    native_id=native,
                    parent=parent,
                    credential_ref=cred,
                    owner=self.request.services[service].owner
                    if self.request.services[service].provisioning == "existing"
                    else "run",
                    endpoint=self.request.services[service].endpoint,
                    state="pending",
                )
            )

    def withdrawn(self) -> set[str]:
        """Return members whose retirement has begun."""
        return {r[0] for r in self.db.execute("SELECT agent FROM retirement")}

    def peers(self, agent: Agent, channel: str | None = None) -> list[str]:
        """Return permitted peers, excluding withdrawn members.

        Parameters
        ----------
        agent
            Requested member.
        channel
            Selected transport, named cross-team channel, or ``None`` for all
            reachable contacts.

        Returns
        -------
        list of str
            Remaining peer IDs.
        """
        retired = self.withdrawn()
        return [p for p in self.request.peers_for(agent, channel) if p not in retired]

    def peer_directory(
        self, agent: Agent, channel: str | None = None
    ) -> list[PeerDescriptor]:
        """Return rich peer discovery cards for active reachable teammates.

        Parameters
        ----------
        agent
            Requested member.
        channel
            Optional transport or named cross-team channel filter.

        Returns
        -------
        list of PeerDescriptor
            Active peer descriptors excluding withdrawn members.
        """
        return self.request.peer_directory_for(agent, channel, exclude=self.withdrawn())

    def credential(self, key: str, create: bool = False) -> Path:
        """Resolve a private credential storage slot.

        Parameters
        ----------
        key
            Logical resource key.
        create
            Whether to create the credentials directory if missing.

        Returns
        -------
        pathlib.Path
            Journal-side secret file.
        """
        directory = self.paths.state / "credentials"
        if create:
            directory.mkdir(exist_ok=True, mode=0o700)
        return directory / sha(f"{self.service}/{key}".encode())

    def password(self, key: str, create: bool = False) -> str:
        """Read a password or pre-stage it for a new resource.

        Parameters
        ----------
        key
            Logical key.
        create
            Whether creation of a new secret is permitted.

        Returns
        -------
        str
            Private credential.
        """
        path = self.credential(key, create)
        if not path.exists():
            require(create, "credential_missing")
            private_write(path, secrets.token_urlsafe(32).encode())
        require(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_mode & 0o077 == 0,
            "credential_permissions",
        )
        value = path.read_text()
        require(len(value) >= 16, "credential_corrupt")
        return value

    def lookup(self, key: str) -> tuple[str, str | None, str] | None:
        """Read an existing operation record.

        Parameters
        ----------
        key
            Resource or action key for this service.

        Returns
        -------
        tuple or None
            State, confirmed native ID, and immutable attributes digest.
        """
        row = self.db.execute(
            "SELECT status,native,attributes FROM resources WHERE service=? AND key=?",
            (self.service, key),
        ).fetchone()
        return (row[0], row[1], row[2]) if row else None

    def note(
        self,
        key: str,
        native: str | None,
        *,
        parent: str | None = None,
        secret: bool = False,
        owner: str = "run",
    ) -> None:
        """Append a redacted native observation.

        Parameters
        ----------
        key
            Resource key.
        native
            Observed native ID, or ``None`` if absent.
        parent
            Optional parent resource identifier.
        secret
            Whether to emit a credential reference hash.
        owner
            Default logical owner for managed resources.
        """
        endpoint = self.request.services[self.service].endpoint
        self.receipt.resources.append(
            Resource(
                service=self.service,
                key=key,
                native_id=native,
                owner=self.request.services[self.service].owner
                if self.existing
                else owner,
                endpoint=endpoint,
                parent=parent,
                credential_ref=self.credential(key).name if secret else None,
                state="ready" if native else "missing",
            )
        )

    def _signature(self, parent: str | None, attributes: str = "") -> str:
        provider = self.request.services[self.service]
        return sha(
            json.dumps(
                [
                    self.request.registration_id,
                    provider.owner,
                    provider.native_id,
                    provider.endpoint,
                    *([provider.admin_endpoint] if provider.mode == "attach" else []),
                    parent,
                    attributes,
                ]
            ).encode()
        )

    def ensure(
        self,
        key: str,
        inspect: Callable[[], str | None],
        create: Callable[[], object],
        *,
        parent: str | None = None,
        secret: bool = False,
        attributes: str = "",
        recover: bool = True,
    ) -> str:
        """Inspect, record intent, create on proven absence, and verify natively.

        Parameters
        ----------
        key
            Logical resource key.
        inspect
            Read-only callback returning native ID or ``None``.
        create
            Idempotent creation callback invoked only on proven absence.
        parent
            Optional parent native ID.
        secret
            Whether a private credential slot is associated.
        attributes
            Immutable attribute payload bound to the resource signature.
        recover
            Whether an ambiguous write may be retried.

        Returns
        -------
        str
            Verified native identity.
        """
        self.step = key
        require(not self.existing, "external_ownership")
        row = self.lookup(key)
        signature = self._signature(parent, attributes)
        if row:
            require(row[2] == signature, "binding_conflict")
            require(row[0] not in {"retiring", "retired"}, "resource_withdrawn")
        native = inspect()
        if native is None:
            if not self.applying:
                self.note(key, None, parent=parent)
                self.receipt.pending.append(f"{self.service}/{key}")
                raise Missing
            if row:
                require(row[0] == "intent", "lost_resource")
                require(recover, "unresolved_write")
            else:
                self.db.execute(
                    "INSERT INTO resources VALUES (?,?,?,'intent',NULL,?,?,?)",
                    (
                        self.service,
                        key,
                        self.request.revision,
                        parent,
                        self.credential(key).name if secret else None,
                        signature,
                    ),
                )
            self.wrote = True
            create()
            # Git's post-receive hook can publish a ref before the REST index.
            # Poll the native observation only. Never replay the mutation here.
            for delay in (0.0, 0.1, 0.25, 0.5, 1.0, 2.0):
                time.sleep(delay)
                native = inspect()
                if native:
                    break
            if not native:
                raise Blocked("unconfirmed_write", retryable=True)
        else:
            require(row is not None, "ownership_conflict")
            if row:
                require(row[1] in (None, native), "identity_conflict")
        if self.applying:
            self.db.execute(
                "UPDATE resources SET status='ready', native=?,revision=? WHERE service=? AND key=?",
                (native, self.request.revision, self.service, key),
            )
        elif not row or row[0] != "ready":
            self.receipt.pending.append(f"{self.service}/{key}")
            raise Missing
        self.note(key, native, parent=parent, secret=secret)
        return native

    def revoke(self, key: str, operation: Callable[[], object]) -> None:
        """Record progress through explicit revocation.

        Parameters
        ----------
        key
            Owned resource key.
        operation
            Idempotent native revoke callback.
        """
        self.step = f"retire/{key}"
        require(not self.existing, "external_ownership")
        row = self.lookup(key)
        if not row or row[0] == "retired":
            return
        require(row[0] in {"ready", "retiring"}, "unresolved_write")
        if key.startswith("operator/"):
            parent = self.db.execute(
                "SELECT parent FROM resources WHERE service=? AND key=?",
                (self.service, key),
            ).fetchone()[0]
            require(row[2] == self._signature(parent), "binding_conflict")
        self.db.execute(
            "UPDATE resources SET status='retiring' WHERE service=? AND key=?",
            (self.service, key),
        )
        self.wrote = True
        operation()
        self.db.execute(
            "UPDATE resources SET status='retired' WHERE service=? AND key=?",
            (self.service, key),
        )
