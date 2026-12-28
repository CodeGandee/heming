"""Private, revisioned websearch rules shared by an explicit directory bind."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from .sockets import operator_acl
from .web_policy import WebError
from .web_rules import Rule, RuleSet

_LOCK = "blacklist.lock"
_DOCUMENT = "blacklist.json"
_PENDING = ".blacklist.pending"
_ACL = "system.posix_acl_access"
_LIMIT = 512 * 1024
_LOCK_SECONDS = 2.0
_ID = re.compile("[0-9a-f]{32}")


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError


@contextmanager
def _checked_io() -> Iterator[None]:
    # Convert only store operations, never exceptions from the admission callback.
    try:
        yield
    except (OSError, ValueError, KeyError, TypeError, RecursionError, RuntimeError):
        raise WebError(
            503, "websearch_policy_unavailable", "Websearch policy is unavailable"
        ) from None


@dataclass(frozen=True)
class Snapshot:
    """One validated, immutable admission policy.

    Attributes
    ----------
    instance_id, revision, url_revision
        Service identity, list revision and revision of the latest URL edit.
    rules, matcher
        Rules in creation order and their compiled comparisons.
    """

    instance_id: str
    revision: int
    url_revision: int
    rules: tuple[Rule, ...]
    matcher: RuleSet

    def _encode(self) -> bytes:
        document = {
            "version": 1,
            "instance_id": self.instance_id,
            "revision": self.revision,
            "url_revision": self.url_revision,
            "rules": [asdict(rule) for rule in self.rules],
        }
        raw = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()
        # Include an integrity check even for corruption that remains valid JSON.
        digest = hashlib.sha256(raw).hexdigest().encode()
        return raw[:-1] + b',"sha256":"' + digest + b'"}\n'

    @classmethod
    def _decode(cls, raw: bytes, instance_id: str) -> Snapshot:
        doc = json.loads(raw)
        rules = tuple(Rule(**item) for item in doc["rules"])
        revision, url_revision = doc["revision"], doc["url_revision"]
        _require(
            type(revision) is int
            and type(url_revision) is int
            and 0 <= url_revision <= revision
            and len(rules) <= revision
            and all(_ID.fullmatch(rule.id) for rule in rules)
        )
        matcher = RuleSet(rules)
        _require(not matcher.has_urls or url_revision > 0)
        snapshot = cls(instance_id, revision, url_revision, rules, matcher)
        # Reject duplicate keys, unexpected fields, other versions and foreign IDs.
        _require(raw == snapshot._encode())
        return snapshot


def _acquire(fd: int) -> None:
    deadline = time.monotonic() + _LOCK_SECONDS
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)


@dataclass(frozen=True)
class _Directory:
    fd: int
    operator: int
    service: int | None

    @contextmanager
    def file(self, name: str, *, create: bool = False) -> Iterator[int]:
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL if create else os.O_RDONLY
        fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=self.fd)
        try:
            info = os.fstat(fd)
            _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            if self.service is None:
                _require(
                    info.st_uid == self.operator and stat.S_IMODE(info.st_mode) == 0o600
                )
            else:
                # Either peer may replace the document. The next reader still
                # needs access, even when the host operator is unprivileged.
                _require(info.st_uid in {self.operator, self.service})
                peer = self.service if info.st_uid == self.operator else self.operator
                acl = operator_acl(6, {peer: 6})
                if create:
                    os.setxattr(fd, _ACL, acl)
                _require(os.getxattr(fd, _ACL) == acl)
            yield fd
        finally:
            os.close(fd)

    def write(self, raw: bytes) -> None:
        with self.file(_PENDING, create=True) as fd:
            _require(os.write(fd, raw) == len(raw))
            os.fsync(fd)
        os.replace(_PENDING, _DOCUMENT, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        os.fsync(self.fd)

    def discard_pending(self, *, preview: bool) -> None:
        names = set(os.listdir(self.fd))
        _require(names <= {_DOCUMENT, _LOCK, _PENDING})
        if _PENDING in names:
            with self.file(_PENDING):
                if not preview:
                    os.unlink(_PENDING, dir_fd=self.fd)


def inspect_blacklist(path: Path, *, service_uid: int | None = None) -> str | None:
    """Validate existing bindings without initializing or cleaning up files.

    Parameters
    ----------
    path, service_uid
        Absolute directory and optional named service account for a host bind.

    Returns
    -------
    str or None
        Verified instance ID, or None for an absent or pristine directory.
    """
    with _checked_io():
        _require(path.resolve() == path and not path.is_symlink())
        if not path.exists():
            return None
        info = path.stat()
        if not any(path.iterdir()):
            if info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700:
                return None
            _require(
                service_uid is not None
                and os.getxattr(path, _ACL) == operator_acl(7, {service_uid: 7})
            )
            return None
    return BlacklistStore(path, service_uid=service_uid, _preview=True).instance_id


class BlacklistStore:
    """Serialize local edits and checks with a stable sibling lock.

    Parameters
    ----------
    path
        Absolute private directory. Only a new or pristine binding starts empty.
    instance_id
        Pin from trusted startup. A pin always requires existing data.
    service_uid
        Named account granted access alongside the host owner for managed binds.
        Standalone instances use owner-only permissions.
    """

    def __init__(
        self,
        path: Path,
        *,
        instance_id: str | None = None,
        service_uid: int | None = None,
        _preview: bool = False,
    ) -> None:
        self.path = path
        self._service = service_uid
        self._identity: tuple[int, int, int] | None = None
        self._last: tuple[bytes, Snapshot] | None = None
        with self._transaction(
            initialize=instance_id is None and not _preview,
            expected_id=instance_id,
            preview=_preview,
        ) as (_, snapshot):
            self.instance_id = snapshot.instance_id

    @contextmanager
    def _transaction(
        self,
        *,
        initialize: bool = False,
        expected_id: str | None = None,
        preview: bool = False,
    ) -> Iterator[tuple[_Directory, Snapshot]]:
        with ExitStack() as stack:
            with _checked_io():
                _require(self.path.resolve() == self.path)
                if initialize and self._service is None:
                    self.path.mkdir(mode=0o700, exist_ok=True)
                fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                stack.callback(os.close, fd)
                info = os.fstat(fd)
                if self._service is None:
                    _require(
                        info.st_uid == os.geteuid()
                        and stat.S_IMODE(info.st_mode) == 0o700
                    )
                else:
                    _require(
                        os.getxattr(fd, _ACL) == operator_acl(7, {self._service: 7})
                    )
                directory = _Directory(fd, info.st_uid, self._service)
                fresh = initialize and not os.listdir(fd)
                lock = stack.enter_context(directory.file(_LOCK, create=fresh))
                _acquire(lock)
                lock_info = os.fstat(lock)
                identity = info.st_dev, info.st_ino, lock_info.st_ino
                _require(self._identity is None or identity == self._identity)
                _require(os.path.samestat(info, self.path.lstat()))
                _require(
                    os.path.samestat(
                        lock_info, os.stat(_LOCK, dir_fd=fd, follow_symlinks=False)
                    )
                )
                if fresh:
                    identifier = uuid4().hex
                    _require(os.write(lock, identifier.encode()) == len(identifier))
                    os.fsync(lock)
                    directory.write(
                        Snapshot(identifier, 0, 0, (), RuleSet(()))._encode()
                    )
                else:
                    identifier = os.read(lock, 33).decode("ascii")
                    _require(_ID.fullmatch(identifier) is not None)
                _require(expected_id is None or identifier == expected_id)
                with directory.file(_DOCUMENT) as data:
                    raw = os.read(data, _LIMIT + 1)
                    _require(len(raw) <= _LIMIT)
                if self._last is None or raw != self._last[0]:
                    snapshot = Snapshot._decode(raw, identifier)
                    if self._last is not None:
                        previous = self._last[1]
                        _require(
                            snapshot.instance_id == previous.instance_id
                            and snapshot.revision > previous.revision
                            and snapshot.url_revision >= previous.url_revision
                        )
                    self._last = raw, snapshot
                snapshot = self._last[1]
                _require(identifier == snapshot.instance_id)
                self._identity = identity
                directory.discard_pending(preview=preview)
            yield directory, snapshot

    @contextmanager
    def locked(self) -> Iterator[Snapshot]:
        """Hold the policy lock through one local admission or publication."""
        with self._transaction() as (_, snapshot):
            yield snapshot

    def snapshot(self) -> Snapshot:
        """Read a verified snapshot under the shared instance lock."""
        with self.locked() as snapshot:
            return snapshot

    def admin(
        self, method: str, rule_id: str | None, body: dict[str, Any]
    ) -> dict[str, Any]:
        """Read or atomically edit rules for an authenticated administrator.

        Parameters
        ----------
        method, rule_id, body
            Private HTTP verb, optional item ID and strict JSON object.
        """
        with self._transaction() as (directory, current):
            try:
                response, updated = _edit(current, method, rule_id, body)
                if updated is None:
                    return response
                raw = updated._encode()
                _require(len(raw) <= _LIMIT)
            except ValueError:
                raise WebError(
                    400, "invalid_websearch_rule", "Invalid websearch rule or revision"
                ) from None
            with _checked_io():
                directory.write(raw)
            self._last = raw, updated
            return response


def _edit(
    current: Snapshot, method: str, rule_id: str | None, body: dict[str, Any]
) -> tuple[dict[str, Any], Snapshot | None]:
    _require(
        method in (("GET", "POST") if rule_id is None else ("GET", "PUT", "DELETE"))
    )
    if method == "GET":
        _require(not body)
    else:
        fields = {"expected_revision"}
        if method != "DELETE":
            fields.update(("kind", "value"))
        _require(body.keys() == fields)
        expected = body["expected_revision"]
        _require(type(expected) is int and expected >= 0)
        if expected != current.revision:
            raise WebError(
                409, "websearch_revision_conflict", "Websearch revision changed"
            )
    rules = {rule.id: rule for rule in current.rules}
    old = rules.get(rule_id) if rule_id is not None else None
    if rule_id is not None and old is None:
        raise WebError(404, "websearch_rule_not_found", "Unknown websearch rule")
    response: dict[str, Any] = {"revision": current.revision}
    if method == "GET":
        if old is None:
            response["rules"] = [asdict(rule) for rule in current.rules]
        else:
            response["rule"] = asdict(old)
        return response, None
    url_changed = old is not None and old.kind == "url"
    if method == "DELETE":
        assert old is not None
        del rules[old.id]
        response["id"] = old.id
    else:
        _require(isinstance(body["kind"], str) and isinstance(body["value"], str))
        new = Rule(rule_id or uuid4().hex, body["kind"], body["value"])
        rules[new.id] = new
        response["rule"] = asdict(new)
        url_changed |= new.kind == "url"
    revised = tuple(rules.values())
    matcher = RuleSet(revised)
    if old is not None and current.matcher.equivalent(matcher):
        response["rule"] = asdict(old)
        return response, None
    response["revision"] = revision = current.revision + 1
    return response, Snapshot(
        current.instance_id,
        revision,
        revision if url_changed else current.url_revision,
        revised,
        matcher,
    )
