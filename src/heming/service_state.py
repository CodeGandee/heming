"""Admission and settlement for a task instance independent of fleet lifetimes."""

from __future__ import annotations

import copy
import fcntl
import hashlib
import hmac
import json
import logging
import math
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Protocol

from jsonschema import Draft202012Validator

from .plugins.tasks import ServiceDeclaration
from .service_protocol import Enrollment, Row, ServicePolicy, listen


def _hash(*values: object) -> str:
    return hashlib.sha256(
        json.dumps(
            values, sort_keys=True, allow_nan=False, separators=(",", ":")
        ).encode()
    ).hexdigest()


def _require(ok: object) -> None:
    if not ok:
        raise PermissionError("invalid service operation")


class Driver(Protocol):
    """Private task adapter. Dispatch by handle must be durable and idempotent."""

    def prepare(
        self,
        operation: str,
        participant: Enrollment,
        actor: str,
        target: str,
        data: Row,
    ) -> Row:
        """Verify and snapshot an immutable input before final admission."""
        ...

    def settle(self, job: Row, *, recover: bool) -> Row | None:
        """Reconcile by handle first on recovery. Return None while unsettled."""
        ...


class ServiceState:
    """Serialize service decisions and persist jobs before contacting the executor."""

    def __init__(
        self,
        config: Row,
        store: Path,
        driver: Driver,
        *,
        clock: Callable[[], float] = time.time,
    ):
        self.cfg = config
        self.driver = driver
        self.scope = config["scope"]
        self.policy = ServicePolicy.model_validate(config["policy"])
        declared = ServiceDeclaration.model_validate(config["declaration"])
        self.ops = {o.name: o for o in declared.contract.operations}
        self.clock = clock
        self.lock = threading.Lock()
        self.path = store / "service.sqlite"
        _require(
            self.path.resolve() == self.path
            and declared.revision == self.scope["revision"]
        )
        gen = self.scope["generation"]
        identity = _hash(
            self.scope["registration"], declared.revision, self.policy.model_dump()
        )
        fresh = not self.path.exists()
        _require(gen == 1 or not fresh)
        with self._transaction() as db:
            if fresh:
                db.execute(
                    "CREATE TABLE service (identity TEXT, generation INTEGER, phase TEXT, cutoff REAL, epoch INTEGER)"
                )
                db.execute(
                    "INSERT INTO service VALUES (?,?,'ready',NULL,0)", (identity, gen)
                )
                db.execute(
                    "CREATE TABLE participants (id TEXT PRIMARY KEY, data TEXT NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE jobs (handle TEXT PRIMARY KEY, data TEXT NOT NULL)"
                )
            saved = db.execute("SELECT * FROM service").fetchone()
            _require(
                saved
                and saved["identity"] == identity
                and saved["generation"] in {gen, gen - 1}
            )
            db.execute("UPDATE service SET generation=?", (gen,))
            db.execute("SELECT data FROM jobs LIMIT 0")
            db.execute("SELECT data FROM participants LIMIT 0")

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            yield db

    def _state(self, db: sqlite3.Connection) -> Row:
        row = dict(db.execute("SELECT * FROM service").fetchone())
        _require(row["generation"] == self.scope["generation"])
        if row["phase"] in {"open", "held"} and self.clock() >= row["cutoff"]:
            db.execute("UPDATE service SET phase='closed',epoch=epoch+1")
            row.update(phase="closed", epoch=row["epoch"] + 1)
        return row

    @staticmethod
    def _participant(db: sqlite3.Connection, pid: str) -> Row:
        row = db.execute("SELECT data FROM participants WHERE id=?", (pid,)).fetchone()
        return json.loads(row[0]) if row else {}

    @staticmethod
    def _save(db: sqlite3.Connection, p: Row) -> None:
        db.execute(
            "INSERT OR REPLACE INTO participants VALUES(?,?)",
            (p["grant"]["id"], json.dumps(p, allow_nan=False)),
        )

    def _enroll(self, db: sqlite3.Connection, data: Row) -> Row:
        grant = Enrollment.model_validate(data["grant"])
        p = self._participant(db, grant.id)
        for op in grant.grants:
            _require(op in self.ops and self.ops[op].access != "administrator")
        _require(grant.expires > self.clock())
        if p:
            previous = Enrollment.model_validate(p["grant"])
            _require(
                not p["revoked"]
                and previous.model_dump(exclude={"generation"})
                == grant.model_dump(exclude={"generation"})
            )
            if previous.generation != grant.generation:
                _require(
                    data["rotate"]
                    and grant.kind == "organization"
                    and previous.generation + 1 == grant.generation
                )
                # The controller owns hold epochs. Rotating the credential
                # invalidates the previous actor without advancing its wave.
                p["live"] = 0
            elif p["service_generation"] == self.scope["generation"]:
                _require(p["secret"] == _hash(data["token"]))
        else:
            for row in db.execute("SELECT data FROM participants"):
                current = json.loads(row[0])
                other = current["grant"]
                if other["kind"] == grant.kind:
                    _require(other["subject"] != grant.subject)
                    if (
                        grant.kind == "organization"
                        and not self.policy.multiple_organizations
                    ):
                        _require(current["revoked"] or other["expires"] <= self.clock())
            p = {"spent": 0, "revoked": False, "epoch": 0, "wave": None, "live": 0}
        p.update(
            grant=grant.model_dump(),
            secret=_hash(data["token"]),
            service_generation=self.scope["generation"],
        )
        self._save(db, p)
        return {"id": grant.id, "spent": p["spent"]}

    def _control(self, db: sqlite3.Connection, action: str, args: Row) -> Row:
        s = self._state(db)
        now = self.clock()
        phase = s["phase"]
        if action == "enroll":
            _require(
                phase != "retired"
                and (
                    phase in {"ready", "open", "held"}
                    or self._participant(db, args["grant"]["id"])
                )
            )
            return self._enroll(db, args)
        if action == "participants":
            return {
                "participants": [
                    {k: p[k] for k in ("grant", "revoked", "spent", "epoch")}
                    for p in (
                        json.loads(r[0])
                        for r in db.execute("SELECT data FROM participants")
                    )
                ]
            }
        if action in {"window", "revoke", "suspend"}:
            p = self._participant(db, args["id"])
            _require(p)
            if action == "revoke":
                if not p["revoked"]:
                    pending = db.execute(
                        "SELECT count(*) FROM jobs WHERE json_extract(data,'$.participant')=? AND json_extract(data,'$.state')!='done'",
                        (args["id"],),
                    ).fetchone()[0]
                    p["pending_at_revocation"] = pending
                p["revoked"] = True
                p["live"] = 0
            else:
                grant = p["grant"]
                _require(
                    grant["kind"] == "organization"
                    and not p["revoked"]
                    and args["generation"] == grant["generation"]
                    and args["revision"] == grant["revision"]
                    and args["roster"] == grant["roster"]
                )
                epoch = args["epoch"]
                _require(type(epoch) is int and epoch >= p["epoch"])
                if action == "suspend":
                    p.update(epoch=epoch, live=0, held=True)
                else:
                    cutoff = args["cutoff"]
                    _require(epoch > p["epoch"] or not p.get("held"))
                    _require(
                        math.isfinite(cutoff)
                        and now
                        < args["until"]
                        <= min(cutoff, now + self.policy.freshness_seconds)
                    )
                    _require(
                        p["wave"] is None
                        or (p["wave"], p["cutoff"]) == (args["wave"], cutoff)
                    )
                    p.update(
                        epoch=epoch,
                        live=args["until"],
                        cutoff=cutoff,
                        wave=args["wave"],
                        held=False,
                    )
            self._save(db, p)
            return {
                "id": args["id"],
                "revoked": p["revoked"],
                "epoch": p["epoch"],
                "spent": p["spent"],
                **(
                    {"pending_at_revocation": p["pending_at_revocation"]}
                    if "pending_at_revocation" in p
                    else {}
                ),
            }
        if action == "export":
            _require(phase in {"closed", "draining", "drained"})
            after = args.get("after", "")
            row = db.execute(
                "SELECT data FROM jobs WHERE handle>? ORDER BY handle LIMIT 1", (after,)
            ).fetchone()
            if not row:
                return {"end": True}
            job = json.loads(row[0])
            return {k: v for k, v in job.items() if k not in {"snapshot"}}
        pending = db.execute(
            "SELECT COUNT(*) FROM jobs WHERE json_extract(data,'$.state')!='done'"
        ).fetchone()[0]
        if action == "open":
            _require(phase in {"ready", "open"})
            if phase == "ready":
                db.execute(
                    "UPDATE service SET phase='open',cutoff=?,epoch=epoch+1",
                    (now + self.policy.window_seconds,),
                )
        elif action in {"hold", "resume", "close"}:
            dest = {"hold": "held", "resume": "open", "close": "closed"}[action]
            _require(
                phase
                in (
                    {"ready", "open", "held", "closed"}
                    if action == "close"
                    else {"open", "held"}
                )
            )
            if phase != dest:
                db.execute("UPDATE service SET phase=?,epoch=epoch+1", (dest,))
        elif action == "drain":
            _require(phase in {"closed", "draining", "drained"})
            db.execute(
                "UPDATE service SET phase=?", ("draining" if pending else "drained",)
            )
        elif action == "retire":
            _require(phase in {"drained", "retired"} and not pending)
            db.execute("UPDATE service SET phase='retired'")
            db.execute("UPDATE participants SET data=json_set(data,'$.revoked',1)")
        else:
            _require(action == "status")
        info = self._state(db)
        return {
            "phase": info["phase"],
            "epoch": info["epoch"],
            "cutoff": info["cutoff"],
            "pending": pending,
            "ready": info["phase"] != "retired",
        }

    def _actor(self, db: sqlite3.Connection, uid: int, req: Row) -> tuple[Row, str]:
        scope = req["scope"]
        p = self._participant(db, scope["participant"])
        _require(p and not p["revoked"] and self._state(db)["phase"] != "retired")
        g = p["grant"]
        _require(
            scope
            == {
                **self.scope,
                "participant": g["id"],
                "consumer_generation": g["generation"],
            }
            and p["service_generation"] == self.scope["generation"]
            and g["uid"] == uid
            and self.clock() < g["expires"]
            and hmac.compare_digest(p["secret"], _hash(req["token"]))
        )
        if req["action"] == "authorize" and not req["payload"]:
            return p, g["subject"]
        actor = req["payload"].get("actor", g["subject"])
        _require(
            actor == g["subject"]
            if g["kind"] == "human"
            else actor in {m for targets in g["grants"].values() for m in targets}
        )
        return p, actor

    def dispatch(self, admin: bool, uid: int, req: Row) -> Row:
        """Authenticate each request, then commit admission after input preparation."""
        _require(req["version"] == 1)
        action, args = req["action"], req["payload"]
        if admin:
            _require(
                uid == self.cfg["operator"]
                and req["scope"] == self.scope
                and hmac.compare_digest(self.cfg["token"], req["token"])
            )
            with self._transaction() as db:
                return self._control(db, action, args)
        epoch: tuple[int, int] | None = None
        snapshot: Row = {}
        for prepared in (False, True):
            with self._transaction() as db:
                p, actor = self._actor(db, uid, req)
                grant = p["grant"]
                if action == "authorize":
                    return {"authorized": True}
                _require(action in {"request", "status", "result"})
                key = args.get("key")
                if key is not None:
                    _require(
                        isinstance(key, str)
                        and 0 < len(key) <= 128
                        and "handle" not in args
                    )
                    handle = _hash(self.scope["registration"], grant["id"], actor, key)
                else:
                    _require(action != "request")
                    handle = args["handle"]
                row = db.execute(
                    "SELECT data FROM jobs WHERE handle=?", (handle,)
                ).fetchone()
                if row:
                    job = json.loads(row[0])
                    _require((job["participant"], job["actor"]) == (grant["id"], actor))
                    if action == "request":
                        _require(
                            job["fingerprint"]
                            == _hash(args["operation"], args["target"], args["input"])
                        )
                    return {
                        k: job[k]
                        for k in ("handle", "state", "result")
                        if k in job and (k != "result" or action != "status")
                    }
                if action != "request":
                    return {"state": "unknown"}
                op = args["operation"]
                target = args["target"]
                _require(target in grant["grants"].get(op, {}).get(actor, []))
                spec = self.ops[op]
                state = self._state(db)
                _require(
                    state["phase"] == "open"
                    and (grant["kind"] == "human" or p["live"] > self.clock())
                )
                _require(
                    not spec.mutating
                    or grant["allowance"] is None
                    or p["spent"] < grant["allowance"]
                )
                version = (state["epoch"], p["epoch"])
                if prepared:
                    _require(epoch == version)
                    job = {
                        "handle": handle,
                        "fingerprint": _hash(op, target, args["input"]),
                        "participant": grant["id"],
                        "actor": actor,
                        "operation": op,
                        "target": target,
                        "snapshot": snapshot,
                        "state": "pending",
                        "deadline": self.clock() + self.policy.execution_seconds,
                    }
                    db.execute(
                        "INSERT INTO jobs VALUES(?,?)",
                        (handle, json.dumps(job, allow_nan=False)),
                    )
                    p["spent"] += int(spec.mutating)
                    self._save(db, p)
                    return {"handle": handle, "state": "pending"}
                epoch = version
            _require(Draft202012Validator(spec.input_schema).is_valid(args["input"]))
            snapshot = self.driver.prepare(
                op,
                Enrollment.model_validate(grant),
                actor,
                target,
                copy.deepcopy(args["input"]),
            )
            _require(isinstance(snapshot, dict))
        raise AssertionError

    def step(self) -> bool:
        """Dispatch one durable job or reconcile a prior attempt under its handle."""
        with self.lock:
            with self._transaction() as db:
                self._state(db)
                row = db.execute(
                    "SELECT data FROM jobs WHERE json_extract(data,'$.state')!='done' ORDER BY COALESCE(json_extract(data,'$.tried'),0),rowid LIMIT 1"
                ).fetchone()
                if not row:
                    return False
                job = json.loads(row[0])
                recover = job["state"] == "dispatching"
                job.update(state="dispatching", tried=self.clock())
                db.execute(
                    "UPDATE jobs SET data=? WHERE handle=?",
                    (json.dumps(job), job["handle"]),
                )
            result = self.driver.settle(job, recover=recover)
            if result is None:
                return False
            Draft202012Validator(self.ops[job["operation"]].result_schema).validate(
                result
            )
            with self._transaction() as db:
                self._state(db)
                job.update(result=result, state="done")
                db.execute(
                    "UPDATE jobs SET data=? WHERE handle=?",
                    (json.dumps(job, allow_nan=False), job["handle"]),
                )
            return True


def serve(config: Path, store: Path, driver: Driver) -> None:
    """Hold exclusive ownership while processing control, submission and recovery."""
    with (store / "service.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = ServiceState(
            json.loads((config / "deployment.json").read_bytes()), store, driver
        )
        with listen(
            config,
            Path("/run/heming/service-control/c.sock"),
            Path("/run/heming/participant/p.sock"),
            state.dispatch,
        ):
            while True:
                try:
                    if state.step():
                        continue
                except Exception:  # noqa: BLE001 - reconcile through the pinned driver
                    logging.getLogger(__name__).warning("Task settlement pending")
                    time.sleep(1)
                time.sleep(0.1)
