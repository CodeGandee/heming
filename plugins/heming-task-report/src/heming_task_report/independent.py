"""Publish immutable references for independent report participants."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from heming.host_resources import from_host_binding
from heming.plugins import ServiceDefinition, service_declaration
from heming.service_protocol import Enrollment

from .plugin import ReportTask

type Row = dict[str, Any]


class ReportDriver:
    """One durable effect and public projection per accepted report."""

    def __init__(self, config: Path, store: Path):
        cfg = json.loads((config / "deployment.json").read_bytes())
        scope = cfg["scope"]
        definition = ServiceDefinition.model_validate(cfg["declaration"]["definition"])
        declaration = service_declaration(ReportTask(), definition)
        if (
            scope["revision"] != declaration.revision
            or scope["role"] != "report"
            or bool(declaration.contract.resources) != cfg["resource"]
        ):
            raise ValueError("incompatible report contract")
        self.host = from_host_binding(scope) if cfg["resource"] else None
        self.path = store / "publications.sqlite"
        if (
            self.path.resolve() != self.path
            or scope["generation"] > 1
            and not self.path.exists()
        ):
            raise ValueError("lost board")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS posts(handle TEXT PRIMARY KEY, data TEXT, outcome TEXT)"
            )
            db.execute("CREATE TABLE IF NOT EXISTS owner(name TEXT PRIMARY KEY)")
            db.execute(
                "INSERT OR IGNORE INTO owner VALUES(?)", (scope["registration"],)
            )
            if db.execute("SELECT name FROM owner").fetchall() != [
                (scope["registration"],)
            ]:
                raise ValueError("foreign board")

    def prepare(
        self,
        operation: str,
        participant: Enrollment,
        actor: str,
        target: str,
        data: Row,
    ) -> Row:
        """Reject ambiguous references before admission."""
        if operation == "report.publish" and (
            not data["title"].strip()
            or not re.fullmatch("[a-f0-9]{64}", data["digest"])
        ):
            raise ValueError("invalid report")
        return data

    def settle(self, job: Row, *, recover: bool) -> Row:
        """Use the original durable handle even after interrupted delivery."""
        key = job["handle"]
        owner = job["participant"]
        deadline = job["deadline"]
        host = self.host
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                "SELECT outcome FROM posts WHERE handle=?", (key,)
            ).fetchone()
            if row:
                result: Row = json.loads(row[0])
                if host and recover and result.get("status") == "published":
                    host.release(owner, key)
                return result
            if job["operation"] == "report.read":
                return {
                    "reports": [
                        json.loads(r[0])
                        for r in db.execute(
                            "SELECT data FROM posts WHERE data IS NOT NULL ORDER BY rowid DESC LIMIT 32"
                        )
                    ]
                }

            def eligible() -> bool:
                return time.time() < deadline

            held = False
            if host and eligible():
                lease = host.claim(
                    "publish", owner, key, 1, deadline, eligible=eligible
                )
                held = lease["state"] == "granted"
                if not held:
                    return {"status": "busy"}
            try:
                data = None
                result = {"status": "rejected"}
                if eligible():
                    result = {
                        "status": "published",
                        "digest": job["snapshot"]["digest"],
                    }
                    data = json.dumps({**job["snapshot"], "target": job["target"]})
                with db:
                    db.execute(
                        "INSERT INTO posts VALUES(?,?,?)",
                        (key, data, json.dumps(result)),
                    )
                return result
            finally:
                if host and held:
                    host.release(owner, key)
