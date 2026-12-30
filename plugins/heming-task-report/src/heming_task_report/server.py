"""Standalone report board. Public reads and scoped, durable HTTPS publication."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import math
import re
import sqlite3
import ssl
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from heming.host_resources import ResourceError, from_host_binding

type Row = dict[str, Any]


class Board:
    """Persist one registration's publications and cutoff independently of agents."""

    def __init__(self, config: Path, state: Path) -> None:
        self.config = config
        self.db = state / "reports.sqlite"
        self.lock = threading.Lock()
        scope = self.settings()["scope"]
        registration = scope["registration"]
        if self.db.is_symlink():
            raise ValueError("redirected report store")
        if scope["service_generation"] > 1:
            if not self.db.is_file():
                raise ValueError("missing report store")
            with closing(
                sqlite3.connect(self.db.as_uri() + "?mode=ro", uri=True)
            ) as check:
                if check.execute("SELECT registration FROM identity").fetchall() != [
                    (registration,)
                ]:
                    raise ValueError("foreign report store")
                check.execute("SELECT request,fingerprint,report FROM reports LIMIT 0")
            return
        with closing(sqlite3.connect(self.db)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS reports (request TEXT PRIMARY KEY, fingerprint TEXT, report TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS identity (registration TEXT, closed INTEGER)"
            )
            row = db.execute("SELECT registration FROM identity").fetchone()
            if row is None:
                db.execute("INSERT INTO identity VALUES (?,0)", (registration,))
            elif row[0] != registration:
                raise ValueError("foreign report store")
            db.commit()

    def settings(self) -> Row:
        """Re-read protected grants so rotation takes effect without a restart."""
        return dict(json.loads((self.config / "server.json").read_bytes()))

    def read(self) -> Row:
        """Return published material without request keys or credentials."""
        with closing(sqlite3.connect(self.db)) as db:
            return {
                "reports": [
                    {k: v for k, v in json.loads(r[0]).items() if k != "outcome"}
                    for r in db.execute(
                        "SELECT report FROM reports WHERE json_extract(report, '$.outcome')='published' ORDER BY rowid"
                    )
                ]
            }

    def handle(self, auth: str, request: Row) -> Row:
        """Check role generation and the authorized member-target pair at execution."""
        with self.lock, closing(sqlite3.connect(self.db)) as db:
            cfg = self.settings()
            scope = cfg["scope"]
            action = request["action"]
            if request["scope"] != scope or scope["protocol"] != "v1":
                raise ValueError
            if action == cfg["health"]:
                return {"healthy": True}
            if not auth.startswith("Bearer ") or not hmac.compare_digest(
                hashlib.sha256(auth[7:].encode()).hexdigest(), cfg["digest"]
            ):
                raise ValueError
            if action == "authorize":
                return {"authorized": True}
            if action == cfg["drain"]:
                db.execute("UPDATE identity SET closed=1")
                db.commit()
                return {"drained": True}
            payload = request["payload"]
            member = payload["member"]
            target = payload["target"]
            if target not in cfg["grants"]["publish"].get(member, []) or action not in (
                "publish",
                "lookup",
            ):
                raise ValueError
            key = payload["key"]
            if not re.fullmatch("[a-f0-9]{64}", key):
                raise ValueError
            row = db.execute(
                "SELECT fingerprint,report FROM reports WHERE request=?", (key,)
            ).fetchone()
            if row:
                report = json.loads(row[1])
                if report["member"] != member or report["target"] != target:
                    raise ValueError
                if action == "publish" and row[0] != _fingerprint(payload["input"]):
                    return {"status": "conflict"}
                if report["outcome"] != "published":
                    return {"status": report["outcome"]}
                return {"status": "published", "digest": report["digest"]}
            if action == "lookup":
                return {"status": "missing"}
            data = payload["input"]

            def settle(outcome: str) -> Row:
                material = {"member": member, "target": target, "outcome": outcome}
                result = {"status": outcome}
                if outcome == "published":
                    material.update(data)
                    result["digest"] = data["digest"]
                db.execute(
                    "INSERT INTO reports VALUES(?,?,?)",
                    (key, _fingerprint(data), json.dumps(material)),
                )
                db.commit()
                return result

            deadline = payload["deadline"]
            if (
                not math.isfinite(deadline)
                or time.time() >= deadline
                or db.execute("SELECT closed FROM identity").fetchone()[0]
                or set(data) != {"title", "digest"}
                or not 1 <= len(data["title"].strip()) <= 120
                or not re.fullmatch("[a-f0-9]{64}", data["digest"])
            ):
                return settle("rejected")
            resource = self.config / "resource.json"
            host = (
                from_host_binding(json.loads(resource.read_bytes()))
                if resource.exists()
                else None
            )

            if cfg["requires_resource"] != (host is not None):
                raise ResourceError("unavailable")
            if host and (
                host.role != scope["service"]
                or host.registration != scope["registration"]
                or host.generation != scope["service_generation"]
            ):
                raise ResourceError("denied")

            def eligible() -> bool:
                return time.time() < deadline and self.settings() == cfg

            if host:
                lease = host.claim(
                    "publish", member, key, 1, deadline, eligible=eligible
                )
                if lease["state"] != "granted":
                    return settle("busy" if lease["state"] == "busy" else "rejected")
            try:
                if not eligible():
                    return settle("rejected")
                return settle("published")
            finally:
                if host:
                    host.release(member, key)


def _fingerprint(data: Row) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def listeners(
    board: Board, bind: str = ""
) -> tuple[http.server.ThreadingHTTPServer, http.server.ThreadingHTTPServer]:
    """Create the two listeners using only the operator's protected configuration."""

    class Reader(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            """Never log client input."""

        def send(self, value: Row) -> None:
            data = json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if self.path != "/v1/reports":
                self.send_error(404)
                return
            self.send(board.read())

    class Publisher(Reader):
        def do_POST(self) -> None:
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if self.path != "/v1/task" or not 0 < size <= 65536:
                    raise ValueError
                data = json.loads(self.rfile.read(size))
                result = board.handle(self.headers.get("Authorization", ""), data)
                self.send({"scope": data["scope"], "result": result})
            except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
                self.send_error(403)
            except (ResourceError, sqlite3.Error, OSError):
                self.send_error(503)

    cfg = board.settings()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(board.config / "server.crt", board.config / "server.key")
    private = http.server.ThreadingHTTPServer((bind, cfg["port"]), Publisher)
    private.socket = tls.wrap_socket(private.socket, server_side=True)
    public = http.server.ThreadingHTTPServer((bind, cfg["public_port"]), Reader)
    return public, private


def main() -> None:
    """Serve both report interfaces from the mounted registration."""
    config = Path("/etc/heming/tasks")
    if (config / "deployment.json").is_file():
        from heming.service_state import serve

        from .independent import ReportDriver

        store = Path("/var/lib/heming/task")
        serve(config, store, ReportDriver(config, store))
        return
    public, private = listeners(
        Board(Path("/etc/heming/tasks"), Path("/var/lib/heming/task"))
    )
    threading.Thread(target=public.serve_forever, daemon=True).start()
    private.serve_forever()
