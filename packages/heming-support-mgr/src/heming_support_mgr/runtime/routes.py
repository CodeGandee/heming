"""Registration-scoped HTTP dispatch for observation and JMAP."""

from __future__ import annotations

import base64
import re
import runpy
import secrets
import sqlite3
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from starlette.types import Receive, Scope, Send

from heming.support_installation import DATA, OPT

from .services import PORTS

type Json = dict[str, Any]


@dataclass(frozen=True)
class _Route:
    app: FastAPI
    revision: str
    directory: Path
    limit: int | None


class Registry:
    """Select an immutable application by bearer token on every request.

    Parameters
    ----------
    name
        Extension service name (currently ``"observer"``).
    factory
        Callable constructing a ``FastAPI`` app for a registration config.
    root
        State directory storing per-registration event logs and usage counters.
    admin
        Private administration bearer secret.
    """

    def __init__(
        self, name: str, factory: Callable[..., FastAPI], root: Path, admin: str
    ) -> None:
        if name != "observer" or not admin:
            raise ValueError("invalid provider")
        self.factory = factory
        self.root = root
        self.admin = admin
        self.routes: dict[str, _Route] = {}
        self.tokens: dict[str, str] = {}

    def activate(self, registration: str, config: Json, upstream: str) -> None:
        """Validate an entire new revision before swapping this registration."""
        if not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", registration
        ) or not re.fullmatch("[a-f0-9]{64}", config["revision"]):
            raise ValueError("namespace")
        rev = config["revision"]
        directory = self.root / registration / rev
        tokens = {row["token"]: row["agent_id"] for row in config["agents"]}
        if (
            not upstream
            or len(tokens) != len(config["agents"])
            or len(set(tokens.values())) != len(tokens)
            or any(
                len(t) < 16
                or t in (self.admin, upstream)
                or self.tokens.get(t, registration) != registration
                for t in tokens
            )
        ):
            raise ValueError("token scope")
        limit = config.get("request_limit")
        if limit is not None and (type(limit) is not int or limit < 1):
            raise ValueError("limit")
        log = directory / "events.jsonl"
        app = self.factory(config, upstream, self.admin, log)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.tokens = {t: r for t, r in self.tokens.items() if r != registration}
        self.tokens.update(dict.fromkeys(tokens, registration))
        self.routes[registration] = _Route(app, rev, directory, limit)

    def retire(self, registration: str) -> None:
        """Remove only the requested registration from live routing."""
        self.tokens = {t: r for t, r in self.tokens.items() if r != registration}
        self.routes.pop(registration, None)

    @staticmethod
    def _charge(route: _Route) -> None:
        if route.limit is not None:
            db = sqlite3.connect(route.directory / "usage.sqlite3")
            try:
                with db:
                    db.execute(
                        "CREATE TABLE IF NOT EXISTS usage(id INTEGER PRIMARY KEY CHECK(id=1), total INTEGER)"
                    )
                    db.execute("INSERT OR IGNORE INTO usage VALUES(1,0)")
                    if not db.execute(
                        "UPDATE usage SET total=total+1 WHERE total<?", (route.limit,)
                    ).rowcount:
                        raise HTTPException(429, "Registration request limit reached")
            finally:
                db.close()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Use private control for activation and scoped public tokens for clients."""
        req = Request(scope, receive)
        path = req.url.path
        auth = req.headers.get("authorization", "")
        registration: str | None
        try:
            if path == "/health":
                response = Response('{"status":"ok"}', media_type="application/json")
            elif path.startswith("/admin/"):
                if not secrets.compare_digest(auth, "Bearer " + self.admin):
                    raise HTTPException(401)
                _, _, verb, registration = path.split("/")
                if req.method == "GET" and verb == "capabilities":
                    if not re.fullmatch(
                        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", registration
                    ):
                        raise HTTPException(400)
                    await Response(
                        '{"schema_version":1,"service":"observer","operations":["activate","bindings","retire"]}',
                        media_type="application/json",
                    )(scope, receive, send)
                    return
                if req.method == "POST" and verb == "activate":
                    body = await req.json()
                    self.activate(registration, body["config"], body["upstream"])
                elif req.method == "POST" and verb == "retire":
                    self.retire(registration)
                elif (
                    req.method == "GET"
                    and verb == "bindings"
                    and registration in self.routes
                ):
                    await self.routes[registration].app(
                        {**scope, "path": "/admin/bindings"}, receive, send
                    )
                    return
                else:
                    raise HTTPException(404)
                response = Response("{}", media_type="application/json")
            else:
                registration = (
                    self.tokens.get(auth[7:]) if auth.startswith("Bearer ") else None
                )
                if registration is None:
                    raise HTTPException(401)
                route = self.routes[registration]
                self._charge(route)
                await route.app(scope, receive, send)
                return
        except HTTPException as exc:
            response = Response(status_code=exc.status_code)
        except (ValueError, KeyError, TypeError):
            response = Response(status_code=400)
        await response(scope, receive, send)


def _address(address: str, domain: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+@" + re.escape(domain), address):
        raise HTTPException(403, "Off-registration recipient")
    return address


async def _submission(client: httpx.AsyncClient, login: str, data: Json) -> None:
    domain = login.split("@")[1]
    drafts: dict[str, Json] = {}
    for method, args, _ in data["methodCalls"]:
        if method not in {
            "Core/echo",
            "Email/get",
            "Email/query",
            "Email/changes",
            "Email/queryChanges",
            "Email/set",
            "EmailSubmission/set",
            "EmailSubmission/get",
            "EmailSubmission/query",
            "Mailbox/get",
            "Mailbox/query",
            "Mailbox/changes",
            "Mailbox/set",
            "Thread/get",
            "Thread/changes",
            "Identity/get",
            "Identity/query",
        } or any(name.startswith("#") for name in args):
            raise HTTPException(403, "Forbidden JMAP operation")
        if method == "Email/set":
            drafts.update(args.get("create", {}))
        if method != "EmailSubmission/set":
            continue
        if set(args) - {
            "accountId",
            "create",
            "onSuccessUpdateEmail",
            "onSuccessDestroyEmail",
            "ifInState",
        }:
            raise HTTPException(403)
        for item in args.get("create", {}).values():
            if set(item) - {"identityId", "emailId", "envelope", "sendAt"}:
                raise HTTPException(403)
            email = item["emailId"]
            if "envelope" in item and item["envelope"] is not None:
                recipients = [r["email"] for r in item["envelope"]["rcptTo"]]
            else:
                if email.startswith("#"):
                    draft = drafts[email[1:]]
                else:
                    proof = await client.post(
                        "/jmap",
                        json={
                            "using": [
                                "urn:ietf:params:jmap:core",
                                "urn:ietf:params:jmap:mail",
                            ],
                            "methodCalls": [
                                [
                                    "Email/get",
                                    {
                                        "accountId": args["accountId"],
                                        "ids": [email],
                                        "properties": ["to", "cc", "bcc"],
                                    },
                                    "verify",
                                ]
                            ],
                        },
                    )
                    draft = proof.json()["methodResponses"][0][1]["list"][0]
                recipients = [
                    r["email"]
                    for key in ("to", "cc", "bcc")
                    for r in draft.get(key) or []
                ]
            if not recipients:
                raise HTTPException(403)
            item["envelope"] = {
                "mailFrom": {"email": login},
                "rcptTo": [{"email": _address(r, domain)} for r in recipients],
            }


def mail_policy() -> FastAPI:
    """Require an explicit same-domain delivery envelope on worker submissions.

    Returns
    -------
    fastapi.FastAPI
        Policy proxy guarding Stalwart JMAP endpoints.
    """
    app = FastAPI(docs_url=None, openapi_url=None, redoc_url=None)

    @app.get("/health")
    async def health() -> Response:
        return Response(status_code=200)

    @app.api_route("/{path:path}", methods=["GET", "POST"])
    async def proxy(path: str, request: Request) -> Response:
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Basic "):
            raise HTTPException(401)
        try:
            login = base64.b64decode(auth[6:], validate=True).decode().split(":", 1)[0]
            if not re.fullmatch(
                r"[a-zA-Z0-9_.+-]+@[a-z0-9][a-z0-9.-]*\.[a-z]{2,}", login
            ):
                raise HTTPException(403)
            async with httpx.AsyncClient(
                base_url="http://127.0.0.1:10080",
                headers={"Authorization": auth},
                trust_env=False,
            ) as client:
                if request.method == "POST" and path.rstrip("/") == "jmap":
                    body = await request.json()
                    await _submission(client, login, body)
                    reply = await client.post("/jmap", json=body)
                elif request.method == "GET" and path in {
                    ".well-known/jmap",
                    "jmap/session",
                }:
                    reply = await client.get("/" + path)
                else:
                    raise HTTPException(403)
        except (ValueError, KeyError, TypeError, IndexError, AttributeError):
            raise HTTPException(403) from None
        return Response(
            reply.content,
            reply.status_code,
            headers={
                key: reply.headers[key]
                for key in ("content-type", "location")
                if key in reply.headers
            },
        )

    return app


if __name__ == "__main__":
    import os

    import uvicorn

    name = sys.argv[1]
    if name == "mail-policy":
        uvicorn.run(mail_policy(), host="127.0.0.1", port=10081, access_log=False)
    else:
        factory = runpy.run_path(str(OPT / "extensions" / name / "serve.py"))[
            "create_app"
        ]
        uvicorn.run(
            Registry(name, factory, DATA / name / "state", os.environ["ADMIN_TOKEN"]),
            host="127.0.0.1",
            port=PORTS[name],
            access_log=False,
            lifespan="off",
        )
