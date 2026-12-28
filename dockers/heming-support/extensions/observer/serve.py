"""Per-member authenticated, streaming OpenAI-compatible observation route."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse


def create_app(config: dict[str, Any], key: str, admin: str, log: Path) -> FastAPI:
    """Bind one immutable member revision to a fixed model origin.

    Parameters
    ----------
    config
        Supervisor-selected service configuration.
    key
        Private upstream model provider credential.
    admin
        Private administration bearer token.
    log
        Restricted event journal containing metadata only.

    Returns
    -------
    fastapi.FastAPI
        Configured streaming observation proxy application.
    """
    base = (config.get("upstream_url") or "https://api.deepseek.com/v1").rstrip("/")
    url = urlsplit(base)
    if (
        not url.hostname
        or url.scheme not in ("http", "https")
        or url.username
        or url.query
        or url.fragment
    ):
        raise ValueError("Invalid provider origin")
    revision = config["revision"]
    tokens = {item["token"]: item["agent_id"] for item in config["agents"]}
    if (
        not revision
        or not key
        or not admin
        or len(tokens) != len(config["agents"])
        or len(set(tokens.values())) != len(tokens)
        or any(len(t) < 16 or t in (admin, key) for t in tokens)
    ):
        raise ValueError("Invalid observer bindings")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "observer", "revision": revision}

    @app.get("/admin/bindings")
    async def bindings(request: Request) -> dict[str, Any]:
        if not secrets.compare_digest(
            request.headers.get("authorization", ""), "Bearer " + admin
        ):
            raise HTTPException(401, "Invalid administrator")
        return {
            "revision": revision,
            "agents": [
                {
                    "agent_id": agent,
                    "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                }
                for token, agent in tokens.items()
            ],
        }

    @app.get("/v1/models")
    @app.post("/v1/chat/completions")
    @app.post("/v1/responses")
    async def relay(request: Request) -> StreamingResponse:
        auth = request.headers.get("authorization", "")
        agent = tokens.get(auth[7:]) if auth.startswith("Bearer ") else None
        if agent is None:
            raise HTTPException(401, "Invalid model credential")
        # Only the declared operation, body and service-owned bearer reach the provider.
        route = request.url.path.removeprefix("/v1")
        body = await request.body()
        if len(body) > 16 * 1024 * 1024:
            raise HTTPException(413, "Model request too large")
        started = time.time()
        client = httpx.AsyncClient(timeout=600, follow_redirects=False)
        try:
            upstream = await client.send(
                client.build_request(
                    request.method,
                    base + route,
                    content=body,
                    headers={
                        "Authorization": "Bearer " + key,
                        "Content-Type": "application/json",
                    },
                ),
                stream=True,
            )
        except httpx.HTTPError:
            await client.aclose()
            raise HTTPException(502, "Model upstream unavailable") from None
        if upstream.status_code != 200:
            await upstream.aclose()
            await client.aclose()
            raise HTTPException(upstream.status_code, "Model upstream rejected request")

        async def stream() -> AsyncIterator[bytes]:
            count = 0
            complete = False
            try:
                async for chunk in upstream.aiter_bytes():
                    count += len(chunk)
                    yield chunk
                complete = True
            finally:
                await upstream.aclose()
                await client.aclose()
                event = {
                    "agent_id": agent,
                    "revision": revision,
                    "route": route,
                    "started": started,
                    "finished": time.time(),
                    "complete": complete,
                    "bytes": count,
                }
                with log.open("a") as output:
                    output.write(json.dumps(event) + "\n")
                log.chmod(0o600)

        return StreamingResponse(
            stream(),
            media_type=upstream.headers.get("content-type", "application/json"),
        )

    return app


def main() -> None:
    """Start the supervisor-selected observer with private upstream credentials."""
    import uvicorn

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18002)
    args = parser.parse_args()
    app = create_app(
        json.loads(args.config.read_text()),
        os.environ["UPSTREAM_SECRET"],
        os.environ["ADMIN_TOKEN"],
        Path("/var/lib/heming/observer/state/requests.jsonl"),
    )
    uvicorn.run(app, host=args.host, port=args.port, access_log=False)


if __name__ == "__main__":
    main()
