"""Unprivileged loopback transport for a single verified HTTPS CCCC gateway."""

from __future__ import annotations

import json
import ssl
import sys
import time
from http.client import HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from heming.support import Service

_TRUST = Path("/opt/heming/config/trust")
_TIMEOUT = 30
_MAX_BYTES = 32 * 1024 * 1024


def selection(route: object) -> Service:
    """Validate a closed set of listener, upstream and public trust options.

    Parameters
    ----------
    route
        Non-secret relay selection supplied by run init.

    Returns
    -------
    Service
        A verified pair of endpoints sharing the same path prefix.
    """
    if not isinstance(route, dict) or not {"endpoint", "upstream"} <= route.keys():
        raise ValueError("Invalid CCCC relay selection")
    grant = Service(
        mode="attach",
        owner="external",
        native_id="cccc",
        endpoint=route["endpoint"],
        relay_upstream=route["upstream"],
        trust_ref=route.get("trust_ref"),
    )
    if grant.chat_relay() != route:
        raise ValueError("Invalid CCCC relay selection")
    return grant


def _server(route: object) -> ThreadingHTTPServer:
    grant = selection(route)
    local = urlsplit(grant.endpoint)
    remote = urlsplit(grant.relay_upstream or "")
    if (
        remote.scheme != "https"
        or not remote.hostname
        or not local.hostname
        or not local.port
    ):
        raise ValueError("Expected an HTTPS relay")
    host = remote.hostname
    ca = _TRUST / grant.trust_ref if grant.trust_ref else None
    if ca and (not ca.is_file() or ca.resolve() != ca):
        raise ValueError("Invalid CCCC trust reference")
    context = ssl.create_default_context(cafile=ca)
    context.hostname_checks_common_name = False
    prefix = remote.path.rstrip("/") + "/v1/cccc/"
    proof = "X-Houmao-CCCC-Proof"

    class Gateway(BaseHTTPRequestHandler):
        timeout = _TIMEOUT

        def log_message(self, format: str, *args: object) -> None:
            del format, args

        def do_GET(self) -> None:
            self._client_request(("identity", "stream"))

        def do_POST(self) -> None:
            self._client_request(("challenge", "rpc"))

        def _client_request(self, allowed: tuple[str, ...]) -> None:
            path = self.path.partition("?")[0]
            if (
                path not in {prefix + name for name in allowed}
                or self.requestline.split()[1] != self.path
            ):
                self.send_error(403)
                return
            proofs = self.headers.get_all(proof, [])
            lengths = self.headers.get_all("Content-Length", [])
            signed = path in (prefix + "stream", prefix + "rpc")
            if (
                "Transfer-Encoding" in self.headers
                or "Authorization" in self.headers
                or len(proofs) != int(signed)
                or (signed and not proofs[0].strip())
                or (self.command == "GET" and lengths not in ([], ["0"]))
            ):
                self.send_error(400)
                return
            headers = {proof: proofs[0]} if signed else {}
            payload = None
            if self.command == "POST":
                if (
                    len(lengths) != 1
                    or len(lengths[0]) > 9
                    or not lengths[0].isascii()
                    or not lengths[0].isdecimal()
                    or not 0 < int(lengths[0]) <= _MAX_BYTES
                ):
                    self.send_error(400)
                    return
                size = int(lengths[0])
                payload = self.rfile.read(size)
                if len(payload) != size:
                    self.send_error(400)
                    return
                headers["Content-Type"] = "application/json"
            upstream = HTTPSConnection(
                host, remote.port or 443, context=context, timeout=_TIMEOUT
            )
            started = False
            try:
                upstream.request(self.command, self.path, body=payload, headers=headers)
                response = upstream.getresponse()
                if 300 <= response.status < 400:
                    self.send_error(502)
                    return
                streaming = path == prefix + "stream" and response.status == 200
                if not streaming:
                    body = response.read(_MAX_BYTES + 1)
                    if len(body) > _MAX_BYTES:
                        self.send_error(502)
                        return
                self.send_response(response.status)
                self.send_header(
                    "Content-Type",
                    "application/x-ndjson" if streaming else "application/json",
                )
                if not streaming:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                started = True
                if not streaming:
                    self.wfile.write(body)
                    return
                deadline = time.monotonic() + _TIMEOUT
                remaining = _MAX_BYTES
                while remaining and time.monotonic() < deadline:
                    frame = response.read1(min(65536, remaining))
                    if not frame:
                        return
                    self.wfile.write(frame)
                    remaining -= len(frame)
            except (OSError, HTTPException, ValueError):
                if not started:
                    self.send_error(502)
            finally:
                upstream.close()

    return ThreadingHTTPServer((local.hostname, local.port), Gateway)


if __name__ == "__main__":
    with _server(json.loads(sys.argv[1])) as relay:
        relay.serve_forever()
