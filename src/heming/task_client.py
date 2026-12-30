"""Scoped HTTPS transport and operator provisioning for task roles."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .mgr.sockets import operator_acl
from .plugins import TaskRuntimeSpec

type Row = dict[str, Any]


def _put(path: Path, content: bytes, uid: int) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as writer:
        try:
            writer.write(content)
            writer.flush()
            os.fsync(writer.fileno())
            os.setxattr(
                writer.fileno(), "system.posix_acl_access", operator_acl(6, {uid: 4})
            )
            os.replace(writer.name, path)
        finally:
            Path(writer.name).unlink(missing_ok=True)


def provision_clients(
    root: Path,
    runtime: TaskRuntimeSpec,
    registration: str,
    generations: dict[str, int],
    hostnames: dict[str, str],
    uids: dict[str, int],
) -> None:
    """Publish one private directory per role under an operator-owned root.

    Parameters
    ----------
    root, runtime, registration
        Private credential source and the verified task selection.
    generations, hostnames, uids
        Protected role identities. Rotate credentials on either generation change.
    """
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.resolve() != root.absolute() or root.stat().st_mode & 0o022:
        raise ValueError("insecure credential root")
    for role in ["agent", *(s.role for s in runtime.services)]:
        directory = root / role
        if directory.is_symlink():
            raise ValueError("redirected credential directory")
        directory.mkdir(mode=0o700, exist_ok=True)
        os.setxattr(
            directory, "system.posix_acl_access", operator_acl(7, {uids[role]: 5})
        )
    for service in runtime.services:
        role = service.role
        if not service.private_port:
            continue
        name = hostnames[role]
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,127}", name):
            raise ValueError("invalid task hostname")
        directory = root / role
        server = directory / "server.json"
        client = root / "agent" / f"{role}.json"
        scope = {
            "registration": registration,
            "service": role,
            "caller": "agent",
            "generation": generations["agent"],
            "service_generation": generations[role],
            "protocol": service.protocol,
        }
        grants = {
            op.action: op.targets
            for op in runtime.operations
            if op.service == role and op.access == "mediated"
        }
        token = secrets.token_urlsafe(32)
        cert = directory / "server.crt"
        key = directory / "server.key"
        if server.exists():
            old = json.loads(server.read_bytes())
            if (
                any(
                    scope[k] != old["scope"][k]
                    for k in ("registration", "caller", "service", "protocol")
                )
                or any(
                    scope[k] < old["scope"][k]
                    for k in ("generation", "service_generation")
                )
                or old["grants"] != grants
            ):
                raise ValueError("foreign or stale task attachment")
            if scope == old["scope"] and client.is_file():
                previous = json.loads(client.read_bytes())
                if previous["scope"] == scope:
                    token = previous["token"]
        if not cert.exists() and not server.exists():
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                subprocess.run(
                    [
                        "openssl",
                        "req",
                        "-x509",
                        "-newkey",
                        "rsa:2048",
                        "-nodes",
                        "-days",
                        "365",
                        "-subj",
                        f"/CN={name}",
                        "-addext",
                        f"subjectAltName=DNS:{name}",
                        "-keyout",
                        f"{tmp}/key",
                        "-out",
                        f"{tmp}/cert",
                    ],
                    check=True,
                    stderr=subprocess.DEVNULL,
                    timeout=30,
                )
                _put(key, Path(tmp, "key").read_bytes(), uids[role])
                _put(cert, Path(tmp, "cert").read_bytes(), uids[role])
        if not key.is_file():
            raise ValueError("missing server key")
        public = {
            "host": name,
            "port": service.private_port,
            "scope": scope,
            "health": service.health,
            "drain": service.drain,
        }
        secret = {
            **public,
            "requires_resource": any(need.role == role for need in runtime.resources),
            "grants": grants,
            "digest": hashlib.sha256(token.encode()).hexdigest(),
            "public_port": service.public_port,
        }
        _put(server, json.dumps(secret).encode(), uids[role])
        _put(
            client,
            json.dumps({**public, "token": token, "ca": cert.read_text()}).encode(),
            uids["agent"],
        )


@dataclass(frozen=True)
class TaskClient:
    """Limit requests to an operator-pinned endpoint and current service scope."""

    path: Path
    registration: str
    role: str

    def call(self, action: str, **payload: Any) -> Row:
        """Send one bounded request without redirects, proxies or automatic retry."""
        try:
            settings = json.loads(self.path.read_bytes())
            scope = settings["scope"]
            if (
                scope["registration"] != self.registration
                or scope["service"] != self.role
                or scope["caller"] != "agent"
            ):
                raise ValueError
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            tls.load_verify_locations(cadata=settings["ca"])
            conn = http.client.HTTPSConnection(
                settings["host"], settings["port"], timeout=4, context=tls
            )
            try:
                conn.request(
                    "POST",
                    "/v1/task",
                    json.dumps(
                        {"scope": scope, "action": action, "payload": payload},
                        allow_nan=False,
                    ).encode(),
                    {
                        "Authorization": "Bearer " + settings["token"],
                        "Content-Type": "application/json",
                    },
                )
                reply = conn.getresponse()
                result = json.loads(reply.read(65537))
                if (
                    reply.status != 200
                    or not isinstance(result, dict)
                    or result.get("scope") != scope
                    or not isinstance(result.get("result"), dict)
                ):
                    raise ValueError
                return dict(result["result"])
            finally:
                conn.close()
        except (
            ValueError,
            KeyError,
            TypeError,
            http.client.HTTPException,
            RecursionError,
            OSError,
        ):
            raise ConnectionError("task endpoint unavailable") from None


def observe(path: Path, *, drain: bool = False) -> dict[str, bool]:
    """Observe health, authenticated access and drain completion independently."""
    report = {"healthy": False, "authorized": False, "drained": False}
    try:
        data = json.loads(path.read_bytes())
        if "grant" in data:
            from .service_protocol import call, client_file

            if not drain:
                report["authorized"] = (
                    call(client_file(path), "authorize")["authorized"] is True
                )
                report["healthy"] = report["authorized"]
            return report
        client = TaskClient(
            path, data["scope"]["registration"], data["scope"]["service"]
        )
        report["healthy"] = client.call(data["health"]).get("healthy") is True
        report["authorized"] = client.call("authorize").get("authorized") is True
        if drain and report["authorized"]:
            report["drained"] = client.call(data["drain"]).get("drained") is True
    except (OSError, KeyError, ValueError, TypeError):
        pass
    return report


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("probe", "drain"):
        raise SystemExit(2)
    print(json.dumps(observe(Path(sys.argv[2]), drain=sys.argv[1] == "drain")))
