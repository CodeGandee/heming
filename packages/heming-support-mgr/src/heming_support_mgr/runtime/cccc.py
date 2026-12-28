"""Verify the persistent, native CCCC and Houmao gateway installation."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from heming.support_installation import (
    ADMIN,
    DATA,
    ENV_PREFIX,
    digest,
    installation_alias,
    require,
)

ORIGIN = "http://127.0.0.1:18850"
ROUTE = Path("/run/heming-cccc-ready")
INSTALLATION_STAMP = "native/.heming-installation"
FILES = (
    "native/.cccc-rust-v1",
    "native/groups",
    "native/registry.json",
    "native/secrets",
    INSTALLATION_STAMP,
    "gateway/installation",
    "gateway/coordination.sqlite3",
    ".gateway.installation",
)
type Json = dict[str, Any]


def _root() -> Path:
    return DATA / "cccc" / "state"


def _installation() -> str:
    return os.environ[f"{ENV_PREFIX}INSTALLATION_ID"]


def _cli(*args: str, timeout: int = 8) -> str:
    result = subprocess.run(
        args, check=False, capture_output=True, text=True, timeout=timeout
    )
    require(result.returncode == 0, "cccc/" + args[0] + "/" + args[1])
    return result.stdout


def _host_file(path: Path) -> None:
    # The host operator can transfer these public files without reading any key.
    path.chmod(0o600)
    os.chown(path, ADMIN.stat().st_uid, ADMIN.stat().st_gid)


def _tls(fresh: bool) -> None:
    alias = installation_alias(_installation())
    ca = ADMIN / "cccc-ca.pem"
    cert = ADMIN / "cccc-cert.pem"
    key = ADMIN / "cccc-key.pem"
    if fresh:
        with tempfile.TemporaryDirectory(dir=ADMIN) as name:
            issuer = str(Path(name) / "issuer.key")
            csr = str(Path(name) / "alias.csr")
            common = ["openssl", "req", "-new", "-newkey", "ed25519", "-nodes"]
            _cli(
                *common,
                "-x509",
                "-days",
                "3650",
                "-subj",
                f"/CN={alias} issuer",
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",
                issuer,
                "-out",
                str(ca),
            )
            _cli(
                *common,
                "-subj",
                f"/CN={alias}",
                "-addext",
                f"subjectAltName=DNS:{alias}",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-keyout",
                str(key),
                "-out",
                csr,
            )
            _cli(
                "openssl",
                "x509",
                "-req",
                "-in",
                csr,
                "-CA",
                str(ca),
                "-CAkey",
                issuer,
                "-days",
                "825",
                "-copy_extensions",
                "copy",
                "-out",
                str(cert),
            )
        _host_file(ca)
    for path in (ca, cert, key):
        require(path.resolve() == path and path.is_file(), "cccc/tls")
    require(
        key.stat().st_uid == os.getuid() and not key.stat().st_mode & 0o077,
        "cccc/tls-key",
    )
    _cli(
        "openssl",
        "verify",
        "-purpose",
        "sslserver",
        "-verify_hostname",
        alias,
        "-CAfile",
        str(ca),
        str(cert),
    )


def _prepare(uid: int, gid: int) -> None:
    """Generate the initial protected seed only in a brand-new allocation."""
    require(not any(ADMIN.glob("cccc-*")), "cccc/orphaned-credentials")
    native = _root() / "native"
    native.mkdir(mode=0o700)
    os.chown(native, uid, gid)
    _cli(
        "houmao-cccc",
        "--json",
        "key",
        "generate",
        "--output",
        str(ADMIN / "cccc-admin.json"),
    )
    _tls(True)


def _command() -> list[str]:
    signer = ADMIN / "cccc-admin.json"
    require(signer.is_file() and signer.resolve() == signer, "cccc/missing-seed")
    public = json.loads(
        _cli("houmao-cccc", "--json", "key", "export", "--signer", str(signer))
    )["public_key"]
    require(isinstance(public, str) and public.startswith("ssh-ed25519 "), "cccc/seed")
    # A nonempty seed is mandatory on every launch. Houmao ignores a seed on a
    # retained keyed roster and refuses to start with a retained empty roster.
    return [
        "houmao-cccc-gateway",
        "--cccc-home",
        str(_root() / "native"),
        "--state-dir",
        str(_root() / "gateway"),
        "--host",
        "127.0.0.1",
        "--port",
        "18850",
        "--admin-key",
        "support=" + public,
    ]


def _native_ready() -> bool:
    """Probe the exact private Unix address selected by the gateway."""
    directory = _root() / "native" / "daemon"
    metadata = json.loads((directory / "ccccd.addr.json").read_bytes())
    path = directory / "ccccd.sock"
    if (
        metadata["v"] != 1
        or metadata["transport"] != "unix"
        or metadata["path"] != str(path)
        or path.resolve() != path
    ):
        return False
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(2)
        client.connect(str(path))
        client.sendall(b'{"v":1,"op":"ping","args":{}}\n')
        with client.makefile("rb") as stream:
            reply = json.loads(stream.readline(16384))
    return bool(
        reply["v"] == 1
        and reply["ok"] is True
        and reply["result"]["ipc_v"] == 1
        and reply["result"]["capabilities"]["events_stream"] is True
        and reply["result"]["pid"] == metadata["pid"]
    )


def _pin() -> Json:
    pin = json.loads((ADMIN / "cccc-service.json").read_bytes())
    require(
        pin["installation_id"] == _installation()
        and pin["ca_sha256"] == digest(ADMIN / "cccc-ca.pem"),
        "cccc/installation-drift",
    )
    return dict(pin)


def _authenticated(pin: Json) -> None:
    status = json.loads(
        _cli(
            "houmao-cccc-gateway",
            "admin",
            "--endpoint",
            ORIGIN,
            "--service-id",
            pin["service_id"],
            "--service-public-key",
            pin["service_public_key"],
            "--signer",
            str(ADMIN / "cccc-admin.json"),
            "status",
            timeout=4,
        )
    )
    require(
        status["service_id"] == pin["service_id"]
        and status["mode"] == "keyed"
        and type(status["counts"]["keys"]) is int
        and status["counts"]["keys"] > 0,
        "cccc/unprotected-gateway",
    )


def _gateway_ready() -> bool:
    """Trust a first key only after authenticating it with the private seed."""
    path = ADMIN / "cccc-service.json"
    if path.exists() or (DATA / "cccc/.initialized").exists():
        _authenticated(_pin())
    else:
        snapshot = json.loads((_root() / "gateway/service.json").read_bytes())
        pin = {
            "installation_id": _installation(),
            "service_id": snapshot["service_id"],
            "service_public_key": snapshot["service_public_key"],
            "ca_sha256": digest(ADMIN / "cccc-ca.pem"),
        }
        _authenticated(pin)
        # Pair this native home with the verified coordinator. The database,
        # both gateway installation markers and the trusted receipt must agree.
        stamp = _root() / INSTALLATION_STAMP
        encoded = json.dumps(pin, sort_keys=True)
        with stamp.open("x") as target:
            target.write(encoded)
        owner = stamp.parent.stat()
        os.chown(stamp, owner.st_uid, owner.st_gid)
        with path.open("x") as target:
            target.write(encoded)
        _host_file(path)
    return True


def _inventory(uid: int) -> Json:
    """Verify both stores before reuse, including any SQLite recovery files."""
    root = _root()
    pin = _pin()
    require(root.resolve() == root and root.stat().st_uid == uid, "cccc/state")
    for relative in ("native", "gateway", *FILES):
        file = root / relative
        require(
            file.resolve() == file
            and file.stat().st_uid == uid
            and (
                file.is_dir()
                if relative in {"native", "gateway", "native/groups", "native/secrets"}
                else file.is_file() and file.stat().st_nlink == 1
            ),
            "cccc/" + relative,
        )
    db = root / "gateway/coordination.sqlite3"
    for file in [db, *db.parent.glob(db.name + "-*")]:
        require(
            file.is_file()
            and file.resolve() == file
            and file.stat().st_uid == uid
            and not file.stat().st_mode & 0o077
            and file.stat().st_nlink == 1,
            "cccc/coordination",
        )
    require(
        json.loads((root / INSTALLATION_STAMP).read_bytes()) == pin,
        "cccc/native-mismatch",
    )
    marker = root / ".gateway.installation"
    require(
        marker.read_bytes() == (db.parent / "installation").read_bytes(),
        "cccc/gateway-mismatch",
    )
    return {
        "service": pin,
        "native_inode": (root / "native").stat().st_ino,
        "gateway_inode": db.parent.stat().st_ino,
        "coordination_inode": db.stat().st_ino,
        "marker_sha256": digest(marker),
        "backup": [
            "state/native/",
            "state/gateway/",
            "state/.gateway.installation",
            ".initialized",
            "env-mgr/cccc-admin.json",
            "env-mgr/cccc-service.json",
            "env-mgr/cccc-ca.pem",
            "env-mgr/cccc-cert.pem",
            "env-mgr/cccc-key.pem",
        ],
    }


def _verify_stores(record: Json, uid: int) -> None:
    require(
        record.get("files") == list(FILES) and "cccc" in record, "cccc/legacy-store"
    )
    require(_inventory(uid) == record["cccc"], "cccc/store-pair")
    _tls(False)
