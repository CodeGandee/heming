"""Repository-scoped Git transport helpers for worker grants."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from urllib.parse import quote, urlsplit

from heming.service_bindings import checked_endpoint


def parse_credential_query(lines: Iterable[str]) -> dict[str, str]:
    """Read one unambiguous request on Git's credential protocol.

    Parameters
    ----------
    lines
        Raw lines read from standard input.

    Returns
    -------
    dict[str, str]
        Parsed attributes, or an empty mapping for ambiguous requests.
    """
    query: dict[str, str] = {}
    for line in lines:
        stripped = line.rstrip("\r\n")
        if not stripped:
            break
        key, sep, value = stripped.partition("=")
        if not sep or "\x00" in value or "\r" in value:
            return {}
        if key in ("host", "path", "protocol", "username") and key in query:
            return {}
        query[key] = value
    return query


def _read_grant(credential_file: Path) -> dict[str, object]:
    grant = json.loads(credential_file.read_text(encoding="utf-8"))
    if not isinstance(grant, dict):
        raise TypeError("invalid Git grant")
    return grant


def _line(value: object) -> bool:
    return (
        isinstance(value, str) and bool(value) and not re.search(r"[\r\n\x00]", value)
    )


def resolve_git_credential(
    credential_file: Path,
    operation: str,
    query: Mapping[str, str],
) -> tuple[str, str] | None:
    """Return credentials only for this worker's exact HTTP(S) repository.

    Parameters
    ----------
    credential_file
        Private file with protocol, host including port, decoded repository
        path without a leading slash, username and password.
    operation
        Git credential helper operation. Only ``get`` yields credentials.
    query
        Git's attributes with ``credential.useHttpPath=true``.

    Returns
    -------
    tuple[str, str] | None
        Exact account and password, or no credentials for a mismatch,
        missing scope, anonymous read or SSH transport.
    """
    if operation != "get":
        return None
    credential = _read_grant(credential_file)
    username, password = credential.get("username"), credential.get("password")
    if (
        credential.get("anonymous")
        or credential.get("protocol") not in ("http", "https")
        or any(
            not _line(credential.get(field)) or credential[field] != query.get(field)
            for field in ("protocol", "host", "path")
        )
        or not _line(username)
        or not _line(password)
        or query.get("username", username) != username
    ):
        return None
    return str(username), str(password)


def format_git_credential(username: str, password: str) -> str:
    """Format a username/password pair in Git credential-helper wire format.

    Parameters
    ----------
    username
        Git account username.
    password
        Git account password or personal access token.

    Returns
    -------
    str
        Formatted newline-terminated credential response.
    """
    if not _line(username) or not _line(password):
        raise ValueError("invalid Git credential")
    return f"username={username}\npassword={password}\n"


def git_ssh(
    credential_file: Path, arguments: Sequence[str], *, known_hosts: Path | None = None
) -> int:
    """Run a Git SSH transfer using the pinned host file and scoped key.

    Parameters
    ----------
    credential_file
        Private SSH grant from the selected provider.
    arguments
        Git-generated transport arguments for ``ssh.variant=ssh``.
    known_hosts
        Verified host-side binding of the same trust file for operator use.

    Returns
    -------
    int
        Exit status of the SSH transport.
    """
    grant = _read_grant(credential_file)
    host, user, path = (grant.get(k) for k in ("host", "username", "path"))
    key, trust = grant.get("private_key"), grant.get("known_hosts")
    if known_hosts is not None:
        trust = str(known_hosts)
    if (
        grant.get("protocol") != "ssh"
        or not isinstance(host, str)
        or not isinstance(user, str)
        or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", user)
        or not isinstance(path, str)
        or not path
        or not isinstance(key, str)
        or not key
        or not isinstance(trust, str)
        or not re.fullmatch(r"/[a-zA-Z0-9_./-]+", trust)
        or not Path(trust).is_file()
        or Path(trust).resolve() != Path(trust)
    ):
        raise ValueError("invalid SSH grant")
    endpoint = urlsplit(checked_endpoint(f"ssh://{user}@{host}/{quote(path)}", "git"))
    if endpoint.netloc != f"{user}@{host}" or endpoint.username != user:
        raise ValueError("invalid SSH host")
    argv = list(arguments)
    if argv[:2] == ["-o", "SendEnv=GIT_PROTOCOL"]:
        del argv[:2]
    port = ["-p", str(endpoint.port)] if endpoint.port else []
    if len(argv) != len(port) + 2 or argv[:-1] != [
        *port,
        f"{user}@{endpoint.hostname}",
    ]:
        raise ValueError("unexpected Git SSH destination")
    command = shlex.split(argv[-1])
    if (
        len(command) != 2
        or command[0] not in ("git-upload-pack", "git-receive-pack")
        or command[1] != "/" + path
    ):
        raise ValueError("unexpected Git SSH operation")
    with tempfile.TemporaryDirectory() as temp:
        identity = Path(temp) / "identity"
        with identity.open("xb") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(key.encode())
        return subprocess.run(
            [
                "ssh",
                "-F",
                "/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "IdentityAgent=none",
                "-o",
                "GlobalKnownHostsFile=/dev/null",
                "-o",
                f"UserKnownHostsFile={trust}",
                "-o",
                "SendEnv=GIT_PROTOCOL",
                "-i",
                str(identity),
                *argv[:-1],
                shlex.join(command),
            ],
            check=False,
        ).returncode
