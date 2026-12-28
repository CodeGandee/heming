"""Prepare final worker checkouts with transient, repository-scoped Git grants."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from urllib.parse import urlsplit

from .binding import validate_bindings
from .common import read_yaml
from .native import inspect_project, prepare

type _Row = dict[str, Any]


def _helper(path: Path, ssh: bool) -> str:
    call = shlex.join(
        [
            "/usr/local/bin/heming-run-mgr",
            "git",
            "ssh" if ssh else "credential",
            str(path),
        ]
    )
    return call if ssh else "!" + call


def _checkout(home: Path, item: _Row, seed: str | None) -> str:
    grant = item["git-credential.json"]
    route = item["git.json"]
    destination = home / "project"
    private = home / ".heming/git-credential.json"
    branch, url = route["branch"], route["url"]
    scheme = urlsplit(url).scheme
    if (
        scheme not in {"http", "https", "ssh"}
        or route["credential_file"] != str(private)
        or home.resolve(strict=True) != home
        or destination.resolve() != destination
        or urlsplit(url).password is not None
    ):
        raise ValueError(f"invalid checkout binding for {home.name}")
    ssh = scheme == "ssh"
    prop = "core.sshCommand" if ssh else "credential.helper"
    env = {
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "PATH": os.environ["PATH"],
        "HOME": str(home),
    }
    if grant.get("ssl_ca"):
        env["GIT_SSL_CAINFO"] = grant["ssl_ca"]

    def git(cwd: Path, *args: str) -> str:
        result = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", *args],
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=True,
            timeout=120,
        )
        return result.stdout.decode().strip()

    try:
        if not destination.exists() or (
            destination.is_dir() and not any(destination.iterdir())
        ):
            with TemporaryDirectory() as temp, TemporaryDirectory(dir=home) as staging:
                auth = Path(temp) / "git-credential.json"
                auth.write_text(json.dumps(grant))
                checkout = Path(staging) / "project"
                git(
                    home,
                    "-c",
                    "credential.useHttpPath=true",
                    "-c",
                    "ssh.variant=ssh",
                    "-c",
                    "http.followRedirects=false",
                    "-c",
                    f"{prop}={_helper(auth, ssh)}",
                    "clone",
                    "--branch",
                    branch,
                    "--",
                    url,
                    str(checkout),
                )
                if seed:
                    try:
                        git(checkout, "merge-base", "--is-ancestor", seed, "HEAD")
                    except subprocess.CalledProcessError:
                        raise ValueError(f"seed mismatch for {home.name}") from None
                for key, value in {
                    prop: _helper(private, ssh),
                    "credential.useHttpPath": "true",
                    "http.followRedirects": "false",
                    "user.name": home.name,
                    "user.email": home.name + "@fleet.invalid",
                    **({"ssh.variant": "ssh"} if ssh else {}),
                }.items():
                    git(checkout, "config", "--local", key, value)
                checkout.rename(destination)
        if (
            not (destination / ".git").is_dir()
            or (destination / ".git").is_symlink()
            or git(destination, "config", "--local", "--get", "remote.origin.url")
            != url
            or git(destination, "branch", "--show-current") != branch
            or git(destination, "config", "--local", "--get-all", prop)
            != _helper(private, ssh)
        ):
            raise ValueError(f"checkout drift for {home.name}")
        return git(destination, "rev-parse", "HEAD")
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"checkout failed for {home.name}") from exc


def prepare_deployment(root: Path, supplied: _Row) -> _Row:
    """Use a private provider handoff to prepare an unlaunched run.

    Parameters
    ----------
    root, supplied
        Effective instantiation at final paths and the transient standard input
        from the external operator. No worker credential enters provenance.

    Returns
    -------
    dict of str to Any
        Prepared native profiles and verified checkout commit IDs.
    """
    bindings = validate_bindings(root, public_only=True)
    config = bindings["config"]
    work = Path(config["workspace_root"]) / "agents"
    workers = bindings["agents"]
    member = supplied.get("member")
    if member is not None:
        if member not in workers:
            raise ValueError("unknown isolated worker")
        workers = {member: workers[member]}
    sources = supplied["checkouts"]
    refs = frozenset(supplied["model_relay_refs"])
    if (
        supplied["run_id"] != config["run_id"]
        or supplied["registration"] != config["registration"]
        or set(sources) != (set(workers) if config.get("git") else set())
        or any(
            (
                config["git"].get("url")
                and link["git.json"]["url"] != config["git"]["url"]
            )
            or link["git.json"]["branch"] != workers[aid]["git_branch"]
            for aid, link in sources.items()
        )
    ):
        raise ValueError("preparation scope or Git binding drift")
    base = root if member is None else root.parent / "worker-runtime" / member
    receipt = base / "provenance/manifest.yaml"
    prior = read_yaml(receipt).get("prepare") if receipt.exists() else None
    native = inspect_project(root, member=member) if prior else None
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {
            aid: pool.submit(_checkout, work / aid, data, supplied["seed"])
            for aid, data in sources.items()
        }
        commits = {aid: request.result() for aid, request in futures.items()}
    if native is None:
        native = prepare(root, relay_refs=refs, member=member)
    return {**native, "checkouts": commits}
