"""Git protocol operations for pre-issued resources, independent of hosting vendor."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import unquote, urlsplit

from heming.service_bindings import checked_endpoint
from heming.support import TEST_ACCOUNT, Agent

from .native import basic, consumer
from .session import Blocked, Json, Session, private_write, require


def _test_branches_enabled(s: Session) -> bool:
    spec = s.request.services[s.git]
    return bool(
        spec.extensions.get("test_branches")
        or s.request.extensions.get("reference_git")
        or spec.reference_endpoint
    )


def _git(
    cwd: Path,
    credentials: tuple[str, str] | None,
    *args: str,
    extra_env: dict[str, str] | None = None,
) -> str:
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(cwd),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        **(extra_env or {}),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_COUNT": "1" if credentials else "0",
    }
    if credentials:
        env.update(
            GIT_CONFIG_KEY_0="http.extraHeader",
            GIT_CONFIG_VALUE_0="Authorization: " + basic(credentials),
        )
    try:
        result = subprocess.run(
            [
                "git",
                "-c",
                f"safe.directory={cwd}",
                "-c",
                "http.followRedirects=false",
                "-c",
                "credential.helper=",
                *args,
            ],
            cwd=cwd,
            env=env,
            capture_output=True,
            timeout=60,
            text=True,
            check=False,
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        raise Blocked("git_unreachable", retryable=True) from None
    if result.returncode:
        diagnostic = result.stderr.lower()
        if any(
            marker in diagnostic
            for marker in (
                "failed to connect",
                "connection refused",
                "could not resolve",
                "time out",
                "timed out",
                "no route to host",
            )
        ):
            raise Blocked("git_unreachable", retryable=True)
        if any(
            marker in diagnostic for marker in ("certificate", "host key verification")
        ):
            raise Blocked("git_trust")
        if any(
            marker in diagnostic
            for marker in (
                "authentication failed",
                "permission denied",
                "returned error: 403",
                "returned error: 401",
            )
        ):
            raise Blocked("git_access_denied")
        if args[0] == "ls-remote":
            raise Blocked("git_protocol")
        raise Blocked("git_" + args[0].replace("-", "_"), retryable=True)
    return result.stdout.strip()


def _proof(s: Session, item: Json, agent: Agent, *, mirror: bool = False) -> Json:
    key = s.git
    spec = s.request.services[key]
    seed = s.inputs(key).get("seed_commit")
    require(
        isinstance(seed, str)
        and re.fullmatch("[a-f0-9]{40}", seed)
        and (not spec.seed_commit or seed == spec.seed_commit)
        and (not s.request.seed or s.request.seed.commit == seed),
        "seed_mismatch",
    )
    assert isinstance(seed, str)
    if agent.agent_id == TEST_ACCOUNT:
        url = spec.reference_endpoint
        assert url
        target = checked_endpoint(
            s.inputs(key)["reference"].get("consumer_endpoint", url), "git"
        )
        require(not item.get("anonymous"), "public_reference")
    else:
        url = spec.endpoint
        target = consumer(s, key)
    public = urlsplit(url)
    operator = urlsplit(target)
    if item.get("anonymous"):
        require(
            spec.anonymous_read
            and not {"private_key", "username", "password"}.intersection(item)
            and public.scheme in {"http", "https"},
            "git_anonymous_denied",
        )
    require(
        public.path == operator.path
        and public.scheme == operator.scheme
        and public.path.strip("/"),
        "repository_endpoint",
    )
    base: Json = {
        "protocol": public.scheme,
        "host": public.netloc.rpartition("@")[2],
        "path": unquote(public.path.lstrip("/")),
    }
    user = item.get("username")
    trust = s.trust(key)
    trust_dir = "/run/heming/trust" if mirror else "/opt/heming/config/trust"
    login: tuple[str, str] | None = None
    with tempfile.TemporaryDirectory(dir=s.paths.state) as td:
        path = Path(td)
        env: dict[str, str] = {}
        if public.scheme == "ssh":
            user = user or public.username
            require(
                user
                and public.username == operator.username == user
                and trust
                and isinstance(item.get("private_key"), str)
                and item["private_key"],
                "git_ssh_credential",
            )
            assert trust
            private_write(path / "identity", item["private_key"].encode())
            env["GIT_SSH_COMMAND"] = shlex.join(
                [
                    "ssh",
                    "-F",
                    "/dev/null",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    "GlobalKnownHostsFile=/dev/null",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    f"UserKnownHostsFile={trust}",
                    "-i",
                    str(path / "identity"),
                ]
            )
            base.update(
                username=user,
                private_key=item["private_key"],
                known_hosts=f"{trust_dir}/{spec.trust_ref}",
            )
        else:
            if user or item.get("password"):
                require(
                    isinstance(user, str)
                    and user
                    and isinstance(item.get("password"), str)
                    and item["password"]
                    and not any(c in (user + item["password"]) for c in "\r\n\x00"),
                    "git_credential",
                )
                login = str(user), item["password"]
                base.update(username=user, password=item["password"])
            else:
                require(item.get("anonymous") is True, "missing_git_credential")
                base["anonymous"] = True
            if trust:
                env["GIT_SSL_CAINFO"] = str(trust)
                base["ssl_ca"] = f"{trust_dir}/{spec.trust_ref}"
        refs = [agent.ref]
        if _test_branches_enabled(s) and agent.agent_id != TEST_ACCOUNT:
            refs.append(agent.test_ref)
        seen = {
            k: v
            for v, k in (
                line.split("\t")
                for line in _git(
                    path,
                    login,
                    "ls-remote",
                    "--heads",
                    target,
                    *spec.protected_branches,
                    *refs,
                    extra_env=env,
                ).splitlines()
            )
        }
        require(seen, "git_protocol")
        require(
            all(
                seen.get("refs/heads/" + branch) == seed
                for branch in spec.protected_branches
            )
            and (
                agent.agent_id != TEST_ACCOUNT
                or seen.get("refs/heads/" + agent.ref) == seed
            ),
            "seed_mismatch",
        )
        require(
            all(
                re.fullmatch("[a-f0-9]{40}", seen.get("refs/heads/" + ref, ""))
                for ref in refs
            ),
            "git_ref",
        )
        for ref in refs:
            branch = "refs/heads/" + ref
            if seen[branch] == seed:
                continue
            _git(path, None, "init", "--quiet", "--bare")
            _git(
                path,
                login,
                "fetch",
                "--quiet",
                "--no-tags",
                target,
                branch,
                extra_env=env,
            )
            require(
                _git(path, None, "rev-parse", "FETCH_HEAD") == seen[branch],
                "branch_moved",
            )
            require(
                _git(path, None, "merge-base", seed, "FETCH_HEAD") == seed,
                "branch_ancestry",
            )
        if mirror:
            require(
                item.get("read_only") is True or base.get("anonymous"),
                "mirror_permission",
            )
            return {**base, "url": url, "seed_commit": seed}
        return base


def enroll(s: Session, agent: Agent) -> Json:
    """Verify a permitted repository and return the worker's scoped Git files.

    Parameters
    ----------
    s
        Current private session bindings.
    agent
        Logical member being enrolled.

    Returns
    -------
    dict of str to Any
        Clone configuration and separate repository-specific credentials.
    """
    aid = agent.agent_id
    data = s.inputs(s.git)
    grant = (
        data.get("reference", {}).get("grant")
        if aid == TEST_ACCOUNT
        else data.get("agents", {}).get(aid)
    )
    require(isinstance(grant, dict), "missing_git_grant")
    cred = _proof(s, grant, agent)
    identity = cred.get("username") or "anonymous"
    spec = s.request.services[s.git]
    if aid == TEST_ACCOUNT:
        repo = spec.reference_endpoint
        assert repo
        _separate(data, grant)
    else:
        repo = spec.endpoint
        require(
            (
                cred.get("anonymous")
                or grant.get("account", identity) == agent.git_account
            )
            and grant.get("branch", agent.ref) == agent.ref,
            "git_account",
        )
    s.observe("account/" + aid, identity, parent=repo, secret=True)
    seed = data["seed_commit"]
    s.observe("branch/" + aid, agent.ref, parent=repo, attributes=seed)
    include_test = _test_branches_enabled(s)
    if include_test:
        if aid != TEST_ACCOUNT:
            s.observe("test-branch/" + aid, agent.test_ref, parent=repo)
        s.observe("clone/" + aid, repo, parent=repo)
    private = (
        agent.worker_dir if aid == TEST_ACCOUNT else agent.worker_dir + "/.heming"
    )
    return {
        "git-credential.json": cred,
        "git.json": {
            "url": repo,
            "branch": agent.ref,
            **({"test_branch": agent.test_ref} if include_test else {}),
            "credential_file": private + "/git-credential.json",
        },
    }


def _separate(data: Json, grant: Json) -> None:
    for member in data.get("agents", {}).values():
        for field in ("password", "private_key"):
            require(
                not grant.get(field) or grant.get(field) != member.get(field),
                "shared_mirror_credential",
            )


def mirror(s: Session, agent: Agent) -> Json:
    """Verify separate read-only access for a mirror consumer.

    Parameters
    ----------
    s
        Active session.
    agent
        Member whose repository mirror is verified.

    Returns
    -------
    dict of str to Any
        Verified read-only mirror credentials and seed commit.
    """
    data = s.inputs(s.git)
    source = data.get("reference", {}) if agent.agent_id == TEST_ACCOUNT else data
    grant = source.get("mirror")
    require(isinstance(grant, dict), "missing_git_mirror")
    assert isinstance(grant, dict)
    _separate(data, grant)
    if reference := data.get("reference"):
        _separate({"agents": {"reference": reference["grant"]}}, grant)
    return _proof(s, grant, agent, mirror=True)
