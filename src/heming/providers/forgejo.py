"""Private repositories, member branch policy, and optional read-only mirrors."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from heming.support import TEST_ACCOUNT, Agent

from .git import _git
from .native import administrator, basic, http, identity, origin
from .session import Json, Session, require, sha


def _mirror_enabled(s: Session) -> bool:
    spec = s.request.services[s.git]
    return bool(
        spec.extensions.get("enable_mirror")
        or s.request.extensions.get("reference_git")
    )


def _test_branches_enabled(s: Session) -> bool:
    spec = s.request.services[s.git]
    return bool(
        spec.extensions.get("test_branches")
        or s.request.extensions.get("reference_git")
    )


def _api(s: Session, path: str, **kw: Any) -> Any:
    authorization = kw.pop("auth", None) or basic(administrator(s, s.git))
    return http(
        origin(s, s.git),
        "/api/v1" + path,
        auth=authorization,
        trust=s.trust(s.git),
        **kw,
    )


def _trusted(
    s: Session, cwd: Path, credentials: tuple[str, str] | None, *args: str
) -> str:
    trust = s.trust(s.git)
    if trust:
        return _git(cwd, credentials, *args, extra_env={"GIT_SSL_CAINFO": str(trust)})
    return _git(cwd, credentials, *args)


def _username(s: Session, key: str) -> str:
    if key.startswith("account/") and key != "account/" + TEST_ACCOUNT:
        aid = key.split("/", 1)[1]
        username = next(a.git_account for a in s.request.agents if a.agent_id == aid)
        assert username
        return identity(s, "account/" + username)
    return identity(s, key)


def _account(s: Session, key: str) -> tuple[str, str]:
    username = _username(s, key)

    def inspect() -> str | None:
        user = _api(s, "/users/" + username, absent=(404,))
        if not user:
            return None
        require(user["login"] == username and not user.get("is_admin"), "git_identity")
        own = _api(s, "/user", auth=basic((username, s.password(key))))
        require(own["id"] == user["id"], "git_credential")
        return str(user["id"])

    def create() -> None:
        _api(
            s,
            "/admin/users",
            method="POST",
            body={
                "username": username,
                "email": username + "@fleet.test",
                "password": s.password(key, True),
                "must_change_password": False,
                "send_notify": False,
            },
        )

    s.ensure(key, inspect, create, secret=True)
    return username, s.password(key)


def _permission(s: Session, repo: str, username: str, level: str) -> None:
    path = f"/repos/{repo}/collaborators/{username}"

    def check() -> str | None:
        result = _api(s, path + "/permission", absent=(404,))
        if not result or result.get("permission") in ("none", ""):
            return None
        require(result["permission"] == level, "git_permission")
        return username

    s.ensure(
        f"membership/{username}",
        check,
        lambda: _api(s, path, method="PUT", body={"permission": level}),
        parent=repo,
        attributes=level,
    )


def _protect(s: Session, repo: str, branch: str, username: str | None) -> None:
    path = f"/repos/{repo}/branch_protections"
    rule: Json = {
        "rule_name": branch,
        "enable_push": bool(username),
        "enable_push_whitelist": bool(username),
        "enable_merge_whitelist": True,
        "merge_whitelist_usernames": [],
    }
    if username:
        rule["push_whitelist_usernames"] = [username]

    def check() -> str | None:
        rows = [
            r
            for r in _api(s, path)
            if r.get("rule_name", r.get("branch_name")) == branch
        ]
        if not rows:
            return None
        row = rows[0]
        require(
            len(rows) == 1
            and bool(row["enable_push"]) == bool(username)
            and not row.get("enable_force_push")
            and row["enable_merge_whitelist"]
            and not row.get("merge_whitelist_usernames")
            and not row.get("merge_whitelist_teams"),
            "git_rule",
        )
        if username:
            require(
                row["enable_push_whitelist"]
                and row["push_whitelist_usernames"] == [username]
                and not row.get("push_whitelist_teams")
                and not row.get("push_whitelist_deploy_keys"),
                "git_whitelist",
            )
        return branch

    s.ensure(
        f"policy/{repo}/{branch}",
        check,
        lambda: _api(s, path, method="POST", body=rule),
        parent=repo,
        attributes=username or "",
    )


def repository(s: Session, name: str) -> str:
    """Reconcile a private seeded repository with an immutable default branch.

    Parameters
    ----------
    s
        Run session.
    name
        Selected repository name.

    Returns
    -------
    str
        Owner and repository slug.
    """
    admin = administrator(s, s.git)
    slug = slug_for(s, name)
    repo = admin[0] + "/" + slug
    seed = s.request.seed
    assert seed
    path = s.paths.data / "config" / Path(seed.path).name
    require(
        path.is_file()
        and not path.is_symlink()
        and sha(path.read_bytes()) == seed.sha256,
        "seed_digest",
    )
    description = identity(s, "repository/" + name)
    service = s.request.services[s.git]
    default = service.default_branch

    def inspect() -> str | None:
        row = _api(s, "/repos/" + repo, absent=(404,))
        if not row:
            return None
        require(
            row["full_name"] == repo
            and row["private"]
            and row["description"] == description
            and row["default_branch"] == default,
            "repository_conflict",
        )
        return str(row["id"])

    s.ensure(
        "repository/" + name,
        inspect,
        lambda: _api(
            s,
            "/user/repos",
            method="POST",
            body={
                "name": slug,
                "private": True,
                "description": description,
                "default_branch": default,
                "auto_init": False,
            },
        ),
        attributes=repo,
    )

    def inspect_seed() -> str | None:
        row = _api(
            s, f"/repos/{repo}/branches/" + quote(default, safe=""), absent=(404,)
        )
        if not row:
            return None
        require(row["commit"]["id"] == seed.commit, "seed_mismatch")
        return seed.commit

    def push() -> None:
        with tempfile.TemporaryDirectory(dir=s.paths.state) as td:
            directory = Path(td)
            _git(directory, admin, "clone", "--bare", str(path), ".")
            target = f"{origin(s, s.git)}/{repo}.git"
            require(
                not _trusted(s, directory, admin, "ls-remote", target),
                "nonempty_repository",
            )
            _trusted(
                s,
                directory,
                admin,
                "push",
                target,
                f"{seed.commit}:refs/heads/{default}",
            )

    s.ensure("seed/" + name, inspect_seed, push, parent=repo, attributes=seed.sha256)
    _protect(s, repo, default, None)
    for branch in service.protected_branches:
        if branch != default:
            _branch(s, f"protected/{name}/{branch}", repo, branch)
    if _mirror_enabled(s):
        mirror_user, _ = _account(s, "mirror/" + name)
        _permission(s, repo, mirror_user, "read")
    return repo


def slug_for(s: Session, name: str) -> str:
    """Keep repository names globally unique across registrations."""
    return s.request.registration_id + "-" + name


def _clone_url(s: Session, agent: Agent, repo: str) -> str:
    selected = s.request.bound_clone(reference=agent.agent_id == TEST_ACCOUNT)
    return (
        selected or s.request.services[s.git].endpoint.rstrip("/") + "/" + repo + ".git"
    )


def mirror(s: Session, agent: Agent) -> Json:
    """Supply the read-only credential for this worker's selected repository.

    Parameters
    ----------
    s
        Run session.
    agent
        Logical member whose repository mirror is requested.

    Returns
    -------
    dict of str to Any
        Read-only mirror clone settings and credentials.
    """
    name = _repository_key(s, agent)
    key = "mirror/" + name
    repo = administrator(s, s.git)[0] + "/" + slug_for(s, name)
    seed = s.request.seed
    assert seed
    service = s.service
    s.service = s.git
    try:
        row = s.lookup(key)
        require(row and row[0] == "ready", "missing_mirror")
        return {
            "url": _clone_url(s, agent, repo),
            "username": identity(s, key),
            "password": s.password(key),
            "seed_commit": seed.commit,
            **(
                {
                    "ssl_ca": "/run/heming/trust/"
                    + str(s.request.services[s.git].trust_ref)
                }
                if s.trust(s.git)
                else {}
            ),
        }
    finally:
        s.service = service


def _branch(
    s: Session,
    key: str,
    repo: str,
    ref: str,
    username: str | None = None,
    password: str | None = None,
) -> None:
    path = f"/repos/{repo}/branches"

    def branch() -> str | None:
        found = _api(s, path + "/" + quote(ref, safe=""), absent=(404,))
        if not found:
            return None
        require(found["name"] == ref, "branch_conflict")
        seed = s.request.seed
        assert seed
        if found["commit"]["id"] != seed.commit:
            require(username and key != "branch/" + TEST_ACCOUNT, "seed_mismatch")
            assert username and password
            # Forgejo's compare response has no merge-base field. Verify the
            # observed branch without fetching into a worker or mirror clone.
            with tempfile.TemporaryDirectory(dir=s.paths.state) as work:
                directory = Path(work)
                auth = username, password
                _git(directory, None, "init", "--quiet", "--bare")
                _trusted(
                    s,
                    directory,
                    auth,
                    "fetch",
                    "--quiet",
                    "--no-tags",
                    f"{origin(s, s.git)}/{repo}.git",
                    "refs/heads/" + ref,
                )
                require(
                    _git(directory, None, "rev-parse", "FETCH_HEAD")
                    == found["commit"]["id"],
                    "branch_moved",
                )
                require(
                    _git(directory, None, "merge-base", seed.commit, "FETCH_HEAD")
                    == seed.commit,
                    "branch_ancestry",
                )
        return ref

    def create() -> None:
        if key == "branch/" + TEST_ACCOUNT:
            assert username and password
            # Establish the frozen reference with the reference principal's own Git grant.
            seed = s.request.seed
            assert seed
            with tempfile.TemporaryDirectory(dir=s.paths.state) as work:
                directory = Path(work)
                _git(
                    directory,
                    None,
                    "clone",
                    "--bare",
                    str(s.paths.data / "config" / Path(seed.path).name),
                    ".",
                )
                _trusted(
                    s,
                    directory,
                    (username, password),
                    "push",
                    f"{origin(s, s.git)}/{repo}.git",
                    f"{seed.commit}:refs/heads/{ref}",
                )
            return
        _api(
            s,
            path,
            method="POST",
            body={
                "new_branch_name": ref,
                "old_branch_name": s.request.services[s.git].default_branch,
            },
        )

    s.ensure(key, branch, create, parent=repo, attributes=ref)
    _protect(s, repo, ref, username)


def enroll(s: Session, agent: Agent, repo: str) -> Json:
    """Verify an agent's native Git account, grant, and branch without resetting it.

    Parameters
    ----------
    s
        Run session.
    agent
        Logical member being enrolled.
    repo
        Selected repository owner/slug.

    Returns
    -------
    dict of str to Any
        Private Git inputs for the worker.
    """
    username, password = _account(s, "account/" + agent.agent_id)
    _permission(s, repo, username, "write")
    _branch(s, "branch/" + agent.agent_id, repo, agent.ref, username, password)
    include_test = _test_branches_enabled(s)
    if include_test:
        if agent.agent_id != TEST_ACCOUNT:
            _branch(
                s,
                "test-branch/" + agent.agent_id,
                repo,
                agent.test_ref,
                username,
                password,
            )
        s.note("clone/" + agent.agent_id, repo, parent=repo)
    url = _clone_url(s, agent, repo)
    parsed = urlsplit(url)
    private = (
        agent.worker_dir
        if agent.agent_id == TEST_ACCOUNT
        else agent.worker_dir + "/.heming"
    )
    return {
        "git-credential.json": {
            "username": username,
            "password": password,
            "protocol": parsed.scheme,
            "host": parsed.netloc,
            "path": parsed.path.lstrip("/"),
            **(
                {
                    "ssl_ca": "/opt/heming/config/trust/"
                    + str(s.request.services[s.git].trust_ref)
                }
                if s.trust(s.git)
                else {}
            ),
        },
        "git.json": {
            "url": url,
            "branch": agent.ref,
            **({"test_branch": agent.test_ref} if include_test else {}),
            "credential_file": private + "/git-credential.json",
        },
    }


def retire(s: Session, agent: Agent) -> None:
    """Revoke a retiring member's access without deleting the branch.

    Parameters
    ----------
    s
        Run session.
    agent
        Authorized retiring member.
    """
    name = _repository_key(s, agent)
    repo = administrator(s, s.git)[0] + "/" + slug_for(s, name)
    _retire_account(s, "account/" + agent.agent_id, repo)
    if _mirror_enabled(s) and (
        agent.agent_id == TEST_ACCOUNT or s.test_account_retired()
    ):
        _retire_account(s, "mirror/" + name, repo)


def _repository_key(s: Session, agent: Agent) -> str:
    if agent.agent_id == TEST_ACCOUNT:
        return TEST_ACCOUNT
    name = s.request.services[s.git].repository
    assert name
    return name


def _retire_account(s: Session, key: str, repo: str) -> None:
    username = _username(s, key)
    path = f"/repos/{repo}/collaborators/{username}"

    def revoke() -> None:
        row = s.lookup(key)
        user = _api(s, "/users/" + username)
        require(row and str(user["id"]) == row[1], "retirement_identity")
        if _api(s, path, absent=(404,)) is None:
            return
        _api(s, path, method="DELETE", absent=(404,))
        require(_api(s, path, absent=(404,)) is None, "membership_active")

    s.revoke("membership/" + username, revoke)

    def disable() -> None:
        row = s.lookup(key)
        user = _api(s, "/users/" + username)
        require(row and str(user["id"]) == row[1], "retirement_identity")
        if user.get("prohibit_login") and not user.get("active"):
            require(
                _api(
                    s,
                    "/user",
                    auth=basic((username, s.password(key))),
                    absent=(401, 403),
                )
                is None,
                "account_active",
            )
            return
        _api(
            s,
            "/admin/users/" + username,
            method="PATCH",
            body={
                "login_name": username,
                "source_id": 0,
                "prohibit_login": True,
                "active": False,
            },
        )
        response = _api(
            s, "/user", auth=basic((username, s.password(key))), absent=(401, 403)
        )
        require(response is None, "account_active")

    s.revoke(key, disable)
