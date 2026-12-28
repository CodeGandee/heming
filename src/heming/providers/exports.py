"""Atomic publication and selective withdrawal of verified worker inputs."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from collections.abc import Collection
from pathlib import Path

from heming.support import Agent, ExportFile, ExportIndex, ExportRef

from .session import Json, Session, private_write, require, sha


def _safe(path: Path) -> None:
    require(path.resolve() == path, "redirected_export")


def admin_inputs(
    s: Session,
    files: Json,
    *,
    directory_name: str = "admin-test",
    required_keys: Collection[str] | None = None,
) -> None:
    """Publish or inspect private host-only inputs outside worker exports.

    Parameters
    ----------
    s
        Run session.
    files
        Verified private input files keyed by basename.
    directory_name
        Subdirectory beneath ``s.paths.state`` for private host inputs.
    required_keys
        Optional exact set of expected filenames.
    """
    s.step = directory_name
    root = s.paths.state / directory_name
    _safe(root)
    if required_keys is not None:
        require(set(files) == set(required_keys), "admin_inputs")
    else:
        require(bool(files), "admin_inputs")
    contents = {
        name: (
            body if isinstance(body, str) else json.dumps(body, sort_keys=True)
        ).encode()
        for name, body in files.items()
    }
    owner = s.paths.state.stat()
    if not root.exists() and (s.applying or s.command == "activate"):
        temp = Path(tempfile.mkdtemp(dir=s.paths.state))
        try:
            for name, content in contents.items():
                private_write(temp / name, content)
                os.chown(temp / name, owner.st_uid, owner.st_gid)
            os.chown(temp, owner.st_uid, owner.st_gid)
            temp.rename(root)
        finally:
            if temp.exists():
                shutil.rmtree(temp)
    require(root.is_dir(), "missing_admin_inputs")
    for path in (root, *(root / name for name in contents)):
        _safe(path)
        info = path.stat()
        require(
            info.st_uid == owner.st_uid and not info.st_mode & 0o077,
            "admin_input_permissions",
        )
        if path != root:
            require(
                path.is_file()
                and info.st_nlink == 1
                and path.read_bytes() == contents[path.name],
                "admin_input_conflict",
            )


def withdraw_admin_inputs(
    s: Session,
    names: Collection[str],
    *,
    directory_name: str = "admin-test",
) -> None:
    """Remove revoked host-only client inputs while preserving history.

    Parameters
    ----------
    s
        Session with confirmed upstream revocations.
    names
        File basenames to remove.
    directory_name
        Subdirectory beneath ``s.paths.state``.
    """
    root = s.paths.state / directory_name
    _safe(root)
    for name in names:
        path = root / name
        _safe(path)
        path.unlink(missing_ok=True)


def prior(s: Session) -> list[str]:
    """List restricted previous publications by revision.

    Parameters
    ----------
    s
        Run session.

    Returns
    -------
    list of str
        Non-secret reference names.
    """
    return sorted(
        p.name
        for p in s.paths.exports.iterdir()
        if re.fullmatch(r"[0-9a-f]{64}(-[0-9a-f]{16})?", p.name)
        and p.is_dir()
        and not p.is_symlink()
    )


def publish(s: Session, agents: list[Agent], files: dict[str, Json]) -> ExportRef:
    """Publish one immutable worker index and its files by atomic rename.

    Parameters
    ----------
    s
        Run session.
    agents
        Verified agent selection.
    files
        Private client material per agent ID.

    Returns
    -------
    ExportRef
        Relative index path and digest.
    """
    root = s.paths.exports
    scope = s.receipt.scope
    revision = s.request.revision
    suffix = "" if scope == "run" else "-" + sha(scope.encode())[:16]
    target = root / (revision + suffix)
    _safe(target)
    entries: list[ExportFile] = []
    temporary = Path(tempfile.mkdtemp(dir=root, prefix=".publish-"))
    try:
        (temporary / "agents").mkdir(mode=0o700)
        for a in agents:
            directory = temporary / "agents" / a.agent_id
            directory.mkdir(mode=0o700)
            for name, content in sorted(files[a.agent_id].items()):
                data = (
                    content
                    if isinstance(content, str)
                    else json.dumps(content, sort_keys=True)
                ).encode()
                private_write(directory / name, data)
                entries.append(
                    ExportFile(
                        agent_id=a.agent_id,
                        path=f"agents/{a.agent_id}/{name}",
                        target=f"{a.worker_dir}/.heming/{name}",
                        sha256=sha(data),
                    )
                )
        index = ExportIndex(
            registration_id=s.request.registration_id,
            fleet_id=s.request.fleet_id,
            run_id=s.request.run_id,
            revision=revision,
            scope=scope,
            agents=s.receipt.agents,
            files=entries,
        )
        body = index.model_dump_json().encode()
        private_write(temporary / "index.json", body)
        info = root.stat()
        for path in [*temporary.rglob("*"), temporary]:
            os.chown(path, info.st_uid, info.st_gid)
        if target.exists():
            require(
                {str(p.relative_to(target)) for p in target.rglob("*")}
                == {str(p.relative_to(temporary)) for p in temporary.rglob("*")},
                "export_conflict",
            )
            for path in target.rglob("*"):
                _safe(path)
                require(path.stat().st_mode & 0o077 == 0, "export_permissions")
                if path.is_file():
                    require(
                        path.read_bytes()
                        == (temporary / path.relative_to(target)).read_bytes(),
                        "export_modified",
                    )
        else:
            temporary.rename(target)
        return ExportRef(path=f"{target.name}/index.json", sha256=sha(body))
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def withdraw(s: Session, agent: Agent) -> None:
    """Invalidate old indexes before removing only the retiring member's files.

    Parameters
    ----------
    s
        Run session.
    agent
        Member with confirmed revocations.
    """
    # Rotation withdraws the whole immutable index. Retiring a member must
    # also withdraw its files from superseded snapshots of this registration.
    retired = [
        path.name
        for path in s.paths.exports.iterdir()
        if re.fullmatch(r"[.]rotated-[a-f0-9]{32}", path.name)
    ]
    for reference in [*prior(s), *retired]:
        root = s.paths.exports / reference
        directory = root / "agents" / agent.agent_id
        _safe(directory)
        if directory.exists():
            index = root / "index.json"
            if index.is_file():
                _safe(index)
                index.rename(root / "withdrawn-index.json")
            shutil.rmtree(directory)
