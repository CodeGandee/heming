"""Least-privilege publication into a running container's existing bind mounts."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import struct
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from heming.mgr.sockets import operator_acl

from .deployment import Deployment, save
from .support_inputs import (
    Blocked,
    Object,
    checked_path,
    digest,
    require,
)

SERVICE_UID = 20001
WORKER_UID = 20002
_ACCESS = "system.posix_acl_access"
_DEFAULT = "system.posix_acl_default"


def worker_uid(dep: Deployment, aid: str) -> int:
    """Return the current member's protected UID."""
    accounts = dep.record.get("worker_accounts") or {"mode": "shared"}
    if accounts["mode"] == "shared":
        return int(dep.record.get("worker_uid", WORKER_UID))
    return int(accounts["members"][aid]["uid"])


def native_path(dep: Deployment, aid: str, field: str) -> str:
    """Return the selected member's absolute project or registry directory."""
    accounts = dep.record.get("worker_accounts") or {"mode": "shared"}
    if accounts["mode"] == "shared":
        return str(
            dep.run
            / {"project": "instantiation/houmao", "registry": "houmao-registry"}[field]
        )
    return str(accounts["members"][aid][field])


def worker_launch(
    container: str,
    *,
    member: str | None = None,
    probe: bool = False,
    stdin: bool = False,
) -> list[str]:
    """Route worker commands through PID 1's generation and cutoff gate.

    Parameters
    ----------
    container : str
        Current verified run container ID.
    member : str, optional
        Logical agent resolved at the protected launch gate.
    probe : bool, optional
        Request preflight-only authorization.
    stdin : bool, optional
        Forward an explicit input stream.

    Returns
    -------
    list of str
        Docker ``exec`` command prefix invoking ``heming-run-mgr service launch``.
    """
    return [
        "docker",
        "exec",
        *(["-i"] if stdin else []),
        container,
        "heming-run-mgr",
        "service",
        "launch",
        *(["--member", member] if member else []),
        *(["--probe"] if probe else []),
        "--",
    ]


@dataclass(frozen=True)
class WorkerCommand:
    """Bind every command, including inspection probes, to a single member."""

    container: str
    aid: str
    deadline: float
    probe: bool = False

    def __call__(self, *args: str) -> bytes:
        """Invoke a command through the protected PID 1 launch gate."""
        from .support_services import _invoke

        result = _invoke(
            [*worker_launch(self.container, member=self.aid, probe=self.probe), *args],
            self.deadline,
        )
        require(result.returncode == 0, "worker command " + args[0])
        return result.stdout


def as_member(command: Callable[..., bytes], aid: str) -> Callable[..., bytes]:
    """Route probes through the right identity even during parallel inspection."""
    if isinstance(command, WorkerCommand):
        return WorkerCommand(command.container, aid, command.deadline, command.probe)
    return command


def _acl(owner: int, uid: int, access: int) -> bytes:
    """Encode a minimal POSIX ACL granting one extra UID access."""
    unset = 0xFFFFFFFF
    entries = (
        (0x01, owner, unset),
        (0x02, access, uid),
        (0x04, 0, unset),
        (0x10, access, unset),
        (0x20, 0, unset),
    )
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)


def grant(path: Path, uid: int, access: int, *, sticky: bool = False) -> None:
    """Grant one UID access to a host-owned run file or directory.

    Parameters
    ----------
    path : Path
        Canonical path owned by the current operator UID.
    uid : int
        Named principal granted POSIX ACL access.
    access : int
        POSIX ``rwx`` bit mask (for example ``4``, ``5``, ``6``, or ``7``).
    sticky : bool, optional
        Prevent removal of host-owned entries inside a writable work directory.
    """
    require(path.resolve(strict=True) == path, "redirected access target")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        directory = stat.S_ISDIR(info.st_mode)
        require(
            info.st_uid == os.geteuid()
            and (directory or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)),
            "foreign access target",
        )
        if sticky:
            require(directory, "sticky file")
            os.fchmod(fd, 0o1700)
        executable = bool(info.st_mode & stat.S_IXUSR)
        if path.name == "worker-control" or path.parent.name == "worker-control":
            acl = operator_acl(
                7 if directory else 6, {uid: access, SERVICE_UID: access}
            )
        else:
            acl = _acl(7 if directory or executable else 6, uid, access)
        os.setxattr(fd, _ACCESS, acl)
    finally:
        os.close(fd)


def stage_service_directory(path: Path) -> None:
    """Allow the run service to create its socket and the host to reach it.

    Parameters
    ----------
    path : Path
        Empty operator-owned directory prepared for a service control socket.
    """
    require(path.is_dir() and not any(path.iterdir()), "foreign service directory")
    grant(path, SERVICE_UID, 7)
    os.setxattr(path, _DEFAULT, _acl(7, os.geteuid(), 6), follow_symlinks=False)


def check_service_socket(path: Path) -> None:
    """Reject foreign, redirected or overly accessible service controller sockets.

    Parameters
    ----------
    path : Path
        Candidate Unix domain socket path.
    """
    info = checked_path(path).stat()
    require(stat.S_ISSOCK(info.st_mode) and info.st_nlink == 1, "controller socket")
    if info.st_uid == os.geteuid() and not info.st_mode & 0o077:
        return
    require(
        info.st_uid == SERVICE_UID
        and stat.S_IMODE(info.st_mode) == 0o660
        and os.getxattr(path, _ACCESS, follow_symlinks=False)
        == _acl(6, os.geteuid(), 6),
        "controller permissions",
    )


def publish_private(path: Path, content: bytes, uid: int) -> None:
    """Create an immutable host file readable by exactly one additional UID.

    Parameters
    ----------
    path : Path
        Target file path inside an operator-owned parent directory.
    content : bytes
        Verified file bytes to write atomically.
    uid : int
        The sole additional UID granted read access via POSIX ACL.
    """
    checked_path(path)
    parent = path.parent
    require(parent.stat().st_uid == os.geteuid(), "foreign publication directory")
    if not path.exists():
        pending = parent / (".staging-" + uuid4().hex)
        try:
            with pending.open("xb") as out:
                os.fchmod(out.fileno(), 0o600)
                out.write(content)
                out.flush()
                os.fsync(out.fileno())
                os.setxattr(out.fileno(), _ACCESS, _acl(6, uid, 4))
            os.link(pending, path, follow_symlinks=False)
        finally:
            pending.unlink(missing_ok=True)
    info = checked_path(path).stat()
    require(
        info.st_uid == os.geteuid()
        and stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and stat.S_IMODE(info.st_mode) == 0o640
        and os.getxattr(path, _ACCESS, follow_symlinks=False) == _acl(6, uid, 4)
        and path.read_bytes() == content,
        "private publication drift",
    )


def _marker(dep: Deployment, aid: str) -> bytes:
    return json.dumps(
        {
            "registration_id": dep.request.registration_id,
            "generation": dep.record["generation"],
            "revision": dep.request.revision,
            "agent_id": aid,
            "worker_uid": worker_uid(dep, aid),
        },
        sort_keys=True,
    ).encode()


def stage_workers(dep: Deployment) -> None:
    """Reserve each fresh worker input directory before exposing the workdir.

    Parameters
    ----------
    dep : Deployment
        Staged host deployment with an initialized run manifest.
    """
    if not dep.request.agents:
        return
    manifest = dep.manifest
    if manifest is None:
        raise ValueError("missing worker manifest")
    for worker in dep.request.agents:
        uid = worker_uid(dep, worker.agent_id)
        home = checked_path(worker.worker_dir)
        private = checked_path(home / ".heming")
        private.mkdir(mode=0o700, exist_ok=True)
        aid = worker.agent_id
        marker = checked_path(private / ".registration")
        if marker.exists():
            require(
                marker.is_file()
                and marker.stat().st_uid == os.geteuid()
                and marker.stat().st_nlink == 1
                and marker.read_bytes() == _marker(dep, aid)
                and all(
                    p.name in {".registration", "heming-run-mgr.yaml"}
                    for p in private.iterdir()
                ),
                "foreign or occupied worker inputs",
            )
        else:
            require(not any(private.iterdir()), "occupied worker inputs")
            with marker.open("xb") as file:
                os.fchmod(file.fileno(), 0o600)
                file.write(_marker(dep, aid))
        grant(home / "AGENTS.md", uid, 4)
        grant(private, uid, 5)
        source = checked_path(manifest.agents[aid].config_path)
        publish_private(private / "heming-run-mgr.yaml", source.read_bytes(), uid)
        grant(home, uid, 7, sticky=True)


def publish_workers(dep: Deployment, files: list[Object]) -> None:
    """Publish verified exports through existing worker mounts, without remounts.

    Parameters
    ----------
    dep : Deployment
        Verified deployment whose registration is active.
    files : list of dict
        Digest-bound export descriptors produced by provider export.
    """
    dep.verify_registration()
    roots = {}
    for worker in dep.request.agents:
        uid = worker_uid(dep, worker.agent_id)
        home = checked_path(worker.worker_dir)
        root = checked_path(home / ".heming")
        for path, access in ((root, 5), (home, 7)):
            require(
                path.stat().st_uid == os.geteuid()
                and path.is_dir()
                and os.getxattr(path, _ACCESS, follow_symlinks=False)
                == _acl(7, uid, access),
                "worker directory permissions",
            )
        require(home.stat().st_mode & stat.S_ISVTX, "worker directory sticky bit")
        marker = checked_path(root / ".registration")
        require(
            marker.read_bytes() == _marker(dep, worker.agent_id),
            "foreign worker generation",
        )
        roots[root] = uid
    journal = checked_path(dep.root / "worker-publication.json")
    publication = {
        "registration_id": dep.request.registration_id,
        "generation": dep.record["generation"],
        "files": files,
    }
    if not journal.exists():
        save(journal, publication)
    require(json.loads(journal.read_bytes()) == publication, "worker export drift")
    for entry in files:
        target = checked_path(entry["target"])
        source = checked_path(entry["source"])
        require(
            target.parent in roots
            and source.parent.name == target.parent.parent.name
            and source.parent.parent
            in {
                p.registration / "exports" / dep.request.revision / "agents"
                for p in dep.partitions()
            }
            and target.name == source.name
            and entry["read_only"] is True,
            "worker file scope",
        )
        raw = source.read_bytes()
        require(
            hashlib.sha256(raw).hexdigest() == entry["sha256"], "worker export changed"
        )
        if target.name == "chat.json":
            require(not target.exists(), "legacy CCCC credential in checkout")
            continue
        publish_private(target, raw, roots[target.parent])
        require(digest(target) == entry["sha256"], "worker publication changed")


def withdraw_worker(dep: Deployment, aid: str) -> None:
    """Remove the retired member's published copies without deleting work products.

    Parameters
    ----------
    dep : Deployment
        Active or retiring host deployment.
    aid : str
        Logical member agent identifier whose published credentials are removed.
    """
    journal = checked_path(dep.root / "worker-publication.json")
    worker = next(a for a in dep.request.agents if a.agent_id == aid)
    files: list[Object] = []
    if journal.exists():
        record = json.loads(journal.read_bytes())
        require(
            record["registration_id"] == dep.request.registration_id
            and record["generation"] == dep.record["generation"],
            "retirement generation",
        )
        files = record["files"]
    elif not dep.request.chat_enabled(worker):
        return
    home = checked_path(worker.worker_dir)
    root = checked_path(home / ".heming")
    require(
        checked_path(root / ".registration").read_bytes() == _marker(dep, aid),
        "foreign worker generation",
    )
    if dep.request.chat_enabled(worker):
        from heming.providers.chat_keys import withdraw_worker as withdraw_signer
        from heming.providers.session import Blocked as ProviderBlocked

        try:
            withdraw_signer(dep.run, aid)
        except ProviderBlocked as exc:
            raise Blocked(exc.code) from None
        for file in (
            dep.run / "run-service/config/cccc" / f"{aid}.json",
            root / "cccc-plugins.json",
        ):
            if checked_path(file).exists():
                require(
                    file.is_file()
                    and file.stat().st_uid == os.geteuid()
                    and file.stat().st_nlink == 1,
                    "foreign CCCC handoff",
                )
                file.unlink()
        credential = checked_path(dep.run / "worker-runtime" / "cccc" / f"{aid}.json")
        if credential.exists():
            info = credential.lstat()
            require(
                info.st_uid == worker_uid(dep, aid)
                and stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1,
                "foreign CCCC credential",
            )
            credential.unlink()
    for entry in files:
        target = Path(entry["target"])
        if target.parent != root:
            continue
        if not checked_path(target).exists():
            continue
        require(
            target.stat().st_uid == os.geteuid()
            and target.stat().st_nlink == 1
            and digest(target) == entry["sha256"],
            "retirement file changed",
        )
        target.unlink()
