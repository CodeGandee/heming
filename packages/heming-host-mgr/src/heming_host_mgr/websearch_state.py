"""Prepare a single operator-selected directory for managed websearch rules."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from heming.mgr.sockets import operator_acl
from heming.mgr.web_blacklist import BlacklistStore, inspect_blacklist
from heming.mgr.web_policy import WebError

from .support_access import SERVICE_UID
from .support_inputs import Blocked, Object, checked_path, require
from .support_release import reject_checkout

_WORKER_UID = 20002
WEBSEARCH_TARGET = "/run/heming/websearch"


class WebsearchBinding(BaseModel):
    """Stable filesystem and service identity for a run's websearch blacklist store."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    device: Annotated[int, Field(ge=0)]
    inode: Annotated[int, Field(gt=0)]
    instance_id: Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")]


def state_directory(run: Path, runtime: Object) -> Path:
    """Resolve the protected selection or the run's dedicated default directory.

    Parameters
    ----------
    run, runtime
        Current deployment root and protected placement settings.

    Returns
    -------
    Path
        Verified absolute directory path for websearch blacklist state.
    """
    default = run / "run-service/websearch"
    path = checked_path(runtime.get("websearch_state_dir", default))
    require(
        path == default
        or (not path.is_relative_to(run) and not run.is_relative_to(path)),
        "websearch data overlaps run",
    )
    if path != default and path.parts[-2:] == ("run-service", "websearch"):
        require(
            path.is_dir(),
            "missing previous websearch binding",
        )
    return path


def inspect_state(path: Path, *, create: bool = False) -> WebsearchBinding | None:
    """Inspect a protected binding and optionally provision a verified fresh store.

    Parameters
    ----------
    path : Path
        Absolute directory outside all other bind sources.
    create : bool, optional
        True only for initial publication. Preview and recovery never initialize.

    Returns
    -------
    WebsearchBinding or None
        Stable directory and service identity, or no identity on a fresh preview.
    """
    try:
        checked_path(path)
        require(
            os.geteuid() not in (SERVICE_UID, _WORKER_UID),
            "websearch account overlap",
        )
        require(reject_checkout(path), "unsafe websearch checkout")
        for parent in path.parents:
            if not parent.exists():
                continue
            info = parent.lstat()
            operator_group = (
                info.st_uid == os.geteuid()
                and info.st_gid == os.getegid()
                and info.st_gid not in (SERVICE_UID, _WORKER_UID)
                and "system.posix_acl_access" not in os.listxattr(parent)
            )
            require(
                stat.S_ISDIR(info.st_mode)
                and info.st_uid in (0, os.geteuid())
                and (
                    (
                        not info.st_mode & 0o002
                        and (operator_group or not info.st_mode & 0o020)
                    )
                    or (
                        parent != path.parent
                        and info.st_uid == 0
                        and info.st_mode & stat.S_ISVTX
                    )
                ),
                "unsafe websearch parent",
            )
        if create:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.exists():
            return None
        info = path.lstat()
        require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid()
            and not os.statvfs(path).f_flag & os.ST_RDONLY
            and "system.posix_acl_default" not in os.listxattr(path),
            "unsafe websearch directory",
        )
        instance = inspect_blacklist(path, service_uid=SERVICE_UID)
        require(not (instance and create), "unexpected websearch data")
        if instance is None:
            require(
                stat.S_IMODE(info.st_mode) == 0o700
                and "system.posix_acl_access" not in os.listxattr(path),
                "empty established websearch directory",
            )
            if not create:
                return None
            os.setxattr(
                path,
                "system.posix_acl_access",
                operator_acl(7, {SERVICE_UID: 7}),
                follow_symlinks=False,
            )
            instance = BlacklistStore(path, service_uid=SERVICE_UID).instance_id
        require(
            os.getxattr(path, "system.posix_acl_access", follow_symlinks=False)
            == operator_acl(7, {SERVICE_UID: 7}),
            "unsafe websearch permissions",
        )
        return WebsearchBinding(
            device=info.st_dev, inode=info.st_ino, instance_id=instance
        )
    except (OSError, WebError, RuntimeError):
        raise Blocked("unverified websearch data") from None


def verify_state(path: Path, expected: WebsearchBinding | None) -> WebsearchBinding:
    """Refuse to replace an established binding even when the path is now empty.

    Parameters
    ----------
    path, expected
        Selected source and sealed identity of the original service.

    Returns
    -------
    WebsearchBinding
        The verified binding matching ``expected``.
    """
    if expected is None or inspect_state(path) != expected:
        raise Blocked("changed websearch binding")
    return expected
