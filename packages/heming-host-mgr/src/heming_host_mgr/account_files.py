"""Render read-only NSS overlays and verify member-owned runtime boundaries."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Callable
from pathlib import Path

from heming.accounts import account_digest, worker_uids
from heming.mgr.sockets import operator_acl

from .deployment import WORKER_SOCKET, Deployment, save
from .support_access import SERVICE_UID, _acl, grant
from .support_inputs import Object, checked_path, document, require

_ACCESS = "system.posix_acl_access"


def account_files(inventory: Object, members: Object) -> dict[str, str]:
    """Append non-conflicting worker accounts to a verified image inventory.

    Parameters
    ----------
    inventory, members
        Pinned image passwd/group contents and protected member bindings.

    Returns
    -------
    dict
        Complete files preserving every system entry.
    """
    result: dict[str, str] = {}
    group_users: dict[int, list[str]] = {}
    for row in members.values():
        for gid in row["groups"]:
            group_users.setdefault(gid, []).append(row["name"])
    for kind, count in (("passwd", 7), ("group", 4)):
        source = inventory[kind]
        require(
            isinstance(source, str) and source.endswith("\n") and "\x00" not in source,
            "invalid image account inventory",
        )
        rows = [line.split(":") for line in source.splitlines()]
        require(
            all(len(r) == count and r[2].isdecimal() for r in rows),
            "invalid account row",
        )
        names = {r[0] for r in rows}
        ids = {int(r[2]) for r in rows}
        require(len(rows) == len(names) == len(ids), "ambiguous image accounts")
        for user, uid in (
            ("root", 0),
            ("heming-service", 20001),
            ("heming-worker", 20002),
        ):
            require(
                any(
                    r[0] == user
                    and int(r[2]) == uid
                    and (kind == "group" or int(r[3]) == uid)
                    for r in rows
                ),
                "incompatible image principals",
            )
        require(
            not any(
                user in {v["name"] for v in members.values()}
                for r in rows
                if kind == "group"
                for user in r[3].split(",")
            ),
            "foreign image group membership",
        )
        lines = []
        for _, row in sorted(members.items()):
            name = row["name"]
            principal = row["uid" if kind == "passwd" else "gid"]
            require(
                name not in names and principal not in ids,
                "worker conflicts with image",
            )
            names.add(name)
            ids.add(principal)
            if kind == "passwd":
                lines.append(
                    f"{name}:x:{principal}:{row['gid']}::{row['home']}:/bin/bash"
                )
            else:
                lines.append(f"{name}:x:{principal}:")
        if kind == "group":
            for gid, users in sorted(group_users.items()):
                require(
                    gid not in ids and f"heming-g{gid}" not in names,
                    "supplementary group conflicts with image",
                )
                lines.append(f"heming-g{gid}:x:{gid}:{','.join(sorted(users))}")
        result[kind] = source + "".join(line + "\n" for line in lines)
    return result


def account_mounts(
    dep: Deployment, image: str, *, create: bool
) -> dict[str, list[object]]:
    """Pin both account files at first deployment and compare on each attachment."""
    from .containers import docker

    accounts = dep.record["worker_accounts"]
    if accounts["mode"] == "shared":
        return {}
    folder = checked_path(dep.run / "run-service/accounts")
    if create:
        folder.mkdir(mode=0o700, exist_ok=True)
    pin = checked_path(folder / "identity.json")
    if create and not pin.exists():
        raw = docker(
            "run",
            "--rm",
            "--pull=never",
            "--read-only",
            "--network=none",
            "--user",
            "20001:20001",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--entrypoint",
            "/usr/bin/python3",
            image,
            "-I",
            "/opt/heming/inventory.py",
            "accounts",
        )
        inventory = json.loads(raw)
        account_files(inventory, accounts["members"])
        save(
            pin,
            {
                "image": image,
                "inventory": inventory,
                "digest": account_digest(accounts),
            },
        )
    receipt = document(pin)
    require(
        receipt["image"] == image and receipt["digest"] == account_digest(accounts),
        "changed account plan",
    )
    result: dict[str, list[object]] = {}
    for kind, content in account_files(
        receipt["inventory"], accounts["members"]
    ).items():
        path = checked_path(folder / kind)
        if create and not path.exists():
            with path.open("x") as stream:
                stream.write(content)
                os.fchmod(stream.fileno(), 0o644)
        info = path.lstat()
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o644
            and path.read_text() == content,
            "account file drift",
        )
        result["/etc/" + kind] = [str(path), True]
    return result


def traversal(
    path: Path, accounts: set[int], *, create: bool, service: bool = False
) -> None:
    """Permit lookup without granting directory listing or peer writes."""
    grants = dict.fromkeys(accounts, 1)
    if service:
        grants[SERVICE_UID] = 5
    acl = operator_acl(7, grants)
    if create and not path.exists():
        path.mkdir(mode=0o700)
        os.setxattr(path, _ACCESS, acl)
    info = checked_path(path).stat()
    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and os.getxattr(path, _ACCESS) == acl,
        "unsafe worker ancestor",
    )


def member_paths(dep: Deployment, *, create: bool) -> None:
    """Verify stable directory inodes and ACLs before access or replacement."""
    record = dep.record
    state = checked_path(dep.run / "worker-runtime")
    members = record["worker_accounts"]["members"]
    uids = worker_uids(record)
    receipt = checked_path(dep.root / "account-stores.json")
    fresh = create and not receipt.exists()
    traversal(state, uids, create=fresh)
    traversal(state / "cccc", uids, create=fresh)
    traversal(
        checked_path(dep.run / "worker-control"), uids, create=fresh, service=True
    )
    stores: Object = {}
    for aid, member in members.items():
        uid = member["uid"]
        parent = checked_path(state / aid)
        traversal(parent, {uid}, create=fresh)
        for field in ("home", "project", "registry", "provenance", "cwd"):
            path = checked_path(
                parent / "provenance" if field == "provenance" else member[field]
            )
            require(field == "cwd" or path.parent == parent, "foreign member path")
            if fresh and not path.exists() and field != "cwd":
                path.mkdir(mode=0o700)
                grant(path, uid, 7)
            info = path.lstat()
            require(
                stat.S_ISDIR(info.st_mode)
                and info.st_uid == os.geteuid()
                and (field != "cwd" or info.st_mode & stat.S_ISVTX)
                and os.getxattr(path, _ACCESS) == _acl(7, uid, 7),
                "unsafe member store",
            )
            stores[str(path)] = [info.st_dev, info.st_ino, uid]
        private = checked_path(Path(member["cwd"]) / ".heming")
        require(
            os.getxattr(private, _ACCESS) == _acl(7, uid, 5)
            and private.stat().st_uid == os.geteuid(),
            "unsafe credential store",
        )
        for item in private.iterdir():
            info = item.lstat()
            require(
                stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1
                and info.st_uid == os.geteuid(),
                "foreign worker credential",
            )
            if item.name != ".registration":
                require(
                    os.getxattr(item, _ACCESS) == _acl(6, uid, 4),
                    "unsafe worker credential",
                )
    if fresh:
        save(receipt, stores)
    require(document(receipt) == stores, "member store replacement")


def check_member_access(dep: Deployment, aid: str, run: Callable[..., bytes]) -> None:
    """Verify actual identity, allowed paths and denied paths as a member."""
    members = dep.record["worker_accounts"]["members"]
    row = members[aid]
    require(
        run("id", "-u").strip() == str(row["uid"]).encode()
        and set(map(int, run("id", "-G").split())) == {row["gid"], *row["groups"]}
        and run("pwd", "-P").decode().strip() == row["cwd"]
        and run("printenv", "HOME").decode().strip() == row["home"]
        and run("printenv", "HOUMAO_GLOBAL_REGISTRY_DIR").decode().strip()
        == row["registry"],
        "unverified worker identity",
    )
    run(
        "sh",
        "-ec",
        'for item do test -w "$item" || exit 1; done',
        "check-own",
        row["cwd"],
        row["home"],
        row["project"],
        row["registry"],
        str(WORKER_SOCKET),
    )
    private = [
        "/run/heming/private/admin.sock",
        "/opt/heming/config/private/manager.json",
    ]
    for peer, data in members.items():
        if peer == aid:
            continue
        private.extend(data[key] for key in ("cwd", "home", "registry", "project"))
        private.extend(
            [
                str(Path(data["cwd"]) / ".heming/heming-run-mgr.yaml"),
                str(dep.run / "worker-control" / f"{peer}.json"),
                str(dep.run / "worker-runtime/cccc" / f"{peer}.json"),
            ]
        )
    run(
        "sh",
        "-ec",
        'for item do ! test -r "$item" && ! test -w "$item" && ! test -x "$item" || exit 1; done',
        "check-private",
        *private,
    )
