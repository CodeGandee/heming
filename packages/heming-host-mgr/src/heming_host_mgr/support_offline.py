"""Run-scoped offline operator access via installed Houmao commands."""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path

from heming.mgr.sockets import operator_acl
from heming.support import OPERATOR

from .deployment import Deployment, save
from .support_access import WORKER_UID, grant, worker_launch
from .support_inputs import Object, checked_path, document, require
from .support_services import _checked, _invoke

ADDRESS = "HOUMAO-operator@houmao.localhost"
PRINCIPAL = "HOUMAO-operator"


def _root(dep: Deployment) -> Path:
    root = checked_path(dep.record["offline_root"])
    require(
        hashlib.sha256(str(root).encode()).hexdigest() == dep.request.offline_namespace
        and not dep.run.is_relative_to(root)
        and not root.is_relative_to(dep.root),
        "foreign offline root",
    )
    return root


def _mailbox(dep: Deployment, deadline: float, *args: str) -> Object:
    result = _invoke(
        [
            "env",
            f"HOUMAO_GLOBAL_REGISTRY_DIR={dep.run}/houmao-registry",
            "houmao-mgr",
            "--print-json",
            "mailbox",
            *args,
            "--mailbox-root",
            str(_root(dep)),
        ],
        deadline,
    )
    data: Object = _checked(result, "offline mailbox")
    require(data["mailbox_root"] == str(_root(dep)), "foreign mailbox")
    return data


def _identity(dep: Deployment, root: Path) -> Object:
    st = root.stat()
    return {
        "run_id": dep.request.run_id,
        "revision": dep.request.revision,
        "namespace": dep.request.offline_namespace,
        "device": st.st_dev,
        "inode": st.st_ino,
    }


def _mailbox_access(root: Path, worker_uid: int) -> None:
    """Share only the new registration's offline mailbox with its worker UID."""
    inherited = operator_acl(7, {os.geteuid(): 7, worker_uid: 7})
    for path in (root, *root.rglob("*")):
        relative = path.relative_to(root)
        if relative.parts and relative.parts[0] == "rules":
            grant(
                path, worker_uid, 5 if path.is_dir() or os.access(path, os.X_OK) else 4
            )
            continue
        grant(path, worker_uid, 7 if path.is_dir() else 6, sticky=path == root)
        if path.is_dir():
            os.setxattr(
                path, "system.posix_acl_default", inherited, follow_symlinks=False
            )


def registration(dep: Deployment, deadline: float, *, create: bool = False) -> Object:
    """Bind a dedicated empty store once and verify the native return identity.

    Parameters
    ----------
    dep : Deployment
        Current host deployment.
    deadline : float
        Monotonic deadline in seconds.
    create : bool, optional
        Allow initializing a fresh offline store.

    Returns
    -------
    dict of str to Any
        Verified offline mailbox binding metadata.
    """
    root = _root(dep)
    owner = checked_path(dep.root / "offline-owner.json")
    path = checked_path(dep.root / "offline-registration.json")
    require(not (dep.root / "offline-archive").exists(), "offline route retired")
    if not owner.exists():
        require(create and not path.exists(), "missing offline owner")
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(
            not any(root.iterdir()) and root.stat().st_dev == dep.root.stat().st_dev,
            "offline root must be empty and on the run filesystem",
        )
        save(owner, _identity(dep, root))
    require(document(owner) == _identity(dep, root), "replaced offline root")
    if create and not path.exists():
        _mailbox(dep, deadline, "init")
        _mailbox_access(root, dep.record.get("worker_uid", WORKER_UID))
    accounts = _mailbox(dep, deadline, "accounts", "list")["accounts"]
    matches = [a for a in accounts if a["address"].casefold() == ADDRESS.casefold()]
    require(len(matches) == 1, "missing offline return address")
    account = matches[0]
    require(
        account["address"] == ADDRESS
        and account["status"] == "active"
        and account["role"] == "system_operator"
        and account["owner_principal_id"] == PRINCIPAL
        and account["registration_id"],
        "wrong offline operator",
    )
    binding = {"address": ADDRESS, "id": account["registration_id"], **document(owner)}
    if create and not path.exists():
        save(path, binding)
    require(document(path) == binding, "changed offline registration")
    return binding


def retire(dep: Deployment, deadline: float) -> None:
    """Withdraw the active store path while preserving the archived store.

    Parameters
    ----------
    dep : Deployment
        Cutoff deployment.
    deadline : float
        Upper time bound on native verification.
    """
    owner = checked_path(dep.root / "offline-owner.json")
    if not owner.exists():
        return
    root = _root(dep)
    archive = checked_path(dep.root / "offline-archive")
    if not archive.exists():
        registration(dep, deadline)
        root.rename(archive)
    require(
        not root.exists() and document(owner) == _identity(dep, archive),
        "offline retirement incomplete",
    )
    archive.chmod(0o700)


def _launch(dep: Deployment, worker: str) -> Object:
    row = document(checked_path(dep.run / "launch-receipts" / f"{worker}.json"))
    require(
        row["revision"] == dep.request.revision and row["agent_id"] == worker,
        "offline owner",
    )
    return row


def post(
    dep: Deployment, deadline: float, route: Object, text: str, notice_id: str
) -> str:
    """Post using only the selected managed agent's verified offline binding.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    deadline : float
        Monotonic deadline in seconds.
    route : dict
        Verified offline route metadata.
    text : str
        Serialized notice body text.
    notice_id : str
        Stable notice identifier.

    Returns
    -------
    str
        Canonical message identifier recorded in the offline mailbox.
    """
    from .support_control import _supervise
    from .support_workers import _worker, worker_plan

    require(
        registration(dep, deadline)["id"] == route["operator_binding_id"],
        "changed operator",
    )
    worker = route["worker"]
    row = _launch(dep, worker)
    require(row["generation"] == route["generation"], "changed offline generation")
    target = _worker(dep, deadline, worker_plan(dep, deadline, create=False))
    supervision = _supervise(
        dep,
        {
            "target": {
                "container_id": target["Id"],
                "started_at": target["State"]["StartedAt"],
            },
            "generation": dep.record["generation"],
        },
        "status",
    )
    require(
        supervision["preflight"] is True or supervision["authoring"] is True,
        "worker launcher closed",
    )
    result = _invoke(
        [
            *worker_launch(
                target["Id"], member=worker, probe=supervision["preflight"], stdin=True
            ),
            "houmao-mgr",
            "--print-json",
            "agents",
            "single",
            "--agent-id",
            row["native_id"],
            "email",
            "post",
            "--channel",
            "offline",
            "--expected-binding-id",
            route["binding_id"],
            "--subject",
            "Heming notice " + notice_id,
            "--body-file",
            "/dev/stdin",
            "--reply-policy",
            "operator_mailbox",
        ],
        deadline,
        payload=text.encode(),
    )
    posted = _checked(result, "offline post")
    require(
        posted["status"] == "verified"
        and posted["authoritative"] is True
        and posted["sender_address"] == ADDRESS
        and posted["binding_id"] == route["binding_id"]
        and posted["to"] == [route["address"]]
        and posted["message_ref"],
        "unverified offline post",
    )
    copies = [
        msg["id"]
        for msg in history(dep, deadline, [route], worker)
        if msg["text"] == text and msg["by"] == OPERATOR
    ]
    require(len(copies) == 1, "offline recipient copy")
    return str(copies[0])


def history(
    dep: Deployment, deadline: float, routes: list[Object], recipient: str | None
) -> list[Object]:
    """Read native message identities and complete bodies without changing unread state.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    deadline : float
        Monotonic deadline in seconds.
    routes : list of dict
        Verified offline routes for the target audience.
    recipient : str or None
        Recipient worker ID, or ``None`` to inspect the operator inbox.

    Returns
    -------
    list of dict
        Normalized message records with ``id``, ``by``, ``to``, ``ts``, and ``text``.
    """
    operator = registration(dep, deadline)
    require(
        all(r["operator_binding_id"] == operator["id"] for r in routes),
        "offline registration drift",
    )
    people = {
        (r["address"], _launch(dep, r["worker"])["native_id"]): r["worker"]
        for r in routes
    }
    people[(ADDRESS, PRINCIPAL)] = OPERATOR
    target = next((r for r in routes if r["worker"] == recipient), None)
    require(not recipient or target, "foreign offline recipient")
    address = target["address"] if target else ADDRESS
    binding = target["binding_id"] if target else operator["id"]
    args = ["--address", address]
    result = _mailbox(dep, deadline, "messages", "list", *args)
    require(
        result["registration_id"] == binding and result["address"] == address,
        "wrong offline mailbox",
    )
    messages = []
    for summary in result["messages"]:
        author = people.get((summary["sender_address"], summary["sender_principal_id"]))
        if not author or (author == OPERATOR) != bool(recipient):
            continue
        obj = _mailbox(
            dep,
            deadline,
            "messages",
            "get",
            *args,
            "--message-id",
            summary["message_id"],
        )
        row = obj["message"]
        require(
            obj["registration_id"] == binding
            and row["message_id"] == summary["message_id"]
            and people.get(
                (row["sender"]["address"], row["sender"]["owner_principal_id"])
            )
            == author,
            "offline sender drift",
        )
        destinations = [
            people.get((r["address"], r["owner_principal_id"]))
            for r in row["recipients"]
        ]
        if destinations != [recipient or OPERATOR]:
            continue
        _, sep, body = row["body_markdown"].partition("\n---\n")
        require(sep and time.monotonic() < deadline, "offline body")
        messages.append(
            {
                "id": row["message_id"],
                "by": author,
                "to": destinations,
                "ts": row["created_at_utc"],
                "text": body.removeprefix("\n"),
            }
        )
    return messages
