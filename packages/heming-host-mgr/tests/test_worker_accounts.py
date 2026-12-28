"""Host account selection and attachment checks."""

import json
import os
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from heming.accounts import WorkerAccounts
from heming.python_env import PythonBindings, PythonPair, PythonProject
from heming_host_mgr.account_files import account_files, account_mounts, member_paths
from heming_host_mgr.host_target import HostTarget
from heming_host_mgr.python_projects import (
    isolate_dependencies,
    select_accounts,
    verify_account_projects,
)
from heming_host_mgr.support_access import grant, publish_private
from heming_host_mgr.support_inputs import Blocked


def _member(uid: int) -> dict[str, object]:
    return {"name": f"worker-{uid}", "uid": uid, "gid": uid, "groups": [34000]}


def test_expanded_worker_selection(tmp_path: Path) -> None:
    roster = {"sam": "/work/sam", "jo": "/work/jo"}
    target = HostTarget(hostname="one")
    shared = target.worker_accounts.resolve(
        tmp_path, roster, operator=1000, groups={1000}
    )
    assert (
        shared["mode"] == "shared" and "No OS-enforced privacy" in shared["isolation"]
    )

    def select(members: dict[str, dict[str, object]]) -> dict[str, object]:
        return HostTarget.model_validate(
            {
                "hostname": "one",
                "worker_accounts": {"mode": "per-agent", "members": members},
            }
        ).worker_accounts.resolve(tmp_path, roster, operator=1000, groups={1000})

    assert select({"sam": _member(31001), "jo": _member(31002)})["mode"] == "per-agent"
    for invalid in [
        None,
        _member(31001),
        _member(20001),
        _member(0),
        {**_member(31002), "groups": [31001]},
        {**_member(31002), "name": "root"},
    ]:
        with pytest.raises(ValueError):
            select({"sam": _member(31001), **({"jo": invalid} if invalid else {})})


def _plan(root: Path) -> dict:
    roster = {aid: str(root / aid) for aid in ("alice", "bert")}
    return WorkerAccounts.model_validate(
        {
            "mode": "per-agent",
            "members": {"alice": _member(31001), "bert": _member(31002)},
        }
    ).resolve(root, roster, operator=os.geteuid(), groups={os.getegid()})


def test_image_overlays_preserve_system_accounts(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    users = {"root": 0, "heming-service": 20001, "heming-worker": 20002}
    inventory = {
        "passwd": "".join(
            f"{name}:x:{uid}:{uid}::/home/{name}:/bin/sh\n"
            for name, uid in users.items()
        ),
        "group": "".join(f"{name}:x:{gid}:\n" for name, gid in users.items()),
    }
    overlay = account_files(inventory, plan["members"])
    for kind, body in overlay.items():
        assert body.startswith(inventory[kind])
    assert overlay["group"].endswith(
        "heming-g34000:x:34000:worker-31001,worker-31002\n"
    )
    for bad in (
        {"group": "root:x:0:\n"},
        {"passwd": inventory["passwd"] + "bob:x:31001:1::/:/bin/sh\n"},
        {"group": inventory["group"] + "staff:x:5:worker-31001\n"},
    ):
        with pytest.raises(Blocked):
            account_files({**inventory, **bad}, plan["members"])
    dep = SimpleNamespace(run=tmp_path, record={"worker_accounts": plan})
    (tmp_path / "run-service").mkdir()
    with patch(
        "heming_host_mgr.containers.docker", return_value=json.dumps(inventory)
    ) as probe:
        mounts = account_mounts(dep, "image", create=True)
        assert probe.called and "--read-only" in probe.call_args.args
        assert set(mounts) == {"/etc/passwd", "/etc/group"} and all(
            pair[1] for pair in mounts.values()
        )
        assert account_mounts(dep, "image", create=False) == mounts
        Path(mounts["/etc/passwd"][0]).chmod(0o666)
        with pytest.raises(Blocked):
            account_mounts(dep, "image", create=False)


def test_private_python_prefixes_and_target_drift(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    p = PythonProject(
        scope="per-run",
        fleet_id="f",
        run_id="r",
        template="py",
        manifest=tmp_path / "workspaces/f/r/pixi/pixi.toml",
    )
    original = PythonBindings(
        fleet_id="f",
        projects={"user": p},
        default=PythonPair(project="user", environment="default"),
    )
    assert select_accounts(original, {"mode": "shared"}) is original
    bound = select_accounts(original, plan)
    assert bound.for_member("alice").projects.keys() == {"alice"}
    first = bound.projects["alice"]
    assert first.root != bound.projects["bert"].root
    first.root.mkdir(parents=True)
    cache = tmp_path / "cached"
    cache.write_text("cache")
    first.manifest.hardlink_to(cache)
    isolate_dependencies(first, 31001, prepare=True)
    alias = tmp_path / "alias"
    alias.hardlink_to(first.manifest)
    with pytest.raises(Blocked, match="hard link"):
        isolate_dependencies(first, 31001)
    alias.unlink()
    isolate_dependencies(first, 31001)
    first.manifest.write_text("private")
    assert cache.read_text() == "cache"
    with (
        patch(
            "heming_host_mgr.python_projects.read_receipt",
            return_value={"account_digest": "stale"},
        ),
        pytest.raises(Blocked, match="account plan"),
    ):
        verify_account_projects(bound, plan)
    first.manifest.unlink()
    first.manifest.symlink_to(cache)
    with pytest.raises(Blocked, match="external"):
        isolate_dependencies(first, 31001)
    shared = PythonProject(
        scope="cross-fleet", manifest=tmp_path / "immutable/pixi.toml", read_only=True
    )
    shared.root.mkdir()
    shared.manifest.write_text("approved")
    shared.manifest.chmod(0o644)
    isolate_dependencies(shared, None)
    shared.manifest.chmod(0o666)
    with pytest.raises(Blocked, match="writable shared"):
        isolate_dependencies(shared, None)


def _deploy(root: Path) -> SimpleNamespace:
    plan = _plan(root)
    dep = SimpleNamespace(
        run=root, root=root / "receipts", record={"worker_accounts": plan}
    )
    dep.root.mkdir()
    for row in plan["members"].values():
        cwd = Path(row["cwd"])
        private = cwd / ".heming"
        private.mkdir(parents=True)
        grant(cwd, row["uid"], 7, sticky=True)
        grant(private, row["uid"], 5)
        publish_private(private / "token", b"test", row["uid"])
    member_paths(dep, create=True)
    return dep


@pytest.mark.parametrize("drift", ["permissions", "missing", "ancestor", "replaced"])
def test_reattachment_holds_on_permission_or_store_drift(
    tmp_path: Path, drift: str
) -> None:
    dep = _deploy(tmp_path)
    member_paths(dep, create=False)
    private = tmp_path / "worker-runtime/alice"
    path = private / "home"
    if drift == "missing":
        path.rmdir()
    elif drift == "permissions":
        path.chmod(0o777)
    elif drift == "ancestor":
        private.chmod(0o777)
    else:
        path.rename(private / "old")
        path.mkdir()
        grant(path, 31001, 7)
    with pytest.raises((OSError, Blocked)):
        member_paths(dep, create=False)


@pytest.mark.skipif(os.geteuid() != 0, reason="requires isolated UID switching")
def test_member_credential_and_control_access_as_real_uids() -> None:
    with tempfile.TemporaryDirectory(prefix="heming-acl-") as folder:
        root = Path(folder)
        root.chmod(0o711)
        dep = _deploy(root)
        members = dep.record["worker_accounts"]["members"]
        for aid, row in members.items():
            control = root / "worker-control" / (aid + ".json")
            control.write_text("{}")
            grant(control, row["uid"], 4)
        for aid, row in members.items():
            peer = "bert" if aid == "alice" else "alice"
            subprocess.run(
                [
                    "/bin/sh",
                    "-ec",
                    '''test -r "$1/.heming/token"
test ! -w "$1/.heming/token"
test -r "$2"
test ! -w "$2"
test ! -r "$3/.heming/token"
test ! -w "$3"
test ! -r "$4"
test ! -r "$5"
test ! -x "$5"
test ! -w "$5"
touch "$6/own"''',
                    "probe",
                    row["cwd"],
                    str(root / "worker-control" / (aid + ".json")),
                    members[peer]["cwd"],
                    str(root / "worker-control" / (peer + ".json")),
                    members[peer]["home"],
                    row["home"],
                ],
                user=row["uid"],
                group=row["gid"],
                extra_groups=row["groups"],
                check=True,
            )
