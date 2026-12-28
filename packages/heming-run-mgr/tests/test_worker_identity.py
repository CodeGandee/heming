"""Launch-gate tests including an optional real Linux multi-UID check."""

import os
import pwd
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from heming.accounts import WorkerAccounts
from heming_run_mgr.control import Message, worker_identity
from heming_run_mgr.init import RunInit, WorkerScope


def _settings(root: Path) -> Message:
    members = {
        name: {"name": name, "uid": uid, "gid": uid, "groups": [41003]}
        for name, uid in (("alice", 41001), ("bert", 41002))
    }
    plan = WorkerAccounts.model_validate(
        {"mode": "per-agent", "members": members}
    ).resolve(
        root,
        {aid: str(root / aid) for aid in members},
        operator=os.geteuid(),
        groups={os.getegid()},
    )
    for m in plan["members"].values():
        for k in ("cwd", "home", "project", "registry"):
            path = Path(m[k])
            path.mkdir(parents=True, mode=0o700)
            if os.geteuid() == 0:
                os.chown(path, m["uid"], m["gid"])
    return {
        "worker_accounts": plan,
        "services": {"manager": ["/bin/false"]},
        "worker_environment": {},
    }


def _passwd(config: Message, uid: int) -> object:
    row = next(
        v for v in config["worker_accounts"]["members"].values() if v["uid"] == uid
    )
    return SimpleNamespace(pw_gid=row["gid"], pw_name=row["name"], pw_dir=row["home"])


def test_refuse_member_override_and_drift(tmp_path: Path) -> None:
    config = _settings(tmp_path)
    init = RunInit(config)
    init.services["manager"] = object()  # type: ignore[assignment]
    payload = {"member": "alice", "argv": ["/bin/true"], "env": []}
    with (
        patch.object(pwd, "getpwuid", side_effect=lambda uid: _passwd(config, uid)),
        patch.object(os, "getgrouplist", return_value=[41001, 41003]) as groups,
        socket.socket() as stream,
    ):
        assert worker_identity(config, payload)["uid"] == 41001
        for override in (
            {"uid": 41002},
            {"member": None},
            {"cwd": str(tmp_path / "bert")},
            {"env": ["HOME=/root"]},
            {"env": ["USER=root"]},
            {"env": ["HOUMAO_GLOBAL_REGISTRY_DIR=/tmp"]},
        ):
            with pytest.raises((ValueError, PermissionError)):
                init._launch(stream, {**payload, **override}, [0, 1, 2])
        groups.return_value = [41001, 41003, 20001]
        with pytest.raises(PermissionError):
            worker_identity(config, payload)
        groups.return_value = [41001, 41003]
        Path(config["worker_accounts"]["members"]["alice"]["registry"]).rmdir()
        with pytest.raises(FileNotFoundError):
            worker_identity(config, payload)


@pytest.mark.skipif(os.geteuid() != 0, reason="needs isolated Linux UID switching")
def test_actual_launch_detached_child_and_cutoff() -> None:
    with tempfile.TemporaryDirectory(prefix="heming-linux-") as directory:
        root = Path(directory)
        root.chmod(0o711)
        config = _settings(root)
        init = RunInit(config)
        uid_map = config["worker_accounts"]["members"]
        group_file = root / "reference"
        group_file.write_text("approved")
        os.chown(group_file, 0, 41003)
        group_file.chmod(0o640)
        service = subprocess.Popen(
            ["/bin/sleep", "12"], user=20001, group=20001, extra_groups=[]
        )
        init.services["manager"] = service
        pids = {service.pid}
        scope = WorkerScope(lambda: pids, uids={41001, 41002})
        try:
            with (
                patch.object(
                    pwd, "getpwuid", side_effect=lambda uid: _passwd(config, uid)
                ),
                patch.object(
                    os, "getgrouplist", side_effect=lambda name, gid: [gid, 41003]
                ),
                socket.socket() as stream,
            ):
                for aid, m in uid_map.items():
                    peer = "bert" if aid == "alice" else "alice"
                    script = """set -eu
test "$(id -u)" = "$1"
test "$(id -ru)" = "$1"
test "$(id -g)" = "$1"
test "$(id -G)" = "$1 41003"
test "$HOME" = "$2"
test "$PWD" = "$3"
test ! -r "$4" && test ! -w "$4"
test "$(cat "$5")" = approved && test ! -w "$5"
setsid /bin/sleep 10 </dev/null >/dev/null 2>&1 &
echo "$!" > "$HOME/child"
"""
                    args = [
                        "/bin/sh",
                        "-ec",
                        script,
                        "probe",
                        str(m["uid"]),
                        m["home"],
                        m["cwd"],
                        uid_map[peer]["cwd"],
                        str(group_file),
                    ]
                    init._launch(
                        stream, {"member": aid, "argv": args, "env": []}, [0, 1, 2]
                    )
                    child = list(init.workers.values())[-1][0]
                    assert child.wait(timeout=4) == 0
                    pids.add(int((Path(m["home"]) / "child").read_text()))
                assert scope.apply("observe")["workers"] == 2
                WorkerScope(lambda: pids, uid=41001).apply("terminate")
                for _ in range(100):
                    if len(scope.scan()) == 1:
                        break
                    time.sleep(0.01)
                assert len(scope.scan()) == 1
                scope.apply("kill")
                for _ in range(100):
                    if not scope.scan():
                        break
                    time.sleep(0.01)
                assert not scope.scan() and service.poll() is None
        finally:
            scope.apply("kill")
            service.send_signal(signal.SIGTERM)
            service.wait(timeout=3)
