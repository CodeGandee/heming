"""Best-effort supervision for trusted, unsandboxed Pixi workloads."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from ..watchdog.ledger import NS, boot_id, boot_ns
from ..watchdog.targets import process_state
from .jobs import Record, write
from .profiles import ExecutionProfile, fingerprint, verify_runtime

_LOG_LIMIT = 1024 * 1024


def _leader(pid: int, ticks: int) -> None:
    if (
        process_state(pid)[0] != ticks
        or os.getpgid(pid) != pid
        or os.getsid(pid) != pid
    ):
        raise ValueError("Process group identity changed")


def _live_members(leader: int) -> bool:
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            pid = int(path.name)
            if os.getpgid(pid) == leader and process_state(pid)[1] not in ("Z", "X"):
                return True
        except (FileNotFoundError, ProcessLookupError):
            continue
    return False


def _monitor(work: Path, state: Record, launch: Record) -> int:
    # This companion stays outside the workload's session. Never reap the
    # direct child until after signalling its group. A zombie pins the PGID.
    with (work / "process.log").open("xb") as log:
        try:
            child = subprocess.Popen(
                launch["argv"],
                cwd=work / "scratch",
                env=launch["env"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except OSError:
            # Only a failed exec proves no process was created. A failure
            # reading procfs after this point leaves supervision uncertain.
            state["started_at"] = "exec-failed"
            return 126
        assert child.stdout is not None
        ticks = process_state(child.pid)[0]
        try:
            state.update(
                status="running",
                pid=child.pid,
                ticks=ticks,
                monitor=os.getpid(),
                monitor_ticks=process_state(os.getpid())[0],
                started_at=f"{child.pid}-{ticks}",
            )
            write(work / "process.json", state)
            os.set_blocking(child.stdout.fileno(), False)
            while True:
                if boot_ns() >= launch["deadline"] or (work / "cancel").exists():
                    return 124
                # Drain available bytes before deciding a fast exit was clean.
                exited = os.waitid(
                    os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
                )
                data = (
                    os.read(child.stdout.fileno(), 65536)
                    if _readable(child.stdout.fileno())
                    else b""
                )
                if data:
                    left = _LOG_LIMIT - log.tell()
                    log.write(data[:left])
                    if len(data) > left:
                        return 125
                elif exited:
                    return (
                        exited.si_status
                        if exited.si_code == os.CLD_EXITED
                        else -exited.si_status
                    )
                else:
                    time.sleep(0.01)
        finally:
            _leader(child.pid, ticks)
            os.killpg(child.pid, signal.SIGKILL)
            end = time.monotonic() + 2
            while _live_members(child.pid):
                if time.monotonic() >= end:
                    raise TimeoutError("Process cleanup unverified")
                time.sleep(0.01)
            child.stdout.close()
            child.wait(timeout=2)


def _readable(fd: int) -> bool:
    import select

    poll = select.poll()
    poll.register(fd, select.POLLIN)
    return bool(poll.poll(0))


def _run(work: Path) -> None:
    path = work / "process.json"
    state = json.loads(path.read_bytes())
    launch = json.loads((work / "launch.json").read_bytes())
    if state["status"] != "starting" or state["boot"] != boot_id():
        raise ValueError("Stale process launch")
    if boot_ns() >= launch["deadline"]:
        state.update(started_at="expired", returncode=124)
    else:
        state["returncode"] = _monitor(work, state, launch)
    state.update(status="exited")
    write(path, state)


class Process:
    """Manage a trusted ordinary process using a durable single-use identity.

    Parameters
    ----------
    token, profile
        Host nonce and immutable custom process policy.
    work
        Private phase directory, including verified snapshots and scratch.
    gpu_uuid
        Assigned GPU, or the empty string for offline CPU controls.
    """

    def __init__(
        self, token: str, profile: ExecutionProfile, work: Path, gpu_uuid: str
    ):
        self.settings = profile.to_dict()
        if self.settings.get("method") != "process":
            raise ValueError("Host process execution is forbidden for this profile")
        self.work = work
        self.path = work / "process.json"
        self.gpu_uuid = gpu_uuid
        self.id = fingerprint([token, profile.digest, gpu_uuid, str(work)])

    def create(self) -> str:
        """Record the process target without running any workload code."""
        (self.work / "scratch").mkdir(mode=0o700)
        write(
            self.path,
            {
                "id": self.id,
                "boot": boot_id(),
                "status": "created",
                "started_at": None,
                "returncode": None,
            },
        )
        return self.id

    def inspect(
        self, container_id: str | None, started_at: str | None = None
    ) -> Record | None:
        """Check the recorded nonce, boot, leader and supervisor before recovery."""
        try:
            state: Record = json.loads(self.path.read_bytes())
        except FileNotFoundError:
            return None
        if (
            container_id not in (self.id, None)
            or state["id"] != self.id
            or state["boot"] != boot_id()
            or (started_at is not None and state["started_at"] != started_at)
        ):
            raise ValueError("Process generation changed")
        if state["status"] == "removed":
            return None
        if state["status"] == "running":
            try:
                _leader(state["monitor"], state["monitor_ticks"])
                _leader(state["pid"], state["ticks"])
            except (ValueError, ProcessLookupError, FileNotFoundError):
                # The supervisor may be journaling completion after waitpid.
                for _ in range(10):
                    time.sleep(0.01)
                    if json.loads(self.path.read_bytes())["status"] == "exited":
                        return self.inspect(container_id, started_at)
                raise
        elif state["status"] not in ("created", "exited"):
            raise ValueError("Unconfirmed process start")
        return state

    def start(self, container_id: str, timeout: float) -> None:
        """Launch the fixed executable with a fresh environment and a bounded log."""
        deadline = boot_ns() + int(timeout * NS)
        state = self.inspect(container_id)
        if state is None or state["status"] != "created":
            raise ValueError("Cannot repeat process launch")
        p = self.settings
        verify_runtime(p)
        runtime = p["runtime"]
        roots = {
            "source": runtime["source_root"],
            "inputs": str(self.work / "inputs"),
            "outputs": str(self.work / "outputs"),
        }
        argv = [p["entrypoint"]]
        for arg in p["args"]:
            for root, path in roots.items():
                if arg == "/" + root or arg.startswith("/" + root + "/"):
                    arg = path + arg[len(root) + 1 :]
                    break
            argv.append(arg)
        scratch = str(self.work / "scratch")
        env = {
            **p["environment"],
            **{"HEMING_" + root.upper(): path for root, path in roots.items()},
            "PATH": runtime["prefix"] + "/bin",
            "HOME": scratch,
            "TMPDIR": scratch,
            "CUDA_VISIBLE_DEVICES": self.gpu_uuid,
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if boot_ns() >= deadline:
            raise TimeoutError("Phase budget exhausted before launch")
        write(
            self.work / "launch.json", {"argv": argv, "env": env, "deadline": deadline}
        )
        state.update(status="starting")
        write(self.path, state)
        try:
            child = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-m",
                    "heming_resource_gpu.host.process",
                    str(self.work),
                ],
                env={},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError:
            state.update(status="created")
            write(self.path, state)
            raise
        threading.Thread(target=child.wait, daemon=True).start()
        end = time.monotonic() + 5
        while json.loads(self.path.read_bytes())["status"] == "starting":
            if child.poll() is not None or time.monotonic() >= end:
                raise ValueError("Process monitor unavailable")
            time.sleep(0.01)

    def remove(self, container_id: str, started_at: str | None, *, force: bool) -> None:
        """Ask only the verified supervisor to stop its own unreaped group."""
        end = time.monotonic() + 4
        while (state := self.inspect(container_id, started_at)) is not None:
            if state["status"] in ("created", "exited"):
                write(self.path, {**state, "status": "removed"})
                return
            if not force or time.monotonic() >= end:
                raise ValueError("Process cleanup unconfirmed")
            (self.work / "cancel").touch()
            time.sleep(0.02)

    def owner_ticks(self, container_id: str, pid: int) -> int | None:
        """Attribute a live GPU client only to the verified process group."""
        ticks = process_state(pid)[0]
        state = self.inspect(container_id)
        if (
            state
            and state["status"] == "running"
            and os.getpgid(pid) == os.getsid(pid) == state["pid"]
            and process_state(pid)[0] == ticks
        ):
            return ticks
        return None


if __name__ == "__main__":
    _run(Path(sys.argv[1]))
