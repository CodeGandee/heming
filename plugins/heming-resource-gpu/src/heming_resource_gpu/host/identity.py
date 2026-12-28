"""Verify run placement without granting lifecycle control to the host service."""

from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime
from pathlib import Path

from heming.mgr.proc import LinuxProcReader, ProcIdentity
from heming.mgr.web_proxy import PROXY_ENV

from ..watchdog.targets import CGROUP_MOUNT
from .contracts import Attachment, Document, Registration


def docker_environment() -> dict[str, str]:
    """Keep launcher proxy settings outside Docker client processes."""
    return {k: v for k, v in os.environ.items() if k not in PROXY_ENV}


def check_proxy_isolation(config: Document) -> None:
    """Reject Docker-injected proxy settings before starting or attaching.

    Parameters
    ----------
    config
        Docker's inspected container configuration.
    """
    if any(
        name in PROXY_ENV and value
        for name, _, value in (item.partition("=") for item in config.get("Env") or [])
    ):
        raise ValueError("unexpected container proxy configuration")


def inspect_container(container_id: str) -> Document | None:
    """Read an immutable Docker identity, distinguishing absence from errors."""
    if not re.fullmatch("[a-f0-9]{64}", container_id):
        raise ValueError("full container ID required")
    result = subprocess.run(
        ["docker", "container", "inspect", container_id],
        env=docker_environment(),
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if result.returncode:
        if "No such container" in result.stderr or "No such object" in result.stderr:
            return None
        raise ValueError("Docker unavailable")
    (record,) = json.loads(result.stdout)
    if record["Id"] != container_id:
        raise ValueError("container identity mismatch")
    return record


def run_tmpfs(reg: Registration) -> dict[str, str]:
    """Derive ephemeral container directories without exposing host parents.

    Parameters
    ----------
    reg
        Approved registration with projects and exact bind inventory.
    """
    result = {
        "/tmp": "rw,nosuid,nodev,mode=1777",
        "/run/heming-init": "rw,nosuid,nodev,mode=0700",
    }
    for directory in reg.python_projects:
        if directory in reg.mounts:
            continue
        root = Path(directory)
        if len(root.parts) < 3 or any(
            root.is_relative_to(reserved) or reserved.is_relative_to(root)
            for reserved in (
                Path("/run"),
                Path("/opt/heming"),
                Path("/opt/uv-tools"),
                Path("/usr"),
                Path("/etc"),
                Path("/proc"),
                Path("/sys"),
                Path("/dev"),
            )
        ):
            raise ValueError("unsafe mixed Pixi root")
        # A read-only filesystem fails with EROFS before Pixi can fall back
        # to a direct write. An empty 0555 parent produces EACCES instead.
        result[directory] = "rw,nosuid,nodev,mode=0555"
    return result


def validate_container(
    record: Document,
    reg: Registration,
    registration: str,
    generation: int,
    visible: list[str],
    socket_dir: Path,
) -> None:
    """Compare observed labels, network, device selection and literal host mounts."""
    cfg = record["Config"]
    check_proxy_isolation(cfg)
    host = record["HostConfig"]
    if reg.python_projects and host.get("Tmpfs") != run_tmpfs(reg):
        raise ValueError("invalid worker project tmpfs")
    labels = cfg["Labels"]
    expected = {
        "heming.registration": registration,
        "heming.generation": str(generation),
        "heming.role": "run",
        "heming.run": reg.run_id,
        "heming.fleet": reg.fleet_id,
    }
    if (
        any(labels.get(k) != v for k, v in expected.items())
        or cfg["Image"] != reg.image
    ):
        raise ValueError("container labels or image mismatch")
    if (
        host["Privileged"]
        or host.get("PidMode")
        or host.get("IpcMode") == "host"
        or host.get("PortBindings")
        or host.get("Devices")
        or not host.get("ReadonlyRootfs")
        or not any(
            opt in {"no-new-privileges", "no-new-privileges:true"}
            for opt in (host.get("SecurityOpt") or [])
        )
        or {cap.removeprefix("CAP_") for cap in (host.get("CapAdd") or [])}
        - {"SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "KILL"}
        or "ALL" not in (host.get("CapDrop") or [])
        or set(record["NetworkSettings"]["Networks"]) != {reg.network}
    ):
        raise ValueError("unsafe runtime isolation")
    # Check both request paths. A custom runtime may honor the environment
    # even when a Docker device request was supplied.
    environment = [
        item.partition("=")[2]
        for item in cfg.get("Env") or []
        if item.startswith("NVIDIA_VISIBLE_DEVICES=")
    ]
    if (environment or visible) and environment != [
        ",".join(visible) if visible else "void"
    ]:
        raise ValueError("GPU environment mismatch")
    if cfg.get("User", "") not in ("", "root", "0", "0:0"):
        raise ValueError("Wrong init identity")
    requests = host.get("DeviceRequests") or []
    if len(requests) != int(bool(visible)) or (
        requests
        and (requests[0].get("Count") or requests[0].get("DeviceIDs") != visible)
    ):
        raise ValueError("worker GPU mapping mismatch")
    binds = {
        m["Destination"]: (m["Source"], not m["RW"])
        for m in record["Mounts"]
        if m["Type"] == "bind"
    }
    required = {**reg.mounts, "/run/heming/host": (str(socket_dir), True)}
    if len(binds) != len(record["Mounts"]) or binds != required:
        raise ValueError("container mounts mismatch")
    for source, _ in binds.values():
        path = Path(source)
        if path.resolve(strict=True) != path:
            raise ValueError("redirected mount")


def cgroup(pid: int) -> str:
    """Read complete host cgroup membership for a live process."""
    return Path(f"/proc/{pid}/cgroup").read_text().strip()


class Runtime:
    """Check Docker evidence and current Linux identity on every operation."""

    def __init__(self) -> None:
        self.proc = LinuxProcReader()

    def attach(
        self,
        container_id: str,
        reg: Registration,
        registration: str,
        generation: int,
        visible: list[str],
        socket_dir: Path,
    ) -> Attachment:
        """Verify a live generation from the host process view."""
        record = inspect_container(container_id)
        if not record or not record["State"]["Running"]:
            raise ValueError("missing run container")
        validate_container(record, reg, registration, generation, visible, socket_dir)
        state = record["State"]
        started = datetime.fromisoformat(state["StartedAt"])
        boot = self.proc.boot_id()
        if (
            started.tzinfo is None
            or started.year < 1970
            or boot in ("", "unknown-boot")
            or type(state["Pid"]) is not int
            or state["Pid"] <= 1
        ):
            raise ValueError("Unverified init generation")
        info = self.proc.read_process(state["Pid"])
        if (
            not info
            or info.nspids != (state["Pid"], 1)
            or info.pid != state["Pid"]
            or info.uid != 0
        ):
            raise ValueError("unverified PID namespace")
        group = cgroup(info.pid)
        if not re.search(
            r"/(?:docker-)?" + container_id + r"(?:\.scope)?(?:/|$)", group
        ):
            raise ValueError("unverified cgroup")
        current = inspect_container(container_id)
        if (
            not current
            or current["State"]["Pid"] != info.pid
            or not current["State"]["Running"]
            or current["State"]["StartedAt"] != state["StartedAt"]
            or self.proc.boot_id() != boot
            or self.proc.read_process(info.pid) != info
            or cgroup(info.pid) != group
        ):
            raise ValueError("Init changed during attachment")
        validate_container(current, reg, registration, generation, visible, socket_dir)
        return Attachment(
            version="v1",
            container_id=container_id,
            started_at=state["StartedAt"],
            init_pid=info.pid,
            start_ticks=info.start_ticks,
            boot_id=boot,
            namespace=info.pid_namespace or "docker:" + container_id,
            cgroup=group,
            generation=generation,
        )

    def gone(self, attached: Attachment) -> bool:
        """Require removal so a stopped GPU-enabled container cannot restart."""
        return inspect_container(attached.container_id) is None

    def member(self, attachment: Attachment, pid: int, uid: int) -> ProcIdentity:
        """Verify live init and peer against boot, PID namespace, UID and cgroup."""
        init = self.proc.read_process(attachment.init_pid)
        process = self.proc.read_process(pid)
        if (
            attachment.boot_id == "unknown-boot"
            or self.proc.boot_id() != attachment.boot_id
            or not init
            or init.start_ticks != attachment.start_ticks
            or not process
            or process.uid != uid
            or cgroup(pid) != attachment.cgroup
            or cgroup(init.pid) != attachment.cgroup
        ):
            raise ValueError("unverified runtime peer")
        if attachment.namespace.startswith("docker:"):
            # Non-root hosts cannot read cross-UID /proc/PID/ns/pid links.
            # Docker's private PID mode, immutable cgroup, live PID 1 and
            # exact NSpid depth together identify the container namespace.
            if (
                attachment.namespace != "docker:" + attachment.container_id
                or init.nspids != (init.pid, 1)
                or len(process.nspids) != 2
                or process.nspids[0] != pid
                or (
                    init.pid_namespace
                    and process.pid_namespace
                    and init.pid_namespace != process.pid_namespace
                )
            ):
                raise ValueError("unverified namespace")
        elif (
            init.pid_namespace != attachment.namespace
            or process.pid_namespace != attachment.namespace
        ):
            raise ValueError("foreign namespace")
        # A PID can exit and be reused between reading stat and cgroup.
        if (
            self.proc.read_process(init.pid) != init
            or self.proc.read_process(pid) != process
        ):
            raise ValueError("Process changed during membership check")
        return process

    def _candidate_pids(self, attachment: Attachment) -> set[int] | None:
        # Only a single unified hierarchy gives an exact cgroup.procs path.
        # Other placements and unavailable mounts retain the full /proc scan.
        group = attachment.cgroup
        if not group.startswith("0::/") or "\n" in group:
            return None
        parts = group.removeprefix("0::/").split("/")
        cid = attachment.container_id
        if cid not in parts and f"docker-{cid}.scope" not in parts:
            return None
        if any(part in ("", ".", "..") for part in parts):
            raise ValueError("unsafe cgroup path")
        init = self.member(attachment, attachment.init_pid, 0)
        if init.nspids != (attachment.init_pid, 1):
            raise ValueError("unverified runtime init")
        path = CGROUP_MOUNT.joinpath(*parts, "cgroup.procs")
        try:
            if path.resolve(strict=True) != path:
                raise ValueError("redirected cgroup path")
            rows = path.read_text(encoding="ascii").splitlines()
        except OSError:
            return None
        if not all(re.fullmatch(r"[1-9][0-9]{0,9}", row) for row in rows):
            raise ValueError("invalid cgroup process list")
        # The kernel can list a PID multiple times during migration or reuse.
        pids = {int(row) for row in rows}
        if init.pid not in pids:
            raise ValueError("missing runtime init")
        return pids

    def resolve(self, attachment: Attachment, uid: int, peer: Document) -> int:
        """Translate the original manager socket peer without trusting client PIDs."""
        if (
            set(peer) != {"pid", "start_ticks", "boot_id", "namespace"}
            or type(peer["pid"]) is not int
            or peer["pid"] < 1
            or type(peer["start_ticks"]) is not int
            or peer["start_ticks"] < 1
            or (
                peer["namespace"] is not None and not isinstance(peer["namespace"], str)
            )
            or peer["boot_id"] != attachment.boot_id
        ):
            raise ValueError("foreign process")
        pids = self._candidate_pids(attachment)
        candidates = (
            self.proc.list_processes().values()
            if pids is None
            else (self.proc.read_process(pid) for pid in pids)
        )
        matches = []
        for p in candidates:
            if (
                p is not None
                and p.nspids
                and p.nspids[-1] == peer["pid"]
                and p.uid == uid
                and p.start_ticks == peer["start_ticks"]
                and (
                    not p.pid_namespace
                    or peer["namespace"] is None
                    or p.pid_namespace == peer["namespace"]
                )
            ):
                try:
                    verified = self.member(attachment, p.pid, uid)
                except (ValueError, OSError):
                    continue
                if verified == p and verified.start_ticks == peer["start_ticks"]:
                    matches.append(p.pid)
        if len(matches) != 1:
            raise ValueError("stale worker process")
        return matches[0]
