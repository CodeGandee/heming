"""Trusted host operations for temporary, single-device Docker targets."""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import time
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..watchdog.targets import CONTAINER_ID, process_state
from .profiles import _IMAGE, ExecutionProfile, verify_runtime

if TYPE_CHECKING:
    from ..telemetry import GpuSnapshot


def _gpu_runtime() -> str:
    runtime = os.environ.get("HEMING_DOCKER_GPU_RUNTIME", "nvidia")
    if runtime not in {"nvidia", "runc"}:
        raise ValueError("Unsupported host Docker GPU runtime")
    return runtime


def _gpu_args(gpu: str) -> list[str]:
    runtime = _gpu_runtime()
    args = [f"--runtime={runtime}"]
    if runtime == "runc":
        args.append(f"--gpus=driver=nvidia,device={gpu}")
    return args


def _gpu_binding(host: dict[str, Any], gpu: str) -> bool:
    runtime = _gpu_runtime()
    if (
        host.get("Runtime") != runtime
        or host.get("Devices")
        or host.get("DeviceCgroupRules")
    ):
        return False
    requests = host.get("DeviceRequests")
    if runtime == "nvidia":
        return not requests
    return requests == [
        {
            "Driver": "nvidia",
            "Count": 0,
            "DeviceIDs": [gpu],
            "Capabilities": [["gpu"]],
            "Options": {},
        }
    ]


def _docker(*args: str, timeout: float = 3) -> str:
    return subprocess.check_output(
        ["docker", "--host", "unix:///var/run/docker.sock", *args],
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    ).strip()


def require_image(image: str) -> None:
    """Inspect a single pinned local image without a pull or container launch.

    Parameters
    ----------
    image
        Docker ID or repository digest from the operator's execution policy.
    """
    if not _IMAGE.fullmatch(image):
        raise ValueError("Expected a pinned qualification image")
    actual = _docker("image", "inspect", "--format={{.Id}}", image)
    if not re.fullmatch("sha256:[a-f0-9]{64}", actual) or (
        image.startswith("sha256:") and actual != image
    ):
        raise ValueError("Qualification image identity unavailable")


def require_images(profile: ExecutionProfile) -> None:
    """Check local image availability before reserving a device for a probe.

    Parameters
    ----------
    profile
        Operator-approved workload and optional isolated clock-helper pins.
        Only existing images are inspected. No registry pull is attempted.
    """
    p = profile.to_dict()
    for image in (p["image"], p["clocks"].get("helper_image")):
        if image is not None:
            require_image(image)


class Docker:
    """Own a single phase based on an immutable registration and host nonce.

    Parameters
    ----------
    token
        Random, host-generated phase identifier journaled before creation.
    profile
        Limits and entrypoint from the authenticated profile.
    work
        Host-private phase snapshot and staging location.
    gpu_uuid
        Device authorized by the physical grant.
    """

    def __init__(
        self, token: str, profile: ExecutionProfile, work: Path, gpu_uuid: str
    ):
        if (
            not re.fullmatch("[a-f0-9]{32}", token)
            or not work.is_absolute()
            or any(c in str(work) for c in ',\n"')
        ):
            raise ValueError("Unsupported host staging directory or target identity")
        self.name = f"heming-job-{token}"
        self.profile = profile.to_dict()
        if self.profile.get("method") == "process":
            raise ValueError("Process profile cannot be launched by Docker")
        self.work = work
        self.gpu_uuid = gpu_uuid
        self.labels = {
            "heming.workload": token,
            "heming.profile": profile.digest,
            "heming.gpu": gpu_uuid,
        }
        self.mounts = {
            "/inputs": (str(work / "inputs"), False),
            "/outputs": (str(work / "outputs"), True),
        }
        self.env = {
            **self.profile["environment"],
            "NVIDIA_VISIBLE_DEVICES": self.gpu_uuid,
            "CUDA_VISIBLE_DEVICES": self.gpu_uuid,
            "NVIDIA_DRIVER_CAPABILITIES": "compute,utility",
        }
        if self.profile.get("method") == "nvidia-strict":
            runtime = self.profile["runtime"]
            self.mounts["/source"] = runtime["source_root"], False
            for key in ("prefix", "scorer_prefix"):
                if key in runtime:
                    self.mounts[runtime[key]] = runtime[key], False
            self.env.update(
                HEMING_SOURCE="/source",
                HEMING_INPUTS="/inputs",
                HEMING_OUTPUTS="/outputs",
                PATH=runtime["prefix"] + "/bin:/usr/bin:/bin",
                HOME="/tmp",
                PYTHONDONTWRITEBYTECODE="1",
                PYTHONNOUSERSITE="1",
            )

    def command(self) -> list[str]:
        """Construct a closed set of Docker options from the verified profile."""
        p = self.profile
        args = [
            "create",
            "--name",
            self.name,
            "--pull=never",
            *_gpu_args(self.gpu_uuid),
            "--network=none",
            "--init",
            "--restart=no",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--no-healthcheck",
            "--user",
            f"{p['uid']}:{p['uid']}",
            "--memory",
            f"{p['memory_mib']}m",
            "--memory-swap",
            f"{p['memory_mib']}m",
            "--cpus",
            str(p["cpus"]),
            "--pids-limit",
            str(p["pids_limit"]),
            "--shm-size=4g",
            "--tmpfs",
            "/tmp:rw,exec,nosuid,nodev,size=1g,mode=1777",
            "--workdir=/tmp",
            "--log-opt",
            "max-size=16m",
            "--log-opt",
            "max-file=1",
        ]
        for destination, (source, writable) in self.mounts.items():
            mode = "" if writable else ",readonly"
            args.extend(("--mount", f"type=bind,src={source},dst={destination}{mode}"))
        for key, value in self.labels.items():
            args.extend(("--label", f"{key}={value}"))
        for capability in p["capabilities"]:
            args.append(f"--cap-add={capability}")
        for key, value in self.env.items():
            args.extend(("--env", f"{key}={value}"))
        return [*args, "--entrypoint", p["entrypoint"], p["image"], *p["args"]]

    def create(self) -> str:
        """Create the target stopped. Never execute a command supplied by the run."""
        container_id = _docker(*self.command(), timeout=10)
        if not CONTAINER_ID.fullmatch(container_id):
            raise ValueError("Docker creation identity unverified")
        return container_id

    def _check_strict(self, row: dict[str, Any]) -> None:
        p = self.profile
        config, host = row["Config"], row["HostConfig"]
        image = p["image"]
        if "@" in image:
            image = _docker("image", "inspect", "--format={{.Id}}", image)
        env = config["Env"]
        if (
            not re.fullmatch("sha256:[a-f0-9]{64}", image)
            or row["Image"] != image
            or len(row["Mounts"]) != len(self.mounts)
            or any(m["Type"] != "bind" for m in row["Mounts"])
            or any(
                [s for s in env if s.startswith(k + "=")] != [f"{k}={v}"]
                for k, v in self.env.items()
            )
            or config["WorkingDir"] != "/tmp"
            or host["Memory"] != p["memory_mib"] * 1024**2
            or host["MemorySwap"] != host["Memory"]
            or host["NanoCpus"] != p["cpus"] * 10**9
            or host["PidsLimit"] != p["pids_limit"]
            or host["ShmSize"] != 4 * 1024**3
            or host["Tmpfs"] != {"/tmp": "rw,exec,nosuid,nodev,size=1g,mode=1777"}
            or not host["Init"]
            or host["SecurityOpt"]
            not in (["no-new-privileges"], ["no-new-privileges:true"])
        ):
            raise ValueError("Unverified strict workload")

    def inspect(
        self, container_id: str | None, started_at: str | None = None
    ) -> dict[str, Any] | None:
        """Verify the full ID, nonce, fixed launch policy and runtime generation."""
        if container_id is not None and not CONTAINER_ID.fullmatch(container_id):
            raise ValueError("Invalid target identifier")
        try:
            row = json.loads(
                _docker("container", "inspect", container_id or self.name)
            )[0]
        except subprocess.CalledProcessError as exc:
            if (
                "no such container" in exc.stderr.lower()
                or "no such object" in exc.stderr.lower()
            ):
                return None
            raise
        config = row["Config"]
        host = row["HostConfig"]
        state = row["State"]
        p = self.profile
        mounts = {m["Destination"]: (m["Source"], m["RW"]) for m in row["Mounts"]}
        labels = config["Labels"] or {}
        # Docker can report --cap-add=SYS_ADMIN as CAP_SYS_ADMIN. Match the
        # entire authorized list in either spelling, including the empty case.
        expected_caps = p["capabilities"]
        reported_caps = [] if host["CapAdd"] is None else host["CapAdd"]
        if (
            not CONTAINER_ID.fullmatch(row["Id"])
            or (container_id is not None and row["Id"] != container_id)
            or row["Name"] != "/" + self.name
            or any(labels.get(k) != v for k, v in self.labels.items())
            or config["Image"] != p["image"]
            or config["Entrypoint"] != [p["entrypoint"]]
            or (config["Cmd"] or []) != p["args"]
            or config["User"] != f"{p['uid']}:{p['uid']}"
            or not _gpu_binding(host, self.gpu_uuid)
            or f"NVIDIA_VISIBLE_DEVICES={self.gpu_uuid}" not in config["Env"]
            or host["Privileged"]
            or host["PidMode"] not in ("", "private")
            or host["NetworkMode"] != "none"
            or not host["ReadonlyRootfs"]
            or reported_caps not in (expected_caps, [f"CAP_{c}" for c in expected_caps])
            or "ALL" not in host["CapDrop"]
            or host["RestartPolicy"]["Name"] not in ("", "no")
            or mounts != self.mounts
            or (started_at is not None and state["StartedAt"] != started_at)
        ):
            raise ValueError("Unverified temporary target")
        if p.get("method") == "nvidia-strict":
            self._check_strict(row)
        return {
            "id": row["Id"],
            "status": state["Status"],
            "started_at": state["StartedAt"],
            "returncode": state["ExitCode"],
        }

    def start(self, container_id: str, timeout: float) -> None:
        """Release only the previously inspected, stopped target."""
        deadline = time.monotonic() + timeout
        state = self.inspect(container_id)
        if state is None or state["status"] != "created":
            raise ValueError("Workload already started or absent")
        verify_runtime(self.profile)
        # Parallel NVIDIA runtime initialization can exceed five seconds.
        # A lost start reply is ambiguous, so keep this a single attempt.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Phase budget exhausted during inspection")
        _docker("start", container_id, timeout=min(remaining, 15.0))

    def remove(self, container_id: str, started_at: str | None, *, force: bool) -> None:
        """Remove only the recorded target generation and verify disappearance."""
        state = self.inspect(container_id, started_at)
        if state is not None:
            if state["status"] not in ("exited", "created"):
                if not force:
                    raise ValueError("Workload still active")
                # A workload may exit between inspection and kill. Only the
                # same generation's verified exit authorizes logs and removal.
                with contextlib.suppress(subprocess.CalledProcessError):
                    _docker("kill", container_id)
                state = self.inspect(container_id, state["started_at"])
                if state is None or state["status"] != "exited":
                    raise ValueError("Failed to confirm termination")
            with (self.work / "docker.log").open("ab") as log:
                subprocess.run(
                    [
                        "docker",
                        "--host",
                        "unix:///var/run/docker.sock",
                        "logs",
                        container_id,
                    ],
                    timeout=3,
                    stdout=log,
                    stderr=log,
                    check=False,
                )
            _docker("rm", container_id)
        if self.inspect(container_id, started_at) is not None:
            raise ValueError("Unverified target removal")

    @staticmethod
    def owner_ticks(container_id: str, pid: int) -> int | None:
        """Read the stable birth time of a process in the exact Docker cgroup.

        An absent process raises a lookup error. Unreadable or foreign
        membership never supplies identity evidence.
        """
        if not CONTAINER_ID.fullmatch(container_id):
            return None
        try:
            ticks = process_state(pid)[0]
            cgroup = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
            if ticks == process_state(pid)[0] and any(
                line.startswith("0::")
                and any(
                    part in (container_id, f"docker-{container_id}.scope")
                    for part in line.split("/")
                )
                for line in cgroup
            ):
                return ticks
        except (FileNotFoundError, ProcessLookupError):
            raise
        except (OSError, ValueError, IndexError):
            # Unknown GPU membership cannot certify an official measurement.
            return None
        return None


class ClockRejected(OSError):
    """The selected GPU rejected an authorized clock operation."""


class DeviceUnavailable(RuntimeError):
    """A UUID-scoped host driver command positively identified an inaccessible GPU."""


def _check_access(code: int) -> None:
    # nvidia-smi reports a GPU that has become inaccessible with exit 15.
    # Never interpret a candidate exit, Docker CLI failure or signal this way.
    if code == 15:
        raise DeviceUnavailable("Selected GPU became inaccessible")


def _check_clock_exit(code: int) -> None:
    # Only an exit from nvidia-smi itself can attest to a rejected command.
    # Lost transport, permissions, an invalid invocation and missing host
    # dependencies are operational failures shared by the whole installation.
    _check_access(code)
    if code in (3, 6, 10):
        raise ClockRejected("Device rejected the clock command")
    if code:
        raise OSError("Unconfirmed clock operation")


class Hardware:
    """Control clocks on the authorized device using a fixed host command.

    Parameters
    ----------
    deadline
        Optional absolute monotonic deadline for an independent health probe.
        Use a separate instance for restoration after a probe's budget expires.
    """

    def __init__(self, *, deadline: float | None = None) -> None:
        self._deadline = deadline

    def _timeout(self, maximum: float) -> float:
        if self._deadline is None:
            return maximum
        budget = self._deadline - time.monotonic()
        if budget <= 0:
            raise TimeoutError("GPU probe deadline exceeded")
        return min(maximum, budget)

    def sample(self, gpu_uuid: str) -> GpuSnapshot:
        """Take fresh host telemetry including host-private process evidence."""
        from ..telemetry import _default_runner, snapshot_gpu

        def query(
            argv: Sequence[str], *, timeout: float
        ) -> subprocess.CompletedProcess[str]:
            result = _default_runner(argv, timeout=self._timeout(timeout))
            _check_access(result.returncode)
            return result

        # Parallel CUDA startup can stall the driver. Give each synchronous
        # query the same bound as a Docker inspection. Never skip or replay a
        # sample. The guard still checks the original absolute phase deadline.
        return snapshot_gpu(gpu_uuid, timeout_s=3, runner=query)

    def _clock(self, gpu_uuid: str, clocks: dict[str, Any], *options: str) -> None:
        args = ["--id", gpu_uuid, *options]
        if "helper_image" not in clocks:
            try:
                subprocess.run(
                    ["nvidia-smi", *args],
                    timeout=self._timeout(3),
                    check=True,
                    capture_output=True,
                )
            except subprocess.CalledProcessError as error:
                _check_clock_exit(error.returncode)
            return
        # The privileged helper receives no input files, user program or
        # service environment. Every invocation uses a fresh, labeled target.
        image = clocks["helper_image"]
        token = uuid.uuid4().hex
        target = _docker(
            "create",
            "--pull=never",
            *_gpu_args(gpu_uuid),
            "--network=none",
            "--init",
            "--read-only",
            "--no-healthcheck",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--cap-add=SYS_ADMIN",
            "--user=0",
            "--label",
            f"heming.clock={token}",
            "--env",
            f"NVIDIA_VISIBLE_DEVICES={gpu_uuid}",
            "--env",
            "NVIDIA_DRIVER_CAPABILITIES=compute,utility",
            "--entrypoint=/usr/bin/nvidia-smi",
            image,
            *args,
            timeout=self._timeout(10),
        )
        if not CONTAINER_ID.fullmatch(target):
            raise ValueError("Invalid clock target")

        def state(*, cleanup: bool = False) -> dict[str, Any]:
            timeout = 3 if cleanup else self._timeout(3)
            info = json.loads(_docker("container", "inspect", target, timeout=timeout))[
                0
            ]
            config = info["Config"]
            if (
                info["Id"] != target
                or config["Image"] != image
                or config["Labels"].get("heming.clock") != token
                or config["Entrypoint"] != ["/usr/bin/nvidia-smi"]
                or config["Cmd"] != args
                or config["User"] != "0"
                or f"NVIDIA_VISIBLE_DEVICES={gpu_uuid}" not in config["Env"]
                or info["HostConfig"]["NetworkMode"] != "none"
                or not _gpu_binding(info["HostConfig"], gpu_uuid)
                or info["HostConfig"]["Privileged"]
            ):
                raise ValueError("Clock target changed")
            return dict(info["State"])

        try:
            if state()["Status"] != "created":
                raise ValueError("Unverified clock target")
            try:
                _docker("start", "--attach", target, timeout=self._timeout(10))
            except subprocess.CalledProcessError:
                # Docker can propagate the command's exit. Only trust it
                # after re-inspecting this specific helper and its exit.
                result = state()
                if result["Status"] == "exited":
                    _check_clock_exit(result["ExitCode"])
                raise
            result = state()
            if result["Status"] != "exited":
                raise OSError("Unconfirmed clock operation")
            _check_clock_exit(result["ExitCode"])
        finally:
            # Expiration never authorizes abandoning a verified helper.
            if state(cleanup=True)["Status"] == "running":
                _docker("kill", target)
            _docker("rm", target)

    def lock(self, gpu_uuid: str, clocks: dict[str, Any]) -> None:
        """Apply the authorized SM and optional DRAM frequencies."""
        for field, option in (
            ("sm_mhz", "--lock-gpu-clocks"),
            ("dram_mhz", "--lock-memory-clocks"),
        ):
            if field == "dram_mhz" and not clocks["lock_dram"]:
                continue
            mhz = clocks[field]
            self._clock(gpu_uuid, clocks, option, f"{mhz},{mhz}")

    def reset(self, gpu_uuid: str, clocks: dict[str, Any]) -> bool:
        """Attempt both restorations and retain uncertainty on partial failure."""
        ok = True
        unverified = False
        inaccessible = False
        for option in ("--reset-gpu-clocks", "--reset-memory-clocks"):
            if option == "--reset-memory-clocks" and not clocks["lock_dram"]:
                continue
            try:
                self._clock(gpu_uuid, clocks, option)
            except DeviceUnavailable:
                inaccessible = True
            except ClockRejected:
                ok = False
            except (
                subprocess.SubprocessError,
                OSError,
                ValueError,
                KeyError,
                IndexError,
            ):
                unverified = True
        if inaccessible:
            raise DeviceUnavailable("Cannot restore an inaccessible GPU")
        if unverified:
            raise OSError("Unable to verify clock restoration")
        return ok and self.sample(gpu_uuid).uuid == gpu_uuid
