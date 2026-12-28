"""Start and verify the known single-UUID CUDA maintenance container."""

from __future__ import annotations

import json
import math
import re
import subprocess
import time
from dataclasses import dataclass
from typing import Any

from .gpu_telemetry import NvidiaTelemetry, ObservationUnavailable
from .lease_journal import check_gpu_uuid
from .ledger import NS, boot_ns

_ID = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class HelperResult:
    """Bounded maintenance result and verified runtime disposition."""

    outcome: str
    exited: bool
    exit_code: int | None


class CudaHelper:
    """Drive one immutable Docker maintenance container for an attempt.

    Parameters
    ----------
    token
        Durable, unique attempt identity persisted before container creation.
    host, gpu_uuid, image
        Trusted deployment identity, one physical device, and pinned helper image.
    """

    def __init__(
        self,
        token: str,
        host: str,
        gpu_uuid: str,
        image: str,
        docker_socket: str | None = None,
    ) -> None:
        self.name = f"heming-watchdog-{token}"
        self.gpu_uuid = check_gpu_uuid(gpu_uuid)
        self.image = image
        self.docker_socket = docker_socket
        self.labels = {
            "heming.watchdog.maintenance": token,
            "heming.watchdog.host": host,
            "heming.watchdog.gpu": gpu_uuid,
        }

    def _docker(self, *args: str, timeout: float = 3) -> str:
        socket_args = (
            ["--host", f"unix://{self.docker_socket}"] if self.docker_socket else []
        )
        return subprocess.check_output(
            ["docker", *socket_args, *args],
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        ).strip()

    def _inspect(self, target: str) -> dict[str, Any] | None:
        try:
            row = json.loads(self._docker("container", "inspect", target))[0]
        except subprocess.CalledProcessError as error:
            stderr = error.stderr.lower()
            if "no such container" in stderr or "no such object" in stderr:
                return None
            raise
        labels = row["Config"]["Labels"]
        if (
            not _ID.fullmatch(row["Id"])
            or (target != self.name and row["Id"] != target)
            or not all(labels.get(key) == value for key, value in self.labels.items())
            or row["Config"]["Image"] != self.image
        ):
            raise ObservationUnavailable("Maintenance container identity mismatch")
        return row

    def prepare(self, timeout_s: float) -> str:
        """Create and verify the target without starting any CUDA process."""
        labels = [f"--label={key}={value}" for key, value in self.labels.items()]
        target = self._docker(
            "create",
            f"--name={self.name}",
            *labels,
            "--pull=never",
            "--runtime=nvidia",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65534:65534",
            "--entrypoint=/usr/local/bin/heming-watchdog-cuda-check",
            f"--env=NVIDIA_VISIBLE_DEVICES={self.gpu_uuid}",
            f"--env=CUDA_VISIBLE_DEVICES={self.gpu_uuid}",
            "--env=NVIDIA_DRIVER_CAPABILITIES=compute",
            self.image,
            self.gpu_uuid,
            str(min(3600, max(1, math.ceil(timeout_s)))),
        )
        if not _ID.fullmatch(target) or self._inspect(target) is None:
            raise ObservationUnavailable("Could not verify created CUDA helper")
        return target

    def run(
        self, target: str, telemetry: NvidiaTelemetry, deadline_ns: int
    ) -> HelperResult:
        """Start the recorded target, monitor foreign work and verify exit."""
        row = self._inspect(target)
        if row is None or row["State"]["Status"] != "created":
            return HelperResult("helper_identity_unverified", False, None)
        try:
            remaining = (deadline_ns - boot_ns()) / NS
            if remaining <= 0:
                return self.stop(target, "helper_timeout")
            self._docker("start", target, timeout=min(8, remaining))
            while boot_ns() < deadline_ns:
                row = self._inspect(target)
                if row is None:
                    return HelperResult("helper_identity_lost", False, None)
                state = row["State"]
                if state["Status"] == "exited":
                    return self._outcome(target, int(state["ExitCode"]))
                sample = telemetry.sample(self.gpu_uuid)
                occupants = sample.occupants
                if occupants is None:
                    return self.stop(target, "helper_visibility_lost")
                if occupants - {int(state["Pid"])}:
                    return self.stop(target, "foreign_work_during_helper")
                time.sleep(0.1)
            return self.stop(target, "helper_timeout")
        except (
            OSError,
            ValueError,
            subprocess.SubprocessError,
            ObservationUnavailable,
        ):
            return self.stop(target, "helper_probe_failed")

    def _outcome(self, target: str, exit_code: int) -> HelperResult:
        if exit_code == 124:
            return HelperResult("helper_timeout", True, exit_code)
        if exit_code != 0:
            return HelperResult("helper_failed", True, exit_code)
        output = self._docker("logs", "--tail=5", target)
        expected = f"heming-watchdog-cuda-check {self.gpu_uuid} 42 reset"
        outcome = (
            "calculation_verified"
            if expected in output.splitlines()
            else "calculation_unverified"
        )
        return HelperResult(outcome, True, exit_code)

    def stop(self, target: str | None, reason: str) -> HelperResult:
        """Reconcile and stop only the correctly labeled original helper."""
        try:
            row = self._inspect(target or self.name)
            if row is None:
                return HelperResult(reason, target is None, None)
            target = row["Id"]
            state = row["State"]
            if state["Status"] == "created":
                return HelperResult(reason, True, None)
            if state["Status"] != "exited":
                self._docker("kill", target)
                row = self._inspect(target)
                if row is None or row["State"]["Status"] != "exited":
                    return HelperResult(reason, False, None)
                state = row["State"]
            return HelperResult(reason, True, int(state["ExitCode"]))
        except (
            OSError,
            ValueError,
            subprocess.SubprocessError,
            ObservationUnavailable,
        ):
            return HelperResult(reason, False, None)

    def recover(self, target: str | None) -> HelperResult:
        """Recover an observed prior exit, or stop a still-owned helper."""
        try:
            row = self._inspect(target or self.name)
            if row is not None and row["State"]["Status"] == "exited":
                return self._outcome(row["Id"], row["State"]["ExitCode"])
        except (
            OSError,
            ValueError,
            subprocess.SubprocessError,
            ObservationUnavailable,
        ):
            return HelperResult("helper_reconciliation_unavailable", False, None)
        return self.stop(target, "interrupted_dispatch")

    def remove(self, target: str) -> None:
        """Remove a verified non-running container after its receipt is durable."""
        row = self._inspect(target)
        if row is not None and row["State"]["Status"] in {"exited", "created"}:
            self._docker("rm", target)


def helper_deadline(timeout_s: float) -> int:
    """Calculate the timer cutoff on the same clock used by the lease journal."""
    return boot_ns() + int(timeout_s * NS)
