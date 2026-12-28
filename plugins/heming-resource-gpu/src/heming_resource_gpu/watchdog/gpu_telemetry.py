"""Read-only NVIDIA observations from the watchdog's host namespaces."""

from __future__ import annotations

import ctypes as ct
import json
import math
import os
import re
import stat
import subprocess
import time
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path

from .lease_journal import check_gpu_uuid
from .ledger import boot_ns

_INIT_PID_NS = 0xEFFFFFFC
_NVML_INSUFFICIENT_SIZE = 7
_XID = re.compile(
    r"\bNVRM: Xid \((?:PCI:)?([\da-f]+:[\da-f]{2}:[\da-f]{2}(?:\.[0-7])?)\): (\d+)",
    re.IGNORECASE,
)


class ObservationUnavailable(RuntimeError):
    """The host could not establish the evidence required for a device decision."""


@dataclass(frozen=True)
class GpuSample:
    """Snapshot of host-visible activity for one physical GPU.

    Attributes
    ----------
    observed_boot_ns
        Elapsed host time when the snapshot completed.
    graphics_pct, sm_pct
        Independent GPM counter rates, absent when unavailable or invalid.
    processes, clients
        Driver compute/graphics clients and physical device-node holders.
        An absent value means incomplete visibility.
    recovery_action
        Physical recovery advice from the driver when explicitly requested.
    """

    gpu_uuid: str
    pci: str
    observed_boot_ns: int
    utilization: int
    used_mib: int
    graphics_pct: float | None
    sm_pct: float | None
    processes: tuple[int, ...] | None
    clients: tuple[int, ...] | None
    recovery_action: str | None = None

    @property
    def occupants(self) -> frozenset[int] | None:
        """Return known device occupants, or None on incomplete visibility."""
        if self.processes is None or self.clients is None:
            return None
        return frozenset(self.processes) | frozenset(self.clients)


@dataclass(frozen=True)
class DriverFault:
    """Boot-relative Xid evidence tied to a PCI address and physical UUID."""

    boot_id: str
    gpu_uuid: str
    pci: str
    boot_ns: int
    xid: int


def _pci(value: str) -> str:
    domain, bus, slot = value.lower().split(":")
    return f"{int(domain, 16):04x}:{bus}:{slot.partition('.')[0]}"


class _Process(ct.Structure):
    _fields_ = [
        ("pid", ct.c_uint),
        ("used_memory", ct.c_ulonglong),
        ("gpu_instance", ct.c_uint),
        ("compute_instance", ct.c_uint),
    ]


class _Metric(ct.Structure):
    _fields_ = [
        ("metric_id", ct.c_uint),
        ("status", ct.c_int),
        ("value", ct.c_double),
        ("short_name", ct.c_char_p),
        ("long_name", ct.c_char_p),
        ("unit", ct.c_char_p),
    ]


class _Metrics(ct.Structure):
    # NVML writes only the leading metrics requested by num_metrics. The
    # reserved capacity accommodates different v1 header array bounds.
    _fields_ = [
        ("version", ct.c_uint),
        ("num_metrics", ct.c_uint),
        ("start", ct.c_void_p),
        ("end", ct.c_void_p),
        ("metrics", _Metric * 1024),
    ]


class _Nvml:
    def __init__(self, gpu_uuid: str) -> None:
        self.lib = ct.CDLL("libnvidia-ml.so.1")
        self._check(self.lib.nvmlInit_v2())
        self.device = ct.c_void_p()
        try:
            self._check(
                self.lib.nvmlDeviceGetHandleByUUID(
                    gpu_uuid.encode(), ct.byref(self.device)
                )
            )
        except BaseException:
            self.lib.nvmlShutdown()
            raise

    @staticmethod
    def _check(result: int) -> None:
        if result:
            raise ObservationUnavailable(f"NVML returned status {result}")

    def minor(self) -> int:
        value = ct.c_uint()
        self._check(self.lib.nvmlDeviceGetMinorNumber(self.device, ct.byref(value)))
        return value.value

    def processes(self) -> tuple[int, ...]:
        pids: set[int] = set()
        for kind in ("Compute", "Graphics"):
            probe = getattr(self.lib, f"nvmlDeviceGet{kind}RunningProcesses_v3")
            count = ct.c_uint()
            status = probe(self.device, ct.byref(count), None)
            if status == 0 and count.value == 0:
                continue
            if status != _NVML_INSUFFICIENT_SIZE or count.value > 65_536:
                raise ObservationUnavailable("Incomplete NVML process inventory")
            count.value += 16
            entries = (_Process * count.value)()
            self._check(probe(self.device, ct.byref(count), entries))
            pids.update(int(entries[i].pid) for i in range(count.value))
        if any(pid <= 0 or not Path(f"/proc/{pid}").exists() for pid in pids):
            raise ObservationUnavailable(
                "NVML PID cannot be verified in host namespace"
            )
        return tuple(sorted(pids))

    def activity(self) -> tuple[float | None, float | None]:
        buffers = [ct.c_void_p(), ct.c_void_p()]
        try:
            for index, buffer in enumerate(buffers):
                self._check(self.lib.nvmlGpmSampleAlloc(ct.byref(buffer)))
                self._check(self.lib.nvmlGpmSampleGet(self.device, buffer))
                if index == 0:
                    time.sleep(0.2)
            values = _Metrics(
                version=1, num_metrics=2, start=buffers[0], end=buffers[1]
            )
            values.metrics[0].metric_id = 1  # NVML_GPM_METRIC_GRAPHICS_UTIL
            values.metrics[1].metric_id = 2  # NVML_GPM_METRIC_SM_UTIL
            for index in range(2):
                values.metrics[index].status = -1
                values.metrics[index].value = math.nan
            self._check(self.lib.nvmlGpmMetricsGet(ct.byref(values)))
            graphics, sm = values.metrics[0], values.metrics[1]
            return _metric_value(graphics), _metric_value(sm)
        except (AttributeError, ObservationUnavailable):
            return None, None
        finally:
            for buffer in buffers:
                if buffer.value:
                    self.lib.nvmlGpmSampleFree(buffer)


def _metric_value(metric: _Metric) -> float | None:
    if metric.status == 0 and math.isfinite(metric.value) and 0 <= metric.value <= 100:
        return float(metric.value)
    return None


def _management_client(process: Path, allowed: Collection[str]) -> bool:
    """Recognize a management process by the inode of its installed executable."""
    try:
        executable = process / "exe"
        path = os.readlink(executable)
        if path not in allowed:
            return False
        binary = executable.stat()
        installed = Path(path).stat()
        return (
            binary.st_uid == 0
            and stat.S_ISREG(binary.st_mode)
            and binary.st_mode & 0o022 == 0
            and os.path.samestat(binary, installed)
        )
    except FileNotFoundError:
        return False


def _device_clients(minor: int, management_clients: Collection[str]) -> tuple[int, ...]:
    if Path("/proc/self/ns/pid").stat().st_ino != _INIT_PID_NS:
        raise ObservationUnavailable("Watchdog is outside the host PID namespace")
    gpu_node = Path(f"/dev/nvidia{minor}").stat()
    if not stat.S_ISCHR(gpu_node.st_mode) or os.minor(gpu_node.st_rdev) != minor:
        raise ObservationUnavailable("Physical NVIDIA character device unavailable")
    global_devices = set()
    for path in ("/dev/nvidia-uvm", "/dev/nvidia-uvm-tools", "/dev/nvidia-modeset"):
        try:
            node = Path(path).stat()
        except FileNotFoundError:
            continue
        if stat.S_ISCHR(node.st_mode):
            global_devices.add(node.st_rdev)

    pids: list[int] = []
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal() or int(process.name) == os.getpid():
            continue
        try:
            devices: set[int] = set()
            for fd in (process / "fd").iterdir():
                try:
                    opened = fd.stat()
                except FileNotFoundError:
                    continue
                if stat.S_ISCHR(opened.st_mode):
                    devices.add(opened.st_rdev)
            physical = any(
                os.major(device) == os.major(gpu_node.st_rdev)
                and os.minor(device) < 254
                for device in devices
            )
            matches = gpu_node.st_rdev in devices
            unattributed = not physical and bool(devices & global_devices)
            if (matches or unattributed) and not _management_client(
                process, management_clients
            ):
                pids.append(int(process.name))
        except FileNotFoundError:
            continue  # Process ended during observation.
    return tuple(sorted(pids))


class NvidiaTelemetry:
    """Collect read-only telemetry in a timeout-bounded maintenance worker.

    Parameters
    ----------
    management_clients
        Host executable paths explicitly verified to be management clients.
    """

    def __init__(self, management_clients: Collection[str] = ()) -> None:
        self.management_clients = frozenset(management_clients)

    def sample(self, gpu_uuid: str) -> GpuSample:
        """Observe one physical GPU using NVML, the driver and host /proc."""
        return self._sample(gpu_uuid, driver_action=False)

    def refresh_sample(
        self, gpu_uuid: str, *, timeout_s: float | None = None
    ) -> GpuSample:
        """Check recovery advice before the low-risk context refresh."""
        return self._sample(gpu_uuid, driver_action=True, timeout_s=timeout_s)

    def running(self, gpu_uuid: str) -> tuple[int, ...]:
        """Read compute and graphics PIDs during a short maintenance action."""
        if Path("/proc/self/ns/pid").stat().st_ino != _INIT_PID_NS:
            raise ObservationUnavailable("Host process visibility unavailable")
        nvml = _Nvml(check_gpu_uuid(gpu_uuid))
        try:
            return nvml.processes()
        finally:
            nvml.lib.nvmlShutdown()

    def inactive(self, gpu_uuid: str) -> bool:
        """Supplement an ordinary zero-utilization sample with read-only counters.

        Parameters
        ----------
        gpu_uuid
            Physical identity from the scheduler's current observation.
        """
        try:
            if Path("/proc/self/ns/pid").stat().st_ino != _INIT_PID_NS:
                return False
            nvml = _Nvml(check_gpu_uuid(gpu_uuid))
            try:
                return nvml.activity() == (0, 0) and not nvml.processes()
            finally:
                nvml.lib.nvmlShutdown()
        except (OSError, AttributeError, ValueError, ObservationUnavailable):
            return False

    def _sample(
        self, gpu_uuid: str, *, driver_action: bool, timeout_s: float | None = None
    ) -> GpuSample:
        deadline = time.monotonic() + timeout_s if timeout_s is not None else None
        fields = "uuid,pci.bus_id,utilization.gpu,memory.used"
        if driver_action:
            fields += ",gpu_recovery_action"
        row = subprocess.check_output(
            [
                "nvidia-smi",
                "--id",
                check_gpu_uuid(gpu_uuid),
                "--query-gpu=" + fields,
                "--format=csv,noheader,nounits",
            ],
            text=True,
            timeout=3 if timeout_s is None else min(timeout_s, 3),
        ).strip()
        found_uuid, pci, utilization, used, *extra = (v.strip() for v in row.split(","))
        if len(extra) != int(driver_action):
            raise ObservationUnavailable("Unexpected driver telemetry")
        if found_uuid != gpu_uuid:
            raise ObservationUnavailable("Driver returned a different physical UUID")
        if deadline is not None and deadline - time.monotonic() < 0.2:
            raise ObservationUnavailable("Insufficient time for independent counters")
        graphics = sm = None
        processes = clients = None
        nvml = None
        try:
            nvml = _Nvml(gpu_uuid)
            graphics, sm = nvml.activity()
            if Path("/proc/self/ns/pid").stat().st_ino != _INIT_PID_NS:
                raise ObservationUnavailable("Host process visibility unavailable")
            processes = nvml.processes()
            if deadline is None:
                clients = _device_clients(nvml.minor(), self.management_clients)
        except (OSError, AttributeError, ObservationUnavailable):
            pass
        finally:
            if nvml is not None:
                nvml.lib.nvmlShutdown()
        return GpuSample(
            gpu_uuid,
            _pci(pci),
            boot_ns(),
            int(utilization),
            int(used),
            graphics,
            sm,
            processes,
            clients,
            extra[0] if extra else None,
        )

    def faults(
        self, gpu_uuid: str, pci: str, boot_id: str, start_ns: int, end_ns: int
    ) -> tuple[DriverFault, ...]:
        """Return current-boot Xids inside the recorded grant and exit window."""
        # The journal exposes CLOCK_MONOTONIC. After a suspend boundary we
        # cannot place old records in the CLOCK_BOOTTIME lease unambiguously.
        offset = boot_ns() - time.monotonic_ns()
        if abs(offset) > 50_000_000:
            raise ObservationUnavailable(
                "Suspended boot cannot attribute historic Xids"
            )
        journal = subprocess.run(
            [
                "journalctl",
                "-k",
                "-b",
                boot_id,
                "--quiet",
                "--no-pager",
                "--grep",
                "NVRM: Xid",
                "--output=json",
            ],
            text=True,
            timeout=5,
            capture_output=True,
            check=False,
        )
        if journal.returncode and (journal.stderr or journal.returncode != 1):
            raise ObservationUnavailable("Host kernel journal is unavailable")
        return parse_xids(journal.stdout, gpu_uuid, pci, boot_id, start_ns, end_ns)


def parse_xids(
    output: str, gpu_uuid: str, pci: str, boot_id: str, start_ns: int, end_ns: int
) -> tuple[DriverFault, ...]:
    """Parse boot-scoped journal Xids attributed to the supplied UUID/PCI pair."""
    faults = []
    for line in output.splitlines():
        entry = json.loads(line)
        if entry.get("_BOOT_ID", "").replace("-", "") != boot_id.replace("-", ""):
            continue
        match = _XID.search(entry.get("MESSAGE", ""))
        if match is None or _pci(match[1]) != pci:
            continue
        timestamp = (
            int(
                entry.get("_SOURCE_MONOTONIC_TIMESTAMP", entry["__MONOTONIC_TIMESTAMP"])
            )
            * 1000
        )
        if start_ns <= timestamp <= end_ns:
            faults.append(DriverFault(boot_id, gpu_uuid, pci, timestamp, int(match[2])))
    return tuple(faults)
