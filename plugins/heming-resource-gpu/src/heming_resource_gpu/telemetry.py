"""GPU telemetry providers (live ``nvidia-smi``, snapshots, and deterministic fake)."""

from __future__ import annotations

import csv
import math
import re
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from types import EllipsisType
from typing import Protocol, cast

from heming.mgr.config import IdleProfile

from .models import GpuProcess, GpuTelemetry, normalize_uuid

_NA_TOKENS = {"[n/a]", "n/a", "[not supported]", "not supported", ""}
_NOT_AVAILABLE_TOKENS: frozenset[str] = frozenset(
    {"N/A", "[N/A]", "NOT SUPPORTED", "[NOT SUPPORTED]"}
)
_NO_PROCESSES_TOKEN = "No running processes found"
_CLEAN_VRAM_MAX_MIB = 4
DEFAULT_RECOVERY_VRAM_THRESHOLD_MIB = 200
DEFAULT_MAX_IDLE_UTILIZATION_PCT = 0
DEFAULT_MAX_IDLE_MEMORY_USED_MIB = 4
GPU_UUID_RE = re.compile(r"GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
GPU_QUERY_FIELDS: tuple[str, ...] = (
    "uuid",
    "name",
    "driver_version",
    "utilization.gpu",
    "memory.used",
    "clocks.current.graphics",
    "clocks.current.memory",
    "temperature.gpu",
    "power.draw",
)

NowFn = Callable[[], float]


class CommandRunner(Protocol):
    """Callable protocol matching bounded subprocess execution."""

    def __call__(
        self, argv: Sequence[str], *, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        """Execute a command without a shell and return its completed process."""


class TelemetryError(RuntimeError):
    """Raised when GPU telemetry discovery or probing fails."""


class GPUProvider(Protocol):
    """Protocol for discovering physical GPUs and probing live telemetry."""

    def discover_gpus(self) -> list[tuple[int, str]]:
        """Discover all physical GPUs as ``[(index, uuid), ...]`` ordered by index."""

    def probe_all(self, uuids: Sequence[str] | None = None) -> dict[str, GpuTelemetry]:
        """Probe live telemetry for the specified (or all) GPU UUIDs."""


def _default_runner(
    argv: Sequence[str], *, timeout: float
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def normalize_gpu_uuid(gpu_uuid: str) -> str:
    """Validate and canonicalize a full physical NVIDIA GPU UUID.

    Parameters
    ----------
    gpu_uuid
        Physical GPU UUID in ``GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`` form.

    Returns
    -------
    str
        Canonical UUID with uppercase ``GPU-`` prefix and lowercase hex digits.
    """
    if not isinstance(gpu_uuid, str) or not GPU_UUID_RE.fullmatch(gpu_uuid):
        raise ValueError("A full physical GPU UUID is required")
    return f"GPU-{gpu_uuid[4:].lower()}"


def _parse_optional_int(raw: str) -> int | None:
    """Parse an integer telemetry field, tolerating ``[N/A]`` and ``[Not Supported]``."""
    cleaned = raw.strip()
    if cleaned.lower() in _NA_TOKENS:
        return None
    try:
        return int(cleaned)
    except ValueError:
        try:
            return int(float(cleaned))
        except (ValueError, OverflowError):
            return None


def _parse_int_default(raw: str, default: int = 0) -> int:
    """Parse an integer telemetry field, falling back to ``default`` on ``[N/A]``."""
    parsed = _parse_optional_int(raw)
    return default if parsed is None else parsed


def _parse_non_negative_int(raw: str, field_name: str) -> int:
    token = raw.strip()
    if not token.isdecimal():
        raise TelemetryError(
            f"Expected non-negative integer for {field_name}, got {token!r}"
        )
    return int(token)


def _parse_optional_float(
    raw: str, field_name: str, *, allow_negative: bool = False
) -> float | None:
    token = raw.strip()
    if token.upper() in _NOT_AVAILABLE_TOKENS:
        return None
    try:
        value = float(token)
    except ValueError as exc:
        raise TelemetryError(
            f"Expected numeric value or N/A for {field_name}, got {token!r}"
        ) from exc
    if not math.isfinite(value) or (not allow_negative and value < 0):
        raise TelemetryError(f"Out-of-range value for {field_name}: {value!r}")
    return value


@dataclass(frozen=True)
class GpuSnapshot:
    """Timestamped host-driver observation for one physical GPU.

    Attributes
    ----------
    uuid
        Canonical physical NVIDIA GPU UUID.
    name
        GPU product model name reported by the driver.
    driver_version
        NVIDIA host driver version string.
    utilization_gpu_pct
        GPU core utilization percentage (0-100).
    memory_used_mib
        Allocated GPU framebuffer memory in MiB.
    graphics_mhz
        Current SM / graphics clock frequency in MHz.
    memory_mhz
        Current DRAM / memory clock frequency in MHz.
    temperature_c
        Current GPU temperature in degrees Celsius, if reported.
    power_draw_w
        Current GPU power draw in Watts, if reported.
    pids
        Sorted unique active compute PIDs.
    observed_at
        Unix wall-clock timestamp when the snapshot was captured.
    redacted_active
        Compute activity confirmed by the host without passing process IDs.
    """

    uuid: str
    name: str
    driver_version: str
    utilization_gpu_pct: int
    memory_used_mib: int
    graphics_mhz: int
    memory_mhz: int
    temperature_c: float | None
    power_draw_w: float | None
    pids: tuple[int, ...]
    observed_at: float
    redacted_active: bool = False

    def is_idle(
        self,
        *,
        max_utilization_pct: int = DEFAULT_MAX_IDLE_UTILIZATION_PCT,
        max_memory_used_mib: int = DEFAULT_MAX_IDLE_MEMORY_USED_MIB,
    ) -> bool:
        """Return whether this snapshot satisfies idle eligibility thresholds."""
        eligible, _ = check_idle_eligibility(
            self,
            max_utilization_pct=max_utilization_pct,
            max_memory_used_mib=max_memory_used_mib,
        )
        return eligible

    @property
    def idle(self) -> bool:
        """Return whether this observation is eligible under default idle thresholds."""
        return self.is_idle()

    def to_dict(self, *, include_pids: bool = True) -> dict[str, object]:
        """Serialize the snapshot into a JSON-compatible dictionary."""
        payload: dict[str, object] = {
            "uuid": self.uuid,
            "name": self.name,
            "driver_version": self.driver_version,
            "utilization_gpu_pct": self.utilization_gpu_pct,
            "memory_used_mib": self.memory_used_mib,
            "graphics_mhz": self.graphics_mhz,
            "memory_mhz": self.memory_mhz,
            "temperature_c": self.temperature_c,
            "power_draw_w": self.power_draw_w,
            "observed_at": self.observed_at,
        }
        if self.redacted_active:
            payload["active"] = True
        if include_pids:
            payload["pids"] = list(self.pids)
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> GpuSnapshot:
        """Reconstruct a ``GpuSnapshot`` from a serialized dictionary."""
        raw_pids = data.get("pids", ())
        if not isinstance(raw_pids, (list, tuple)):
            raise TelemetryError("Serialized snapshot pids must be a sequence")
        pids: list[int] = []
        for pid in raw_pids:
            if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                raise TelemetryError(f"Invalid serialized PID: {pid!r}")
            pids.append(pid)
        raw_temp = data.get("temperature_c")
        raw_power = data.get("power_draw_w")
        temp = (
            None
            if raw_temp is None
            else float(cast(int | float, raw_temp))
            if isinstance(raw_temp, (int, float)) and not isinstance(raw_temp, bool)
            else None
        )
        if raw_temp is not None and temp is None:
            raise TelemetryError(f"Invalid serialized temperature_c: {raw_temp!r}")
        power = (
            None
            if raw_power is None
            else float(cast(int | float, raw_power))
            if isinstance(raw_power, (int, float)) and not isinstance(raw_power, bool)
            else None
        )
        if raw_power is not None and power is None:
            raise TelemetryError(f"Invalid serialized power_draw_w: {raw_power!r}")

        def _req_str(key: str) -> str:
            val = data.get(key)
            if not isinstance(val, str) or not val:
                raise TelemetryError(f"Invalid serialized {key}: {val!r}")
            return val

        def _req_int(key: str) -> int:
            val = data.get(key)
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise TelemetryError(f"Invalid serialized {key}: {val!r}")
            return val

        raw_ts = data.get("observed_at")
        if isinstance(raw_ts, bool) or not isinstance(raw_ts, (int, float)):
            raise TelemetryError(f"Invalid serialized observed_at: {raw_ts!r}")

        return cls(
            uuid=normalize_gpu_uuid(_req_str("uuid")),
            name=_req_str("name"),
            driver_version=_req_str("driver_version"),
            utilization_gpu_pct=_req_int("utilization_gpu_pct"),
            memory_used_mib=_req_int("memory_used_mib"),
            graphics_mhz=_req_int("graphics_mhz"),
            memory_mhz=_req_int("memory_mhz"),
            temperature_c=temp,
            power_draw_w=power,
            pids=tuple(sorted(set(pids))),
            observed_at=float(raw_ts),
            redacted_active=data.get("active") is True,
        )


def check_idle_eligibility(
    snapshot: GpuSnapshot,
    *,
    max_utilization_pct: int = DEFAULT_MAX_IDLE_UTILIZATION_PCT,
    max_memory_used_mib: int = DEFAULT_MAX_IDLE_MEMORY_USED_MIB,
) -> tuple[bool, tuple[str, ...]]:
    """Evaluate whether a GPU snapshot satisfies idle eligibility rules."""
    if (
        isinstance(max_utilization_pct, bool)
        or not isinstance(max_utilization_pct, int)
        or max_utilization_pct < 0
    ):
        raise ValueError("max_utilization_pct must be a non-negative integer")
    if (
        isinstance(max_memory_used_mib, bool)
        or not isinstance(max_memory_used_mib, int)
        or max_memory_used_mib < 0
    ):
        raise ValueError("max_memory_used_mib must be a non-negative integer")
    reasons: list[str] = []
    if snapshot.pids or snapshot.redacted_active:
        reasons.append("active compute processes present on target GPU")
    if snapshot.utilization_gpu_pct > max_utilization_pct:
        reasons.append(
            f"GPU utilization {snapshot.utilization_gpu_pct}% exceeds idle threshold "
            f"{max_utilization_pct}%"
        )
    if snapshot.memory_used_mib > max_memory_used_mib:
        reasons.append(
            f"GPU memory usage {snapshot.memory_used_mib} MiB exceeds idle threshold "
            f"{max_memory_used_mib} MiB"
        )
    return (len(reasons) == 0, tuple(reasons))


def snapshot_gpu(
    gpu_uuid: str,
    *,
    timeout_s: float = 15.0,
    runner: CommandRunner | None = None,
    now_fn: NowFn | None = None,
) -> GpuSnapshot:
    """Collect a full host ``nvidia-smi`` snapshot for one physical GPU UUID."""
    device = normalize_gpu_uuid(gpu_uuid)
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(timeout_s)
        or timeout_s <= 0
    ):
        raise ValueError("timeout_s must be a finite positive number")
    exec_cmd = runner if runner is not None else _default_runner
    clock_now = now_fn if now_fn is not None else time.time

    prefix = ["nvidia-smi", "--id", device, "--format=csv,noheader,nounits"]
    gpu_cmd = [*prefix, f"--query-gpu={','.join(GPU_QUERY_FIELDS)}"]
    pid_cmd = [*prefix, "--query-compute-apps=pid"]

    try:
        gpu_proc = exec_cmd(gpu_cmd, timeout=timeout_s)
    except (OSError, subprocess.SubprocessError) as exc:
        raise TelemetryError(f"Failed to query GPU telemetry for {device}") from exc
    if gpu_proc.returncode != 0:
        detail = gpu_proc.stderr.strip() or f"exit code {gpu_proc.returncode}"
        raise TelemetryError(f"nvidia-smi GPU query failed for {device}: {detail}")

    gpu_lines = [line.strip() for line in gpu_proc.stdout.splitlines() if line.strip()]
    if len(gpu_lines) != 1:
        raise TelemetryError(
            f"Expected 1 nvidia-smi GPU row for {device}, got {len(gpu_lines)}"
        )
    row = [cell.strip() for cell in next(csv.reader([gpu_lines[0]]))]
    if len(row) != len(GPU_QUERY_FIELDS):
        raise TelemetryError(
            f"Expected {len(GPU_QUERY_FIELDS)} telemetry columns for {device}, "
            f"got {len(row)}"
        )
    try:
        observed_uuid = normalize_gpu_uuid(row[0])
    except ValueError as exc:
        raise TelemetryError(
            f"Invalid GPU UUID returned by nvidia-smi: {row[0]!r}"
        ) from exc
    if observed_uuid != device:
        raise TelemetryError(
            f"nvidia-smi returned UUID {observed_uuid} for requested device {device}"
        )

    name = row[1]
    driver_version = row[2]
    if not name or not driver_version:
        raise TelemetryError(f"Missing GPU name or driver version for {device}")

    utilization_gpu_pct = _parse_non_negative_int(row[3], "utilization.gpu")
    memory_used_mib = _parse_non_negative_int(row[4], "memory.used")
    graphics_mhz = _parse_non_negative_int(row[5], "clocks.current.graphics")
    memory_mhz = _parse_non_negative_int(row[6], "clocks.current.memory")
    temperature_c = _parse_optional_float(
        row[7], "temperature.gpu", allow_negative=True
    )
    power_draw_w = _parse_optional_float(row[8], "power.draw", allow_negative=False)

    try:
        pid_proc = exec_cmd(pid_cmd, timeout=timeout_s)
    except (OSError, subprocess.SubprocessError) as exc:
        raise TelemetryError(f"Failed to query compute PIDs for {device}") from exc
    if pid_proc.returncode != 0:
        detail = pid_proc.stderr.strip() or f"exit code {pid_proc.returncode}"
        raise TelemetryError(
            f"nvidia-smi compute-apps query failed for {device}: {detail}"
        )

    pid_lines = [line.strip() for line in pid_proc.stdout.splitlines() if line.strip()]
    if not pid_lines or pid_lines == [_NO_PROCESSES_TOKEN]:
        parsed_pids: tuple[int, ...] = ()
    else:
        pid_values: set[int] = set()
        for line in pid_lines:
            if not line.isdecimal() or int(line) <= 0:
                raise TelemetryError(
                    f"Unrecognized compute process observation for {device}: {line!r}"
                )
            pid_values.add(int(line))
        parsed_pids = tuple(sorted(pid_values))

    return GpuSnapshot(
        uuid=device,
        name=name,
        driver_version=driver_version,
        utilization_gpu_pct=utilization_gpu_pct,
        memory_used_mib=memory_used_mib,
        graphics_mhz=graphics_mhz,
        memory_mhz=memory_mhz,
        temperature_c=temperature_c,
        power_draw_w=power_draw_w,
        pids=parsed_pids,
        observed_at=clock_now(),
    )


def parse_nvidia_smi_gpu_csv(
    output: str, *, probed_at: float
) -> dict[str, GpuTelemetry]:
    """Parse device index, UUID, utilization, and used/total memory in MiB."""
    result: dict[str, GpuTelemetry] = {}
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = [part.strip() for part in stripped.split(",")]
        if len(parts) < 4:
            continue
        idx = _parse_optional_int(parts[0])
        uuid = parts[1]
        if idx is None or not uuid:
            continue
        utilization = _parse_optional_int(parts[2])
        memory_mib = _parse_int_default(parts[3], default=0)
        total = _parse_optional_int(parts[4]) if len(parts) > 4 else None
        result[uuid] = GpuTelemetry(
            uuid=uuid,
            index=idx,
            utilization_pct=utilization,
            memory_used_mib=memory_mib,
            memory_total_mib=total if total is not None and total > 0 else None,
            memory_verified=_parse_optional_int(parts[3]) is not None
            and memory_mib >= 0,
            processes=(),
            probed_at=probed_at,
        )
    return result


def parse_nvidia_smi_apps_csv(
    output: str, *, unverified: set[str] | None = None
) -> dict[str, list[GpuProcess]]:
    """Parse ``nvidia-smi --query-compute-apps=gpu_uuid,pid,used_gpu_memory,process_name`` CSV."""
    by_uuid: dict[str, list[GpuProcess]] = {}
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith("no running processes"):
            continue
        parts = [part.strip() for part in stripped.split(",")]
        uuid_key = normalize_uuid(parts[0])
        if not uuid_key.startswith("gpu-"):
            raise TelemetryError("Unknown device in compute process listing")
        if len(parts) < 3 or not parts[1].isdecimal() or int(parts[1]) <= 0:
            if unverified is None:
                raise TelemetryError("Incomplete compute process listing")
            unverified.add(uuid_key)
            continue
        pid = int(parts[1])
        mem_mib = _parse_int_default(parts[2], default=0)
        proc_name = parts[3] if len(parts) >= 4 else ""
        by_uuid.setdefault(uuid_key, []).append(
            GpuProcess(pid=pid, memory_mib=mem_mib, process_name=proc_name)
        )
    return by_uuid


def is_telemetry_idle(
    telemetry: GpuTelemetry,
    *,
    profile: IdleProfile,
    clean_vram: bool,
    clean_vram_max_mib: int = _CLEAN_VRAM_MAX_MIB,
    normal_idle_max_mib: int = 100,
    ignore_pids: set[int] | None = None,
    expected_signal_mib: int = 0,
) -> bool:
    """Evaluate whether a GPU telemetry snapshot satisfies idle requirements."""
    ignored = set() if (clean_vram or ignore_pids is None) else ignore_pids
    foreign_procs = [proc for proc in telemetry.processes if proc.pid not in ignored]
    if foreign_procs:
        return False

    if clean_vram:
        if telemetry.memory_used_mib > clean_vram_max_mib:
            return False
        if profile == "strict":
            return telemetry.utilization_pct in (0, None)
        return True

    signal_allowance = max(0, expected_signal_mib)
    if profile == "strict":
        if telemetry.memory_used_mib > clean_vram_max_mib + signal_allowance:
            return False
        return telemetry.utilization_pct in (0, None)

    return telemetry.memory_used_mib <= normal_idle_max_mib + signal_allowance


def fleet_idle(
    sample: GpuTelemetry | None,
    uuid: str,
    index: int,
    since: float,
    *,
    profile: IdleProfile = "strict",
) -> bool:
    """Require a fresh, identified idle sample, defaulting to strict handoff."""
    return (
        sample is not None
        and sample.uuid == uuid
        and sample.index == index
        and since <= sample.probed_at <= time.monotonic()
        and sample.memory_verified
        and sample.memory_used_mib >= 0
        and (profile != "strict" or sample.utilization_pct == 0)
        and is_telemetry_idle(sample, profile=profile, clean_vram=profile == "strict")
    )


@dataclass
class _Scan:
    """Keep a single driver pass and its completion signal together."""

    done: threading.Event = field(default_factory=threading.Event)
    result: dict[str, GpuTelemetry] | None = None
    error: Exception | None = None


class NvidiaSmiProvider:
    """Live GPU telemetry provider shelling out to ``nvidia-smi`` safely.

    Coalesces concurrent ``probe_all()`` calls so bursts of requests do not
    stampede ``nvidia-smi`` subprocesses.
    """

    def __init__(
        self,
        *,
        nvidia_smi_bin: str = "nvidia-smi",
        timeout_s: float = 5.0,
    ) -> None:
        self._bin = nvidia_smi_bin
        self._timeout_s = timeout_s
        self._coalesce_lock = threading.Lock()
        self._inflight: _Scan | None = None

    def _run_smi(self, args: Sequence[str]) -> str:
        try:
            proc = subprocess.run(
                [self._bin, *args],
                capture_output=True,
                text=True,
                timeout=self._timeout_s,
                check=True,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise TelemetryError(
                f"nvidia-smi failed ({' '.join(args)}): {exc}"
            ) from exc
        return proc.stdout

    def discover_gpus(self) -> list[tuple[int, str]]:
        """Discover host GPUs via ``nvidia-smi --query-gpu=index,uuid``."""
        output = self._run_smi(
            ["--query-gpu=index,uuid", "--format=csv,noheader,nounits"]
        )
        gpus: list[tuple[int, str]] = []
        for line in output.splitlines():
            parts = [part.strip() for part in line.split(",")]
            if not line.strip():
                continue
            idx = _parse_optional_int(parts[0])
            if (
                len(parts) != 2
                or idx is None
                or idx < 0
                or not re.fullmatch(
                    r"GPU-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", parts[1]
                )
                or any(idx == other or parts[1] == uuid for other, uuid in gpus)
            ):
                raise TelemetryError("Incomplete or ambiguous GPU inventory")
            gpus.append((idx, parts[1]))
        if not gpus:
            raise TelemetryError("Empty driver inventory")
        gpus.sort(key=lambda item: item[0])
        return gpus

    def probe_device(self, uuid: str, timeout_s: float) -> GpuTelemetry | None:
        """Read a single physical device independently of a shared driver pass."""
        deadline = time.monotonic() + timeout_s

        def read(args: Sequence[str]) -> str:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TelemetryError("Device probe timed out")
            reader = NvidiaSmiProvider(nvidia_smi_bin=self._bin, timeout_s=remaining)
            return reader._run_smi(["--id", uuid, *args])

        return self._scan_devices(read).get(uuid)

    def _probe_uncached(self) -> dict[str, GpuTelemetry]:
        return self._scan_devices(self._run_smi)

    @staticmethod
    def _scan_devices(read: Callable[[Sequence[str]], str]) -> dict[str, GpuTelemetry]:
        probed_at = time.monotonic()
        gpu_csv = read(
            [
                "--query-gpu=index,uuid,utilization.gpu,memory.used,memory.total",
                "--format=csv,noheader,nounits",
            ]
        )
        apps_csv = read(
            [
                "--query-compute-apps=gpu_uuid,pid,used_gpu_memory,process_name",
                "--format=csv,noheader,nounits",
            ]
        )
        base = parse_nvidia_smi_gpu_csv(gpu_csv, probed_at=probed_at)
        if len(base) != sum(bool(line.strip()) for line in gpu_csv.splitlines()) or len(
            {sample.index for sample in base.values()}
        ) != len(base):
            raise TelemetryError("Incomplete or ambiguous GPU observations")
        unverified: set[str] = set()
        apps = parse_nvidia_smi_apps_csv(apps_csv, unverified=unverified)
        combined: dict[str, GpuTelemetry] = {}
        for uuid, info in base.items():
            if normalize_uuid(uuid) in unverified:
                continue
            procs = tuple(apps.get(normalize_uuid(uuid), ()))
            combined[uuid] = replace(info, processes=procs)
        return combined

    def probe_all(self, uuids: Sequence[str] | None = None) -> dict[str, GpuTelemetry]:
        """Probe live telemetry, coalescing concurrent callers into one ``nvidia-smi`` pass."""
        with self._coalesce_lock:
            scan = self._inflight
            leader = scan is None
            if scan is None:
                self._inflight = scan = _Scan()

        if leader:
            try:
                scan.result = self._probe_uncached()
            except Exception as exc:
                scan.error = exc
                raise
            finally:
                with self._coalesce_lock:
                    self._inflight = None
                    scan.done.set()
        elif not scan.done.wait(timeout=self._timeout_s + 2.0):
            raise TelemetryError("Timed out waiting for a shared GPU scan")

        if scan.error is not None:
            raise scan.error
        if scan.result is None:
            raise TelemetryError("GPU scan ended without a result")
        snapshot = scan.result
        if uuids is None:
            return dict(snapshot)
        wanted = {normalize_uuid(u) for u in uuids}
        return {u: data for u, data in snapshot.items() if normalize_uuid(u) in wanted}


class FakeGPUProvider:
    """Thread-safe deterministic GPU telemetry provider for unit and integration tests.

    Attributes
    ----------
    probe_count
        Number of ``probe_all()`` calls executed.
    """

    def __init__(
        self,
        gpu_count: int = 4,
        *,
        uuids: Sequence[str] | None = None,
        memory_total_mib: int | None = 81920,
        on_probe: Callable[[Sequence[str] | None], None] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._on_probe = on_probe
        self.probe_count = 0
        self._signals: dict[str, tuple[int, float, GpuProcess | None]] = {}
        if uuids is not None:
            resolved = [(idx, uuid) for idx, uuid in enumerate(uuids)]
        else:
            resolved = [
                (idx, f"GPU-00000000-0000-0000-0000-{idx:012d}")
                for idx in range(gpu_count)
            ]
        self._order: list[tuple[int, str]] = resolved
        self._missing: set[str] = set()
        self._telemetry: dict[str, GpuTelemetry] = {
            uuid: GpuTelemetry(
                uuid=uuid,
                index=idx,
                utilization_pct=0,
                memory_used_mib=0,
                memory_total_mib=memory_total_mib,
                processes=(),
                probed_at=time.monotonic(),
            )
            for idx, uuid in resolved
        }

    def discover_gpus(self) -> list[tuple[int, str]]:
        """Return configured fake GPUs in index order."""
        with self._lock:
            return [(idx, u) for idx, u in self._order if u not in self._missing]

    def set_present(self, uuid: str, present: bool) -> None:
        """Simulate removal or return without changing the other identities."""
        with self._lock:
            if uuid not in self._telemetry:
                raise ValueError("unknown simulated device")
            if present:
                self._missing.discard(uuid)
            else:
                self._missing.add(uuid)

    def set_device(
        self,
        uuid: str,
        *,
        utilization_pct: int | None = 0,
        memory_used_mib: int = 0,
        memory_total_mib: int | None | EllipsisType = ...,
        processes: Sequence[GpuProcess] = (),
    ) -> None:
        """Set external usage, preserving any independent host reservation."""
        with self._lock:
            current = self._telemetry[uuid]
            self._telemetry[uuid] = GpuTelemetry(
                uuid=current.uuid,
                index=current.index,
                utilization_pct=utilization_pct,
                memory_used_mib=memory_used_mib,
                memory_total_mib=current.memory_total_mib
                if memory_total_mib is ...
                else memory_total_mib,
                processes=tuple(processes),
                probed_at=time.monotonic(),
            )

    def set_signal(
        self,
        uuid: str,
        memory_mib: int,
        utilization_pct: float,
        process: GpuProcess | None,
    ) -> bool:
        """Replace simulated signal effects only when new memory fits."""
        with self._lock:
            current = self._telemetry[uuid]
            total = current.memory_total_mib
            if (
                memory_mib > self._signals.get(uuid, (0, 0, None))[0]
                and total is not None
                and current.memory_used_mib + memory_mib > total
            ):
                return False
            self._signals[uuid] = (memory_mib, utilization_pct, process)
            return True

    def set_probe_hook(
        self, hook: Callable[[Sequence[str] | None], None] | None
    ) -> None:
        """Install or clear a callback invoked outside locks during ``probe_all()``."""
        with self._lock:
            self._on_probe = hook

    def probe_all(self, uuids: Sequence[str] | None = None) -> dict[str, GpuTelemetry]:
        """Return simulated telemetry for requested (or all) fake GPUs."""
        with self._lock:
            hook = self._on_probe
            self.probe_count += 1
        if hook is not None:
            hook(uuids)
        return self.observe_inventory(uuids)

    def observe_inventory(
        self, uuids: Sequence[str] | None = None
    ) -> dict[str, GpuTelemetry]:
        """Read simulated host-wide passive counters without invoking probe hooks."""
        now = time.monotonic()
        with self._lock:
            wanted = None if uuids is None else {normalize_uuid(u) for u in uuids}
            out: dict[str, GpuTelemetry] = {}
            for uuid, tel in self._telemetry.items():
                if uuid in self._missing or (
                    wanted is not None and normalize_uuid(uuid) not in wanted
                ):
                    continue
                memory, duty, process = self._signals.get(uuid, (0, 0, None))
                utilization = tel.utilization_pct
                out[uuid] = replace(
                    tel,
                    utilization_pct=min(100, utilization + round(duty))
                    if duty and utilization is not None
                    else utilization,
                    memory_used_mib=tel.memory_used_mib + memory,
                    processes=tel.processes + ((process,) if process else ()),
                    probed_at=now,
                )
            return out
