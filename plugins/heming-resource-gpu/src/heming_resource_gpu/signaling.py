"""Optional epoch-guarded ``cuMemCreate`` and SM-pulse standby GPU signaling."""

from __future__ import annotations

import contextlib
import ctypes
import fcntl
import json
import math
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any, BinaryIO, Protocol
from uuid import UUID, uuid4

from heming.mgr.proc import process_start_ticks, read_boot_id

from .models import GpuProcess, SignalMode
from .telemetry import FakeGPUProvider

_MIB = 1024 * 1024
_CU_MEM_ALLOCATION_TYPE_PINNED = 1
_CU_MEM_LOCATION_TYPE_DEVICE = 1
_CU_MEM_ALLOC_GRANULARITY_MINIMUM = 0
_AUTHORIZE = b"1"


class SignalError(RuntimeError):
    """Raised when standby VRAM or SM-pulse signaling fails."""


class SignalCapacityError(SignalError):
    """Signal could not obtain the requested memory or create its CUDA context."""


@dataclass(frozen=True)
class SignalSnapshot:
    """Independent live reservations for one physical UUID.

    Attributes
    ----------
    vram_bytes
        Rounded explicit allocation size in bytes.
    proof
        Private host lifetime evidence mapping.
    sm_active
        Whether an SM-pulse helper process is currently alive.
    sm_pid
        Host PID of the SM-pulse helper process, if active.
    sm_pct
        Measured SM duty percentage.
    sm_bytes
        Known CUDA context footprint of the SM-pulse helper.
    sm_fault
        ``True`` if the helper exited or stopped reporting unexpectedly.
    """

    vram_bytes: int = 0
    proof: dict[str, Any] | None = None
    sm_active: bool = False
    sm_pid: int | None = None
    sm_pct: float = 0.0
    sm_bytes: int = 0
    sm_fault: bool = False

    @property
    def active(self) -> bool:
        """Return whether any signal or unresolved helper needs teardown."""
        return bool(self.vram_bytes or self.sm_active or self.sm_fault)


class _Proof:
    """Unlinked, exclusively locked owner file with one random generation."""

    def __init__(self, uuid: str, size: int) -> None:
        pid = os.getpid()
        with contextlib.ExitStack() as cleanup:
            self.stream: BinaryIO = cleanup.enter_context(tempfile.TemporaryFile())
            self.data: dict[str, Any] = {
                "uuid": uuid,
                "vram_bytes": size,
                "generation": uuid4().hex,
                "boot": read_boot_id(),
                "pid": pid,
                "start": process_start_ticks(pid),
                "fd": self.stream.fileno(),
                "inode": os.fstat(self.stream.fileno()).st_ino,
            }
            if self.data["start"] is None or self.data["boot"] == "unknown-boot":
                raise SignalError("Unverified host process identity")
            fcntl.flock(self.stream, fcntl.LOCK_EX)
            self.stream.write(json.dumps(self.data).encode())
            self.stream.flush()
            self._lifetime = cleanup.pop_all()

    def close(self) -> None:
        """Invalidate guard evidence before releasing a handle."""
        self._lifetime.close()


def verify_proof(proof: dict[str, Any], uuid: str) -> bool:
    """Verify a private host proof against its owning process and lifetime lock.

    Parameters
    ----------
    proof
        Host-issued reservation record.
    uuid
        Expected physical GPU UUID.

    Returns
    -------
    bool
        ``True`` only while the same generation and byte count are live.
    """
    try:
        if not isinstance(proof, dict) or any(
            type(proof[k]) is not int or proof[k] < 0
            for k in ("pid", "start", "fd", "vram_bytes")
        ):
            return False
        if (
            proof["uuid"] != uuid
            or not proof["vram_bytes"]
            or proof["boot"] == "unknown-boot"
            or proof["boot"] != read_boot_id()
            or proof["start"] != process_start_ticks(proof["pid"])
        ):
            return False
        path = f"/proc/{proof['pid']}/fd/{proof['fd']}"
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as owner:
            info = os.fstat(owner.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_ino != proof["inode"]
                or info.st_nlink
            ):
                return False
            if json.loads(owner.read(1024)) != proof:
                return False
            try:
                fcntl.flock(owner, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        pass
    return False


@dataclass(frozen=True)
class SignalAllocation:
    """Metadata describing an active standby signal held on one physical GPU."""

    gpu_uuid: str
    allocated_bytes: int
    mode: SignalMode
    worker_pid: int | None = None
    worker_start_ticks: int | None = None


class SignalBackend(Protocol):
    """Protocol for acquiring and releasing standby GPU occupancy signals."""

    def set_vram(self, gpu_uuid: str, target_bytes: int) -> None:
        """Set the VRAM reservation, or zero to release it."""

    def set_sm(self, gpu_uuid: str, target_pct: float) -> None:
        """Set the SM duty target, or zero to stop it."""

    def snapshot(self, gpu_uuid: str) -> SignalSnapshot:
        """Report current reservation evidence for one UUID."""

    def feedback(self, gpu_uuid: str, observed_pct: float | None) -> None:
        """Update feedback from uncontended standby measurements only."""

    def allocate(self, gpu_uuid: str, mib: int, mode: SignalMode) -> SignalAllocation:
        """Allocate a standby signal on ``gpu_uuid``."""

    def release(self, gpu_uuid: str) -> None:
        """Release any active standby signal on ``gpu_uuid``."""

    def active_bytes(self, gpu_uuid: str) -> int:
        """Return currently held standby signal bytes on ``gpu_uuid``."""

    def worker_pids(self) -> set[int]:
        """Return PIDs of any active signal worker subprocesses."""

    def release_all(self) -> dict[str, str]:
        """Release all active standby signals, returning ``{gpu_uuid: error}``."""


class NoopSignalBackend:
    """Zero-overhead signal backend used when standby signaling is disabled."""

    def set_vram(self, gpu_uuid: str, target_bytes: int) -> None:
        """Reject positive targets when signaling is unavailable."""
        del gpu_uuid
        if target_bytes:
            raise SignalError("VRAM signal unavailable")

    def set_sm(self, gpu_uuid: str, target_pct: float) -> None:
        """Reject positive SM duty when signaling is unavailable."""
        del gpu_uuid
        if target_pct:
            raise SignalError("SM signal unavailable")

    def snapshot(self, gpu_uuid: str) -> SignalSnapshot:
        """Report no live signal."""
        del gpu_uuid
        return SignalSnapshot()

    def feedback(self, gpu_uuid: str, observed_pct: float | None) -> None:
        """Ignore telemetry when no signal is active."""
        del gpu_uuid, observed_pct

    def allocate(self, gpu_uuid: str, mib: int, mode: SignalMode) -> SignalAllocation:
        """No-op allocation returning zero bytes."""
        del mib
        return SignalAllocation(gpu_uuid=gpu_uuid, allocated_bytes=0, mode=mode)

    def release(self, gpu_uuid: str) -> None:
        """No-op release."""
        del gpu_uuid

    def active_bytes(self, gpu_uuid: str) -> int:
        """Always return ``0``."""
        del gpu_uuid
        return 0

    def worker_pids(self) -> set[int]:
        """Always return an empty set."""
        return set()

    def release_all(self) -> dict[str, str]:
        """Always return an empty error dictionary."""
        return {}


def _rounded_bytes(target: int, granularity: int) -> int:
    if granularity <= 0 or target < 0:
        raise SignalError("Invalid allocation size or granularity")
    size = ((target + granularity - 1) // granularity) * granularity
    if size > ctypes.c_size_t(-1).value:
        raise SignalCapacityError("VRAM target exceeds addressable size")
    return size


class FakeSignalBackend:
    """Thread-safe fake signal backend with hooks for deterministic race testing."""

    def __init__(
        self,
        gpu_provider: FakeGPUProvider | None = None,
        *,
        on_allocate: Callable[[str, int, SignalMode], None] | None = None,
        on_release: Callable[[str], None] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._gpu_provider = gpu_provider
        self._on_allocate = on_allocate
        self._on_release = on_release
        self._allocations: dict[str, SignalSnapshot] = {}
        self._proofs: dict[str, _Proof] = {}
        self._next_pid = 8_000_000
        self.fail_sm_release_uuids: set[str] = set()
        self.fail_sm_start_uuids: set[str] = set()
        self.fail_release_uuids: set[str] = set()
        self.fail_allocate_uuids: set[str] = set()
        self.allocate_calls: list[tuple[str, int, SignalMode]] = []
        self.release_calls: list[str] = []

    def set_hooks(
        self,
        *,
        on_allocate: Callable[[str, int, SignalMode], None] | None = None,
        on_release: Callable[[str], None] | None = None,
    ) -> None:
        """Set or replace optional hooks executed during allocate/release."""
        with self._lock:
            self._on_allocate = on_allocate
            self._on_release = on_release

    def _publish(self, gpu_uuid: str, new: SignalSnapshot) -> None:
        proc = (
            GpuProcess(new.sm_pid, new.sm_bytes // _MIB, "signal")
            if new.sm_pid is not None
            else None
        )
        if self._gpu_provider is not None and not self._gpu_provider.set_signal(
            gpu_uuid, (new.vram_bytes + new.sm_bytes) // _MIB, new.sm_pct, proc
        ):
            raise SignalCapacityError("Insufficient simulated VRAM")
        if new.active:
            self._allocations[gpu_uuid] = new
        else:
            self._allocations.pop(gpu_uuid, None)

    def set_vram(self, gpu_uuid: str, target_bytes: int) -> None:
        """Set simulated VRAM in 2 MiB increments independently of SM."""
        size = _rounded_bytes(target_bytes, 2 * _MIB)
        with self._lock:
            if size == self._allocations.get(gpu_uuid, SignalSnapshot()).vram_bytes:
                return
            if size:
                self.allocate_calls.append((gpu_uuid, size // _MIB, "vram"))
            else:
                self.release_calls.append(gpu_uuid)
        if size and self._on_allocate:
            self._on_allocate(gpu_uuid, size // _MIB, "vram")
        if not size and self._on_release:
            self._on_release(gpu_uuid)
        with self._lock:
            if size and gpu_uuid in self.fail_allocate_uuids:
                raise SignalError(f"Simulated allocate failure on {gpu_uuid}")
            if not size and gpu_uuid in self.fail_release_uuids:
                raise SignalError(f"Simulated release failure on {gpu_uuid}")
            old = self._allocations.get(gpu_uuid, SignalSnapshot())
            proof = _Proof(gpu_uuid, size) if size else None
            try:
                self._publish(
                    gpu_uuid,
                    replace(old, vram_bytes=size, proof=proof.data if proof else None),
                )
            except Exception:
                if proof:
                    proof.close()
                raise
            prior = self._proofs.pop(gpu_uuid, None)
            if prior:
                prior.close()
            if proof:
                self._proofs[gpu_uuid] = proof

    def set_sm(self, gpu_uuid: str, target_pct: float) -> None:
        """Simulate a separately tracked helper and 32 MiB CUDA context."""
        with self._lock:
            old = self._allocations.get(gpu_uuid, SignalSnapshot())
            if not 0 <= target_pct <= 100:
                raise SignalError("Invalid SM target")
            if old.sm_pct == target_pct:
                return
            if target_pct and gpu_uuid in self.fail_sm_start_uuids:
                raise SignalError("Simulated helper start failure")
            if not target_pct and gpu_uuid in self.fail_sm_release_uuids:
                raise SignalError("Simulated helper exit failure")
            self._next_pid += 1
            self._publish(
                gpu_uuid,
                replace(
                    old,
                    sm_active=bool(target_pct),
                    sm_pid=self._next_pid if target_pct else None,
                    sm_pct=target_pct,
                    sm_bytes=32 * _MIB if target_pct else 0,
                ),
            )

    def snapshot(self, gpu_uuid: str) -> SignalSnapshot:
        """Return the simulated signals without probing the provider."""
        with self._lock:
            return self._allocations.get(gpu_uuid, SignalSnapshot())

    def feedback(self, gpu_uuid: str, observed_pct: float | None) -> None:
        """Simulated activity follows its target exactly."""
        del gpu_uuid, observed_pct

    def allocate(self, gpu_uuid: str, mib: int, mode: SignalMode) -> SignalAllocation:
        """Simulate standby reservation settings."""
        self.set_vram(gpu_uuid, mib * _MIB)
        self.set_sm(gpu_uuid, 0.2 if mib and mode == "vram_and_sm_pulse" else 0)
        current = self.snapshot(gpu_uuid)
        return SignalAllocation(gpu_uuid, current.vram_bytes, mode, current.sm_pid)

    def release(self, gpu_uuid: str) -> None:
        """Release both signals even if one fails to stop."""
        try:
            self.set_sm(gpu_uuid, 0)
        finally:
            self.set_vram(gpu_uuid, 0)

    def active_bytes(self, gpu_uuid: str) -> int:
        """Return explicitly allocated memory excluding helper overhead."""
        return self.snapshot(gpu_uuid).vram_bytes

    def worker_pids(self) -> set[int]:
        """Return the simulated signal workers."""
        with self._lock:
            return {
                v.sm_pid for v in self._allocations.values() if v.sm_pid is not None
            }

    def release_all(self) -> dict[str, str]:
        """Release all simulated allocations, capturing any injected failures."""
        errors: dict[str, str] = {}
        with self._lock:
            uuids = list(self._allocations.keys())
        for gpu_uuid in uuids:
            try:
                self.release(gpu_uuid)
            except (SignalError, OSError, RuntimeError) as exc:
                errors[gpu_uuid] = str(exc)
        return errors


class _MemoryLocation(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("id", ctypes.c_int)]


class _AllocationProperties(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_int),
        ("requested_handle_types", ctypes.c_int),
        ("location", _MemoryLocation),
        ("win32_handle_metadata", ctypes.c_void_p),
        ("flags", ctypes.c_ubyte * 8),
    ]


@dataclass
class _CudaHandleEntry:
    requested: int
    size: int
    handle: int
    proof: _Proof


@dataclass
class _Worker:
    process: subprocess.Popen[bytes]
    channel: socket.socket
    target: float
    start_ticks: int
    reported: float = 0.0
    duty: float = 0.0

    def read(self) -> None:
        packet = self.channel.recv(1024)
        if packet.startswith(b"capacity "):
            raise SignalCapacityError("Insufficient memory for SM context")
        if packet.startswith(b"error "):
            raise SignalError(packet[6:].decode(errors="replace"))
        try:
            timestamp, duty = (float(v) for v in packet.split())
        except ValueError as exc:
            raise SignalError("Missing SM helper report") from exc
        if not self.reported < timestamp <= time.monotonic() or not 0 <= duty <= 100:
            raise SignalError("Invalid SM helper report")
        self.reported, self.duty = timestamp, duty

    def refresh(self) -> bool:
        if self.process.poll() is not None or self.channel.fileno() < 0:
            return False
        try:
            while True:
                self.read()
        except BlockingIOError:
            return time.monotonic() - self.reported < 2
        except (SignalError, OSError):
            return False

    def stop(self) -> None:
        self.channel.close()
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.kill()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired as exc:
                raise SignalError("SM helper exit unverified") from exc


class CudaSignalBackend:
    """Independent CUDA Driver API memory handles and supervised SM helpers."""

    def __init__(self, *, startup_timeout_s: float = 10.0) -> None:
        self._lock = threading.Lock()
        self._driver: ctypes.CDLL | None = None
        self._entries: dict[str, _CudaHandleEntry] = {}
        self._workers: dict[str, _Worker] = {}
        self._startup_timeout_s = startup_timeout_s

    def _get_driver(self) -> ctypes.CDLL:
        if self._driver is None:
            try:
                driver = ctypes.CDLL("libcuda.so.1")
            except OSError as exc:
                raise SignalError(f"Could not load libcuda.so.1: {exc}") from exc
            res = int(driver.cuInit(0))
            if res != 0:
                raise SignalError(f"cuInit failed with CUDA error {res}")
            self._driver = driver
        return self._driver

    def _call(self, driver: ctypes.CDLL, name: str, *args: object) -> None:
        try:
            fn = getattr(driver, name)
        except AttributeError as exc:
            raise SignalError(f"CUDA driver missing symbol {name}") from exc
        res = int(fn(*args))
        if name == "cuMemCreate" and res == 2:
            raise SignalCapacityError("Insufficient VRAM for reservation")
        if res != 0:
            raise SignalError(f"{name} failed with CUDA error {res}")

    def _find_cuda_device(self, driver: ctypes.CDLL, gpu_uuid: str) -> int:
        count = ctypes.c_int()
        self._call(driver, "cuDeviceGetCount", ctypes.byref(count))
        expected = UUID(gpu_uuid.removeprefix("GPU-"))
        for idx in range(count.value):
            dev = ctypes.c_int()
            self._call(driver, "cuDeviceGet", ctypes.byref(dev), idx)
            raw_uuid = (ctypes.c_ubyte * 16)()
            self._call(driver, "cuDeviceGetUuid_v2", ctypes.byref(raw_uuid), dev)
            if UUID(bytes=bytes(raw_uuid)) == expected:
                return dev.value
        raise SignalError(f"Physical GPU UUID not found via libcuda: {gpu_uuid}")

    def _allocate_vram_inprocess(self, gpu_uuid: str, target: int) -> _CudaHandleEntry:
        driver = self._get_driver()
        dev_id = self._find_cuda_device(driver, gpu_uuid)
        props = _AllocationProperties(
            type=_CU_MEM_ALLOCATION_TYPE_PINNED,
            location=_MemoryLocation(_CU_MEM_LOCATION_TYPE_DEVICE, dev_id),
        )
        granularity = ctypes.c_size_t()
        self._call(
            driver,
            "cuMemGetAllocationGranularity",
            ctypes.byref(granularity),
            ctypes.byref(props),
            _CU_MEM_ALLOC_GRANULARITY_MINIMUM,
        )
        size = _rounded_bytes(target, granularity.value)
        handle = ctypes.c_uint64()
        proof = _Proof(gpu_uuid, size)
        try:
            self._call(
                driver,
                "cuMemCreate",
                ctypes.byref(handle),
                ctypes.c_size_t(size),
                ctypes.byref(props),
                0,
            )
        except Exception:
            proof.close()
            raise
        return _CudaHandleEntry(target, size, int(handle.value), proof)

    def set_vram(self, gpu_uuid: str, target_bytes: int) -> None:
        """Select a context-free handle independently of helper lifetime."""
        with self._lock:
            entry = self._entries.get(gpu_uuid)
        if entry is not None:
            if entry.requested == target_bytes and not entry.proof.stream.closed:
                return
            entry.proof.close()
            self._call(
                self._get_driver(), "cuMemRelease", ctypes.c_uint64(entry.handle)
            )
            with self._lock:
                del self._entries[gpu_uuid]
        if target_bytes:
            fresh = self._allocate_vram_inprocess(gpu_uuid, target_bytes)
            with self._lock:
                self._entries[gpu_uuid] = fresh

    def set_sm(self, gpu_uuid: str, target_pct: float) -> None:
        """Launch an authorized UUID-scoped helper or stop only that helper."""
        if not 0 <= target_pct <= 100:
            raise SignalError("Invalid SM target")
        with self._lock:
            worker = self._workers.get(gpu_uuid)
            if worker and worker.target == target_pct and worker.refresh():
                return
        if worker:
            worker.stop()
            with self._lock:
                del self._workers[gpu_uuid]
        if not target_pct:
            return
        parent, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
        worker = None
        try:
            with child:
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "heming_resource_gpu._signal_worker",
                        gpu_uuid,
                        str(target_pct),
                        str(child.fileno()),
                    ],
                    pass_fds=(child.fileno(),),
                    start_new_session=True,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            worker = _Worker(
                proc, parent, target_pct, process_start_ticks(proc.pid) or 0
            )
            if not worker.start_ticks:
                raise SignalError("SM worker identity unavailable")
            parent.settimeout(self._startup_timeout_s)
            parent.send(_AUTHORIZE)
            worker.read()
            parent.setblocking(False)
            with self._lock:
                self._workers[gpu_uuid] = worker
        except Exception:
            parent.close()
            if worker:
                try:
                    worker.stop()
                except (SignalError, OSError):
                    with self._lock:
                        self._workers[gpu_uuid] = worker
                    raise
            raise

    def feedback(self, gpu_uuid: str, observed_pct: float | None) -> None:
        """Provide uncontended device observations without blocking the scheduler."""
        with self._lock:
            worker = self._workers.get(gpu_uuid)
            if worker:
                with contextlib.suppress(OSError):
                    worker.channel.send(
                        str(
                            observed_pct if observed_pct is not None else math.nan
                        ).encode()
                    )

    def snapshot(self, gpu_uuid: str) -> SignalSnapshot:
        """Read the current helper report and independently held VRAM evidence."""
        with self._lock:
            worker = self._workers.get(gpu_uuid)
            entry = self._entries.get(gpu_uuid)
            live = worker is not None and worker.refresh()
            return SignalSnapshot(
                vram_bytes=entry.size if entry else 0,
                proof=dict(entry.proof.data)
                if entry and not entry.proof.stream.closed
                else None,
                sm_active=live,
                sm_pid=worker.process.pid if worker and live else None,
                sm_pct=worker.duty if worker and live else 0,
                sm_fault=worker is not None and not live,
            )

    def allocate(self, gpu_uuid: str, mib: int, mode: SignalMode) -> SignalAllocation:
        """Apply standalone standby settings."""
        self.set_vram(gpu_uuid, mib * _MIB)
        try:
            self.set_sm(gpu_uuid, 0.2 if mib and mode == "vram_and_sm_pulse" else 0)
        except Exception:
            self.release(gpu_uuid)
            raise
        with self._lock:
            worker = self._workers.get(gpu_uuid)
            entry = self._entries.get(gpu_uuid)
            return SignalAllocation(
                gpu_uuid,
                entry.size if entry else 0,
                mode,
                worker.process.pid if worker else None,
                worker.start_ticks if worker else None,
            )

    def release(self, gpu_uuid: str) -> None:
        """Release both signals even when one teardown reports a failure."""
        try:
            self.set_sm(gpu_uuid, 0)
        finally:
            self.set_vram(gpu_uuid, 0)

    def active_bytes(self, gpu_uuid: str) -> int:
        """Return explicitly allocated VRAM, excluding incidental context memory."""
        with self._lock:
            entry = self._entries.get(gpu_uuid)
            return entry.size if entry else 0

    def worker_pids(self) -> set[int]:
        """Report only known, unreaped signal helpers."""
        with self._lock:
            return {
                w.process.pid
                for w in self._workers.values()
                if w.process.poll() is None
            }

    def release_all(self) -> dict[str, str]:
        """Release all active standby signals, recording any per-GPU driver errors."""
        errors: dict[str, str] = {}
        with self._lock:
            uuids = self._entries.keys() | self._workers.keys()
        for gpu_uuid in uuids:
            try:
                self.release(gpu_uuid)
            except (SignalError, OSError, RuntimeError) as exc:
                errors[gpu_uuid] = str(exc)
        return errors


class SignalController:
    """Per-GPU lock coordinator for epoch-guarded standby signal operations."""

    def __init__(self, backend: SignalBackend) -> None:
        self._backend = backend
        self._locks_guard = threading.Lock()
        self._gpu_locks: dict[str, threading.Lock] = {}

    def gpu_lock(self, gpu_uuid: str) -> threading.Lock:
        """Return the dedicated native signal lock for ``gpu_uuid``."""
        with self._locks_guard:
            lock = self._gpu_locks.get(gpu_uuid)
            if lock is None:
                lock = threading.Lock()
                self._gpu_locks[gpu_uuid] = lock
            return lock

    @property
    def backend(self) -> SignalBackend:
        """Return the underlying ``SignalBackend``."""
        return self._backend

    def release_with_lock(self, gpu_uuid: str) -> str | None:
        """Join pending allocations and release any live signal under its GPU lock."""
        with self.gpu_lock(gpu_uuid):
            try:
                if self._backend.snapshot(gpu_uuid).active:
                    self._backend.release(gpu_uuid)
                if self._backend.snapshot(gpu_uuid).active:
                    return "Signal teardown unverified"
            except (SignalError, OSError, RuntimeError) as exc:
                return str(exc)
        return None

    def release_all(self) -> dict[str, str]:
        """Release all signals across all tracked GPUs."""
        return self._backend.release_all()
