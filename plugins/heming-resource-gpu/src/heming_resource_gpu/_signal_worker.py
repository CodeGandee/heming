"""Isolated, bounded CUDA activity helper for one host-owned physical device."""

from __future__ import annotations

import contextlib
import ctypes
import math
import os
import select
import socket
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

_REPORT_S = 0.1
_AUTHORIZE = b"1"

_PULSE_PTX = b"""
.version 6.0
.target sm_52
.address_size 64
.visible .entry idle_pulse() {
    .reg .pred %continue_pulse;
    .reg .u32 %start, %elapsed;
    mov.u32 %start, %clock;
pulse:
    mov.u32 %elapsed, %clock;
    sub.u32 %elapsed, %elapsed, %start;
    setp.lt.u32 %continue_pulse, %elapsed, 2000000;
    @%continue_pulse bra pulse;
    ret;
}
"""


@dataclass
class _Controller:
    """Bound feedback to ten percentage points either side of the target."""

    target: float
    correction: float = 0.0

    def delay(self, active: float, elapsed: float) -> float:
        """Return the interruptible wait after a single measured pulse."""
        duty = min(100.0, max(self.target * 0.5, self.target + self.correction))
        return max(0.0, active * 100.0 / duty - elapsed)

    def update(self, observed: float | None) -> None:
        """Freeze control on missing observations or foreign activity."""
        if observed is not None and 0 <= observed <= 100:
            step = max(-1.0, min(1.0, 0.1 * (self.target - observed)))
            limit = min(10.0, self.target * 0.5)
            self.correction = min(limit, max(-limit, self.correction + step))


def _drive(
    gate: socket.socket,
    target: float,
    pulse: Callable[[], float],
) -> None:
    """Run until stop or socket EOF, bounding outstanding work to one launch."""
    if not 0 < target <= 100:
        raise ValueError("Invalid SM target")
    controller = _Controller(target)
    begin = due = time.monotonic()
    active = 0.0
    observed: float | None = None
    first_report = True
    while True:
        now = time.monotonic()
        wait = max(0.0, min(due, begin + _REPORT_S) - now)
        if select.select([gate], [], [], wait)[0]:
            packet = gate.recv(128)
            if not packet:
                return
            observation = float(packet)
            observed = observation if math.isfinite(observation) else None
            continue
        now = time.monotonic()
        if now - begin >= _REPORT_S:
            measured = min(100.0, active * 100.0 / (now - begin))
            packet = f"{now} {measured}".encode("ascii")
            if first_report:
                gate.send(packet)
                first_report = False
            else:
                with contextlib.suppress(BlockingIOError):
                    gate.send(packet, socket.MSG_DONTWAIT)
            controller.update(observed)
            observed = None
            active = 0.0
            begin = now
        if now >= due:
            duration = pulse()
            if not math.isfinite(duration) or duration <= 0:
                raise RuntimeError("Invalid pulse duration")
            active += duration
            end = time.monotonic()
            due = end + controller.delay(duration, end - now)


def _run_worker(gpu_uuid: str, target: float, gate: socket.socket) -> None:
    os.environ["CUDA_VISIBLE_DEVICES"] = gpu_uuid
    driver = ctypes.CDLL("libcuda.so.1")

    def call(name: str, *args: object) -> None:
        res = int(getattr(driver, name)(*args))
        if res == 2:
            raise MemoryError(name)
        if res:
            raise RuntimeError(f"{name} failed with CUDA error {res}")

    dev = ctypes.c_int()
    raw_uuid = (ctypes.c_ubyte * 16)()
    call("cuInit", 0)
    call("cuDeviceGet", ctypes.byref(dev), 0)
    call("cuDeviceGetUuid_v2", ctypes.byref(raw_uuid), dev)
    if UUID(bytes=bytes(raw_uuid)) != UUID(gpu_uuid.removeprefix("GPU-")):
        raise RuntimeError("CUDA resolved unexpected GPU UUID")

    ctx = ctypes.c_void_p()
    call("cuCtxCreate_v2", ctypes.byref(ctx), 0, dev)
    try:
        module = ctypes.c_void_p()
        fn_ptr = ctypes.c_void_p()
        call("cuModuleLoadData", ctypes.byref(module), ctypes.c_char_p(_PULSE_PTX))
        call("cuModuleGetFunction", ctypes.byref(fn_ptr), module, b"idle_pulse")
        start = ctypes.c_void_p()
        stop = ctypes.c_void_p()
        call("cuEventCreate", ctypes.byref(start), 0)
        call("cuEventCreate", ctypes.byref(stop), 1)
        ms = ctypes.c_float()

        def pulse() -> float:
            call("cuEventRecord", start, None)
            call("cuLaunchKernel", fn_ptr, 1, 1, 1, 32, 1, 1, 0, None, None, None)
            call("cuEventRecord", stop, None)
            call("cuEventSynchronize", stop)
            call("cuEventElapsedTime", ctypes.byref(ms), start, stop)
            return ms.value / 1000

        _drive(gate, target, pulse)
    finally:
        call("cuCtxDestroy_v2", ctx)


if __name__ == "__main__":
    uuid_arg, target_arg, fd_arg = sys.argv[1:4]
    with socket.socket(fileno=int(fd_arg)) as sock:
        if sock.recv(1) == _AUTHORIZE:
            try:
                _run_worker(uuid_arg, float(target_arg), sock)
            except (
                RuntimeError,
                OSError,
                MemoryError,
                ValueError,
                AttributeError,
            ) as exc:
                category = b"capacity " if isinstance(exc, MemoryError) else b"error "
                msg = (
                    str(exc).replace("\n", " ").encode("utf-8", errors="replace")[:900]
                )
                with contextlib.suppress(OSError):
                    sock.send(category + msg)
                raise SystemExit(1) from exc
