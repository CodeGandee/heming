"""Isolated, standard-library-only CUDA context refresh. Run by the host executor."""

from __future__ import annotations

import ctypes as ct
import errno
import os
import re
import resource
import signal
import struct
import sys
import time
from pathlib import Path
from uuid import UUID


class _DriverFailure(Exception):
    """A fixed operation name and the NVIDIA driver's numeric return code."""


def _call(operation: str, status: int) -> None:
    if status:
        raise _DriverFailure(f"{operation}_{status}")


def _refresh(driver: ct.CDLL, gpu_uuid: str, allocation_mib: int) -> None:
    if type(allocation_mib) is not int or not 1 <= allocation_mib <= 16:
        raise _DriverFailure("cuda_allocation_size")
    # Resolve the entire interface, including cleanup, before creating a context.
    init = driver.cuInit
    count_devices = driver.cuDeviceGetCount
    get_device = driver.cuDeviceGet
    get_uuid = driver.cuDeviceGetUuid_v2
    create = driver.cuCtxCreate_v2
    memory = driver.cuMemGetInfo_v2
    allocate = driver.cuMemAlloc_v2
    release = driver.cuMemFree_v2
    destroy = driver.cuCtxDestroy_v2
    count, device = ct.c_int(), ct.c_int()
    actual = (ct.c_ubyte * 16)()
    _call("cuda_init", init(0))
    _call("cuda_count", count_devices(ct.byref(count)))
    if count.value != 1:
        raise _DriverFailure("cuda_device_count")
    _call("cuda_device", get_device(ct.byref(device), 0))
    _call("cuda_uuid", get_uuid(ct.byref(actual), device))
    if bytes(actual) != UUID(gpu_uuid[4:]).bytes:
        raise _DriverFailure("cuda_device_mismatch")
    context = ct.c_void_p()
    _call("cuda_context", create(ct.byref(context), 0, device))
    if not context.value:
        raise _DriverFailure("cuda_context_missing")
    try:
        free, total = ct.c_size_t(), ct.c_size_t()
        _call("cuda_memory", memory(ct.byref(free), ct.byref(total)))
        if not total.value or free.value > total.value:
            raise _DriverFailure("cuda_memory_invalid")
        size = allocation_mib * 1024**2
        if free.value < size:
            raise _DriverFailure("cuda_insufficient_memory")
        pointer = ct.c_uint64()
        _call("cuda_allocate", allocate(ct.byref(pointer), ct.c_size_t(size)))
        if not pointer.value:
            raise _DriverFailure("cuda_allocation_missing")
        _call("cuda_free", release(pointer))
    finally:
        _call("cuda_destroy", destroy(context))


def _isolate(parent: int) -> None:
    # An ordinary daemon can belong to the docker group without permission to
    # change its groups. Deny service connections in the kernel before the gate.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    prctl = ct.CDLL(None).prctl
    if (
        0 in os.getresuid()
        or 0 in os.getresgid()
        or prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
        or prctl(1, signal.SIGKILL, 0, 0, 0)  # PR_SET_PDEATHSIG
        or os.getppid() != parent
    ):
        raise PermissionError
    status = dict(
        line.split(":", 1)
        for line in Path("/proc/self/status").read_text().splitlines()
    )
    if any(int(status[name], 16) for name in ("CapEff", "CapPrm", "CapInh", "CapAmb")):
        raise PermissionError
    sec = ct.CDLL("libseccomp.so.2")
    sec.seccomp_init.restype = ct.c_void_p
    ctx = ct.c_void_p(sec.seccomp_init(0x7FFF0000))  # SCMP_ACT_ALLOW
    if not ctx:
        raise PermissionError
    try:
        for name in (
            b"connect",
            b"sendto",
            b"sendmsg",
            b"sendmmsg",
            b"io_uring_setup",
            b"ptrace",
            b"pidfd_getfd",
            b"execve",
            b"execveat",
        ):
            number = sec.seccomp_syscall_resolve_name(name)
            if number < 0 or sec.seccomp_rule_add(
                ctx, 0x50000 | errno.EPERM, number, 0
            ):
                raise PermissionError
        if sec.seccomp_load(ctx):
            raise PermissionError
    finally:
        sec.seccomp_release(ctx)


def _main() -> int:
    _, token, gpu_uuid, parent = sys.argv
    if (
        not re.fullmatch(r"[a-f0-9]{32}", token)
        or not re.fullmatch(
            r"GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", gpu_uuid
        )
        or os.environ.get("CUDA_VISIBLE_DEVICES") != gpu_uuid
    ):
        return 2
    _isolate(int(parent))
    os.write(1, b"R")
    release = os.read(0, 10)
    if len(release) != 10 or release[:1] != b"G":
        return 2
    # Keep a separate expiry if a live parent stalls inside a telemetry probe.
    expires, allocation_mib = struct.unpack("!dB", release[1:])
    remaining = expires - time.clock_gettime(time.CLOCK_BOOTTIME)
    if remaining <= 0:
        return 2
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
    signal.setitimer(signal.ITIMER_REAL, remaining)
    try:
        driver = ct.CDLL("libcuda.so.1")
    except OSError:
        reason = "driver_unavailable"
    else:
        try:
            _refresh(driver, gpu_uuid, allocation_mib)
        except AttributeError:
            reason = "driver_api_missing"
        except _DriverFailure as exc:
            reason = str(exc)
        else:
            return 0
    os.write(1, reason.encode("ascii"))
    return 1


if __name__ == "__main__":
    sys.exit(_main())
