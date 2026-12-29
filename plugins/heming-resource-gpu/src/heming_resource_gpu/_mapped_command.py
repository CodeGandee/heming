"""Confirm the host-granted identity in the supervised child before executing user code."""

from __future__ import annotations

import ctypes
import os
import sys
from uuid import UUID


def _mapped() -> str:
    lib = ctypes.CDLL("libcuda.so.1")
    count = ctypes.c_int()
    device = ctypes.c_int()
    identity = (ctypes.c_ubyte * 16)()
    if (
        lib.cuInit(0)
        or lib.cuDeviceGetCount(ctypes.byref(count))
        or count.value != 1
        or lib.cuDeviceGet(ctypes.byref(device), 0)
        or lib.cuDeviceGetUuid(ctypes.byref(identity), device)
    ):
        raise RuntimeError("unverified worker CUDA device")
    return "GPU-" + str(UUID(bytes=bytes(identity)))


def _main(argv: list[str]) -> None:
    if os.environ.get("HEMING_MGR_LEASE_ID", "").startswith("worker-"):
        expected = os.environ["CUDA_VISIBLE_DEVICES"]
        if _mapped() != expected or expected != os.environ["HEMING_MGR_RESOURCE_IDS"]:
            raise RuntimeError("worker CUDA grant mismatch")
    os.execvp(argv[0], argv)


if __name__ == "__main__":
    _main(sys.argv[1:])
