"""Wait for a trusted host launch gate before executing a native command."""

from __future__ import annotations

import errno
import os
import sys
import time


def main() -> None:
    """Exec the command only when the guard sends its release byte."""
    fd = int(sys.argv[1])
    try:
        release = os.read(fd, 64)
    finally:
        os.close(fd)
    if not release.endswith(b"\n"):
        raise SystemExit(125)
    if release != b"unlimited\n" and time.clock_gettime_ns(time.CLOCK_BOOTTIME) >= int(
        release
    ):
        raise SystemExit(124)
    try:
        os.execvpe(sys.argv[2], sys.argv[2:], os.environ)
    except OSError as error:
        print(f"heming-watchdog: {error.strerror}: {sys.argv[2]}", file=sys.stderr)
        raise SystemExit(127 if error.errno == errno.ENOENT else 126) from None


if __name__ == "__main__":
    main()
