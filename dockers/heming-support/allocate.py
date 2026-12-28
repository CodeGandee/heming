"""Host entrypoint for a shared provider allocation."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from heming.support_installation import allocate

if __name__ == "__main__":
    os.umask(0o077)
    allocate(Path(sys.argv[1]))
