"""Serialize host updates to run-manifest.json using the standalone manager lock protocol."""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any


@contextmanager
def update_manifest(path: Path, run_id: str) -> Iterator[dict[str, Any]]:
    """Hold a stable lock across read, modification and atomic replacement.

    Parameters
    ----------
    path
        Manifest on the target host.
    run_id
        Expected run identity. A different run or corrupt file blocks the write.

    Yields
    ------
    dict
        Current object. Only update the fields owned by this caller.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    # Renames change the manifest inode, so lock an adjacent file instead.
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = json.loads(path.read_bytes()) if path.exists() else {}
        if not isinstance(data, dict) or data.setdefault("run_id", run_id) != run_id:
            raise ValueError(f"Invalid or foreign run manifest at {path}")
        yield data
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}-",
            delete=False,
        ) as stream:
            tmp = Path(stream.name)
            try:
                json.dump(data, stream, indent=2, sort_keys=True, allow_nan=False)
                stream.write("\n")
                stream.flush()
                os.fchmod(stream.fileno(), 0o640)
                os.fsync(stream.fileno())
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)
