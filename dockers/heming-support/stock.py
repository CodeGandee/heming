"""Fetch the reviewed stock CCCC release for the Linux amd64 support image."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path


def _verify(path: Path, sha256: str, kind: str) -> None:
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != sha256:
            raise ValueError(f"CCCC {kind} SHA-256 mismatch")


def _extract(archive: Path, manifest: dict[str, str], destination: Path) -> None:
    _verify(archive, manifest["archive_sha256"], "archive")
    with tarfile.open(archive, "r:gz") as contents:
        matches = [item for item in contents if item.name == manifest["member"]]
        if len(matches) != 1 or not matches[0].isreg():
            raise ValueError("Expected exactly one regular CCCC binary")
        source = contents.extractfile(matches[0])
        if source is None:
            raise ValueError("Missing CCCC binary")
        with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
            temp = Path(directory) / "cccc"
            with source, temp.open("xb") as handle:
                shutil.copyfileobj(source, handle)
            _verify(temp, manifest["binary_sha256"], "binary")
            temp.chmod(0o755)
            temp.replace(destination)


if __name__ == "__main__":
    release = json.loads(Path("cccc.json").read_bytes())
    with tempfile.TemporaryDirectory() as root:
        download = Path(root) / "cccc.tar.gz"
        subprocess.run(
            [
                "curl",
                "--proto",
                "=https",
                "--retry",
                "4",
                "--max-time",
                "600",
                "-fsSL",
                "-o",
                str(download),
                os.environ.get("CCCC_ARCHIVE_URL") or release["url"],
            ],
            check=True,
        )
        _extract(download, release, Path("/usr/local/bin/cccc"))
