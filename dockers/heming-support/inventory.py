"""Record installed image components during the Docker build."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path


def _version(binary: str, expected: str, flag: str = "--version") -> str:
    value = subprocess.check_output(
        [binary, flag], stderr=subprocess.STDOUT, text=True
    ).strip()
    if expected not in value:
        raise RuntimeError(f"Version mismatch for {binary}")
    return value


def _inventory() -> dict[str, object]:
    stock = json.loads(Path("cccc.json").read_bytes())
    with Path("/usr/local/bin/cccc").open("rb") as executable:
        actual = hashlib.file_digest(executable, "sha256").hexdigest()
    if (
        actual != stock["binary_sha256"]
        or _version("cccc", stock["version"]) != "cccc " + stock["version"]
    ):
        raise RuntimeError("Stock CCCC inventory mismatch")
    return {
        "s6-overlay": "3.2.1.0",
        "pixi": _version("pixi", "0.85.0"),
        "uv": _version("uv", "0.10.12"),
        "postgres": _version("postgres", "17."),
        "nginx": _version("nginx", "nginx", "-v"),
        "forgejo": _version("forgejo", "15.0.12"),
        "stalwart": _version("stalwart", "1.2.0"),
        "cccc": stock,
        "cccc_sha256": actual,
        "houmao": json.loads(Path("houmao.json").read_bytes()),
    }


if __name__ == "__main__":
    print(json.dumps(_inventory(), sort_keys=True))
