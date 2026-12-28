"""Resolve stable Houmao for fresh builds and verify the installed CLI contract."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

_TOOLS = ("houmao-mgr", "houmao-passive-server", "houmao-cccc", "houmao-cccc-gateway")
_METADATA = """
import importlib.metadata as m, json, sys
d = m.distribution('houmao')
print(json.dumps([sys.version_info[:2], d.version,
    [e.name for e in d.entry_points if e.group == 'console_scripts'],
    any(x.metadata['Name'].lower().replace('_','-') == 'houmao-cccc' for x in m.distributions())]))
"""
_REMEDY = "use clean UV_TOOL_DIR and UV_TOOL_BIN_DIR directories or rebuild the image"


def _resolve() -> str:
    result = subprocess.check_output(
        [
            "uv",
            "pip",
            "compile",
            "--no-cache",
            "--no-deps",
            "--python-version",
            "3.12",
            "--no-header",
            "--no-annotate",
            "--prerelease",
            "disallow",
            "-",
        ],
        text=True,
        input="houmao\n",
        timeout=120,
    )
    match = re.fullmatch(r"houmao==(\d+\.\d+\.\d+(?:\.post\d+)?)", result.strip())
    if not match:
        raise ValueError("Expected one stable Houmao release")
    return match[1]


def _verify(expected: str) -> dict[str, object]:
    binary = (
        Path(os.environ["UV_TOOL_BIN_DIR"])
        if "UV_TOOL_BIN_DIR" in os.environ
        else Path(
            subprocess.check_output(["uv", "tool", "dir", "--bin"], text=True).strip()
        )
    )
    tools = (
        Path(os.environ["UV_TOOL_DIR"])
        if "UV_TOOL_DIR" in os.environ
        else Path(subprocess.check_output(["uv", "tool", "dir"], text=True).strip())
    )
    root = tools / "houmao" / "bin"
    paths = {name: str(binary / name) for name in _TOOLS}
    for name, path in paths.items():
        if shutil.which(name) != path or Path(path).resolve(strict=True) != root / name:
            raise ValueError(f"Missing or shadowed {name}, {_REMEDY}")
    python, version, names, mixed = json.loads(
        subprocess.check_output(
            [root / "python", "-I", "-c", _METADATA],
            text=True,
            timeout=20,
        )
    )
    if (
        mixed
        or python != [3, 12]
        or not set(_TOOLS) <= set(names)
        or version != expected
    ):
        raise ValueError(
            f"Mixed or stale Houmao installation (expected {expected}, observed {version}), {_REMEDY}"
        )
    with tempfile.TemporaryDirectory() as work:
        env = dict(os.environ, HOUMAO_GLOBAL_REGISTRY_DIR=work, NO_COLOR="1")
        mgr = ["houmao-mgr", "--print-json"]
        for args, required in [
            ([*mgr, "--version"], [version]),
            (
                [*mgr, "agents", "self", "chat", "--help"],
                ["inbox", "history", "get-body", "send", "mark-read"],
            ),
            (
                [*mgr, "agents", "single", "--help"],
                ["start", "restart", "stop", "remove", "home", "state"],
            ),
            ([*mgr, "agents", "global", "list", "--help"], ["--state"]),
            ([*mgr, "project", "agents", "--help"], ["launch", "rebuild", "list"]),
            ([*mgr, "project", "agents", "launch", "--help"], ["--tmux-server", "new"]),
            (["houmao-cccc-gateway", "admin", "--help"], ["bindings", "clients"]),
            (["houmao-cccc", "--help"], ["credential", "key", "chat"]),
            (["houmao-passive-server", "--help"], ["--help"]),
        ]:
            probe = subprocess.run(
                args, check=False, text=True, capture_output=True, env=env, timeout=30
            )
            words = re.split(r"[\s,{}\[\]|]+", probe.stdout)
            if probe.returncode or not set(required) <= set(words):
                raise ValueError(f"Failed {' '.join(args)}, {_REMEDY}")
    return {
        "version": version,
        "executables": paths,
        "sha256": {
            name: hashlib.sha256(Path(path).read_bytes()).hexdigest()
            for name, path in paths.items()
        },
    }


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["resolve"]:
            print(_resolve())
        case ["verify", expected]:
            print(json.dumps(_verify(expected), sort_keys=True))
        case _:
            raise SystemExit("usage: houmao_tool.py resolve | verify VERSION")
