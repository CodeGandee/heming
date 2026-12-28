"""File transfer between one service mount and host-owned job directories."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import stat
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .jobs import write
from .profiles import ExecutionProfile, canonical, identifier

_INPUT_LIMIT = 512 * 1024**2
_OUTPUT_LIMIT = 64 * 1024**2
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY


@contextlib.contextmanager
def _directory(path: Path) -> Iterator[int]:
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Expected an absolute host directory")
    fd = os.open("/", _DIRECTORY_FLAGS)
    try:
        for part in path.parts[1:]:
            next_fd = os.open(part, _DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read(path: Path, limit: int) -> bytes:
    """Read the same unlinked-from-others inode through every directory."""
    with _directory(path.parent) as directory:
        fd = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1
                or before.st_size > limit
            ):
                raise ValueError("Unusable input file")
            data = stream.read(limit + 1)
            with _directory(path.parent) as again:
                after = os.stat(path.name, dir_fd=again, follow_symlinks=False)
            if (
                _identity(before) != _identity(after)
                or _identity(before) != _identity(os.fstat(fd))
                or len(data) != before.st_size
            ):
                raise ValueError("File changed during validation")
    return data


def _write(directory: int, name: str, data: bytes) -> None:
    temp = f".{uuid.uuid4().hex}"
    fd = os.open(
        temp,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=directory,
    )
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(fd, 0o444)
            os.fsync(fd)
        os.replace(temp, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp, dir_fd=directory)


def _project(data: bytes, schema: dict[str, str]) -> bytes:
    """Project authorized numeric or boolean fields without passing opaque payloads."""

    def unique(fields: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(fields)
        if len(fields) != len(result):
            raise ValueError("Repeated private field")
        return result

    document = json.loads(data, object_pairs_hook=unique)
    if not isinstance(document, dict) or set(document) != set(schema):
        raise ValueError("Invalid private output")
    for key, kind in schema.items():
        value = document[key]
        if value is None and kind.endswith("?"):
            continue
        if kind.startswith("bool") and type(value) is bool:
            continue
        if (
            kind.startswith("number")
            and type(value) in (int, float)
            and abs(value) <= 1e100
            and math.isfinite(value)
        ):
            continue
        raise ValueError("Private output did not match its contract")
    return canonical(document).encode()


class Exchange:
    """Copy declared files to and from a single host-owned phase.

    Parameters
    ----------
    root
        Installation-verified service root for the requesting registration.
    work
        Host-private directory for the immutable attempt.
    job_id, attempt, phase
        Host-pinned scope within the registration.
    profile
        Declared limits, names and host-only private references.
    """

    def __init__(
        self,
        root: Path,
        work: Path,
        job_id: str,
        attempt: int,
        phase: str,
        profile: ExecutionProfile,
    ):
        if (
            type(attempt) is not int
            or attempt < 0
            or not root.is_absolute()
            or not work.is_absolute()
            or work.is_relative_to(root)
        ):
            raise ValueError("Invalid attempt directory")
        self.root = root
        self.phase = identifier(phase)
        self.shared = root / identifier(job_id) / str(attempt) / self.phase
        self.work = work / self.phase
        self.profile = profile

    def snapshot(self, inputs: dict[str, str], private_refs: dict[str, str]) -> None:
        """Freeze digest-checked public and host-only input bytes before creation."""
        self.profile.check_phase(self.phase, inputs, private_refs)
        sources = {
            name: (self.shared / "inputs" / name, expected)
            for name, expected in inputs.items()
        }
        bindings = self.profile.to_dict()["private_bindings"]
        for name, key in private_refs.items():
            path = Path(bindings[key]["path"])
            if path.is_relative_to(self.root):
                raise ValueError("Private input lies within service exchange")
            sources[name] = (path, bindings[key]["sha256"])
        self.work.mkdir(mode=0o700, exist_ok=True)
        target = self.work / "inputs"
        target.mkdir(exist_ok=True)
        target.chmod(0o755)
        with _directory(target) as directory:
            for name, (path, digest) in sources.items():
                data = _read(path, _INPUT_LIMIT)
                if hashlib.sha256(data).hexdigest() != digest:
                    raise ValueError("Input digest mismatch")
                _write(directory, name, data)
        target.chmod(0o555)
        if self.profile.to_dict()["version"] == 2:
            write(
                self.work / "snapshot.json",
                {name: list(_identity((target / name).lstat())) for name in sources},
            )
        # Neither the service nor another container can traverse the enclosing
        # host-private directory. The temporary workload uses its own UID.
        output = self.work / "outputs"
        output.mkdir(exist_ok=True)
        output.chmod(0o1777)

    def verify(self, inputs: dict[str, str], private_refs: dict[str, str]) -> None:
        """Recheck custom snapshots before dispatch and after verified cleanup.

        Parameters
        ----------
        inputs, private_refs
            Original public digests and opaque private identifiers from the
            journal. Equal bytes in a substituted inode still fail identity.
        """
        settings = self.profile.to_dict()
        if settings["version"] == 1:
            return
        target = self.work / "inputs"
        expected = {
            **inputs,
            **{
                name: settings["private_bindings"][key]["sha256"]
                for name, key in private_refs.items()
            },
        }
        identities = json.loads((self.work / "snapshot.json").read_bytes())
        if set(os.listdir(target)) != set(expected):
            raise ValueError("Unexpected phase input")
        for name, digest in expected.items():
            path = target / name
            if hashlib.sha256(
                _read(path, _INPUT_LIMIT)
            ).hexdigest() != digest or identities[name] != list(
                _identity(path.lstat())
            ):
                raise ValueError("Phase input changed")

    def publish(self) -> dict[str, str]:
        """Copy only declared outputs after the container has been removed."""
        settings = self.profile.to_dict()
        project: dict[str, dict[str, str]] = (
            settings["private_outputs"] if self.phase == "private" else {}
        )
        outputs: dict[str, str] = {}
        if settings["version"] == 2 and set(os.listdir(self.work / "outputs")) != set(
            project or settings["outputs"]
        ):
            raise ValueError("Unexpected custom outputs")

        def validated(name: str) -> bytes:
            data = _read(self.work / "outputs" / name, _OUTPUT_LIMIT)
            return _project(data, project[name]) if project else data

        if settings["version"] == 2:
            # Validate all names before exposing any bytes. Keep one bounded
            # payload in memory, even for a large multi-file output contract.
            outputs = {
                name: hashlib.sha256(validated(name)).hexdigest()
                for name in project or settings["outputs"]
            }
        with _directory(self.shared) as target:
            with contextlib.suppress(FileExistsError):
                os.mkdir("outputs", mode=0o755, dir_fd=target)
            fd = os.open("outputs", _DIRECTORY_FLAGS, dir_fd=target)
            try:
                if os.fstat(fd).st_uid == os.geteuid():
                    os.fchmod(fd, 0o755)
                for name in project or settings["outputs"]:
                    data = validated(name)
                    digest = hashlib.sha256(data).hexdigest()
                    if outputs.get(name, digest) != digest:
                        raise ValueError("Output changed during publication")
                    _write(fd, name, data)
                    outputs[name] = digest
            finally:
                os.close(fd)
        return outputs
