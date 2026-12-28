"""Operator-owned guidance sources and content-addressed handoff files."""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from typing import Any

from .common import check_destination, parse_yaml, yaml_bytes
from .guidance_composition import (
    AgentGuide,
    guidance_directory,
    parse_base,
    parse_layer,
)
from .material_models import FrozenFleetSpec, GuidanceCatalogIndex


def _guidance_path(inputs: Path, digest: str) -> Path:
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("invalid protected guidance digest")
    directory = inputs.absolute().parent / "guidance"
    if ".." in directory.parts or directory == inputs.absolute():
        raise ValueError("redirected or overlapping protected guidance directory")
    return directory / f"{digest}.yaml"


def _check_directory(fd: int) -> None:
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("expected operator-only guidance directory")


def _read(directory: int, name: str, digest: str) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o077
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
        ):
            raise ValueError("expected operator-only guidance file without redirection")
        data = stream.read()
    if sha256(data).hexdigest() != digest:
        raise ValueError("protected guidance digest mismatch")
    return data


def read_protected_guidance(inputs: Path, digest: str) -> bytes:
    """Read one protected object by digest, verifying ownership and file identity.

    Parameters
    ----------
    inputs : Path
        Public inputs path whose sibling holds private objects.
    digest : str
        Lowercase SHA-256 hex digest recorded by a verified selection.

    Returns
    -------
    bytes
        The exact original content.
    """
    path = _guidance_path(inputs, digest)
    try:
        with guidance_directory(path.parent) as directory:
            _check_directory(directory)
            return _read(directory, path.name, digest)
    except OSError:
        raise ValueError(
            "missing, redirected or unreadable operator-only guidance"
        ) from None


def publish_guidance_file(directory: int, name: str, data: bytes) -> None:
    """Publish an owner-only file without replacing an existing destination.

    Parameters
    ----------
    directory : int
        Verified parent directory descriptor.
    name, data
        Destination filename and exact bytes for publication.

    Raises
    ------
    FileExistsError
        A file already occupies the destination.
    """
    if not name or name in (".", "..") or Path(name).name != name:
        raise ValueError("expected a guidance filename")
    tmp = f".guidance-{token_hex(16)}"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
    fd = os.open(tmp, flags, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as staged:
            staged.write(data)
            staged.flush()
            os.fsync(staged.fileno())
        os.link(
            tmp,
            name,
            src_dir_fd=directory,
            dst_dir_fd=directory,
            follow_symlinks=False,
        )
    finally:
        os.unlink(tmp, dir_fd=directory)


def protect_guidance(inputs: Path, digest: str, data: bytes, *, dry_run: bool) -> None:
    """Store an immutable object privately before publishing its public reference.

    Parameters
    ----------
    inputs : Path
        Public inputs path whose sibling holds private objects.
    digest, data
        Expected content identity and exact bytes.
    dry_run : bool
        Verify the destination and any existing content without writing.
    """
    path = _guidance_path(inputs, digest)
    if sha256(data).hexdigest() != digest:
        raise ValueError("protected guidance digest mismatch")
    check_destination(path)
    if dry_run and not path.parent.exists():
        return
    with guidance_directory(path.parent, create=not dry_run) as directory:
        _check_directory(directory)
        try:
            _read(directory, path.name, digest)
            return
        except FileNotFoundError:
            if dry_run:
                return
        try:
            publish_guidance_file(directory, path.name, data)
        except FileExistsError:
            pass
        _read(directory, path.name, digest)


@dataclass(frozen=True)
class FrozenCatalog:
    """Verified task and layer bytes, independent of the authoring checkout.

    Attributes
    ----------
    base
        Operator source label and original task bytes.
    guides
        All named guide selections pinned at freeze.
    """

    base: tuple[str, bytes]
    guides: dict[str, AgentGuide]
    _sources: dict[str, bytes]

    def layers(self, name: str | None) -> list[tuple[str, bytes]]:
        """Return the selected sources in merge order, including the final patch.

        Parameters
        ----------
        name : str or None
            Selected guide, or no guide for an omitted or explicit opt-out.

        Returns
        -------
        list of tuple of (str, bytes)
            Ordered layer paths and raw bytes.
        """
        if name is None or name == "none":
            return []
        if name not in self.guides:
            raise ValueError("unknown agent guidance selection")
        return [(path, self._sources[path]) for path in self.guides[name].paths]

    @classmethod
    def load(cls, inputs: Path, fleet: FrozenFleetSpec) -> FrozenCatalog:
        """Recover only the content identified by the public snapshot.

        Parameters
        ----------
        inputs, fleet
            Verified frozen inventory and its public selection.

        Returns
        -------
        FrozenCatalog
            Verified guidance sources loaded from operator-only storage.
        """
        digest = fleet.task.guidance_sha256
        original = read_protected_guidance(inputs, digest)
        base = parse_base(original)
        if fleet.guidance_catalog_sha256 is None:
            if base.schema_version != 1:
                raise ValueError("missing protected guidance catalog reference")
            return cls(("guidance.yaml", original), {}, {})
        raw = read_protected_guidance(inputs, fleet.guidance_catalog_sha256)
        try:
            index = GuidanceCatalogIndex.model_validate(parse_yaml(raw.decode()))
        except ValueError:
            raise ValueError("invalid protected guidance catalog") from None
        if index.base_sha256 != digest:
            raise ValueError("protected guidance catalog and task do not match")
        sources = {}
        for path, identity in index.sources.items():
            content = read_protected_guidance(inputs, identity)
            parse_layer(content)
            sources[path] = content
        return cls((index.base, original), index.agent_guides, sources)


def separate_guidance(
    fleet: dict[str, Any], files: dict[str, bytes]
) -> dict[str, bytes]:
    """Replace private selections in a pending snapshot with their digests.

    Parameters
    ----------
    fleet, files
        Validated editable specification and selected files, updated in place.

    Returns
    -------
    dict of str to bytes
        Private objects indexed by digest, with shared layers stored once.
    """
    base = fleet["task"].pop("guidance")
    original = files.pop(base)
    digest = sha256(original).hexdigest()
    fleet["task"]["guidance_sha256"] = digest
    private = {digest: original}
    guides = fleet.pop("agent_guides", {})
    if guides or parse_base(original).schema_version == 2:
        sources = {}
        for raw in guides.values():
            for path in AgentGuide.model_validate(raw).paths:
                if path not in sources:
                    content = files.pop(path)
                    identity = sha256(content).hexdigest()
                    sources[path] = identity
                    private[identity] = content
        index = GuidanceCatalogIndex.model_validate(
            {
                "base": base,
                "base_sha256": digest,
                "agent_guides": guides,
                "sources": sources,
            }
        )
        raw_index = yaml_bytes(index.model_dump(exclude_unset=True))
        identity = sha256(raw_index).hexdigest()
        private[identity] = raw_index
        fleet["guidance_catalog_sha256"] = identity
    if any(sha256(data).hexdigest() in private for data in files.values()):
        raise ValueError("private guidance duplicated in a public material")
    return private
