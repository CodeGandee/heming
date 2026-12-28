"""Manage persona documents at explicit local file paths."""

from __future__ import annotations

import fcntl
import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import mkstemp

import yaml  # type: ignore[import-untyped]

from ._documents import (
    JSONObject,
    PersonaError,
    _encode_persona,
    parse_persona,
    validate_persona,
)


def _regular_mode(path: Path) -> int:
    mode = path.lstat().st_mode
    if not stat.S_ISREG(mode):
        raise PersonaError(f"{path} must be a regular file")
    return stat.S_IMODE(mode)


@contextmanager
def _lock_directory(directory: Path) -> Iterator[None]:
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def _publish(path: Path, document: object, *, replace: bool) -> None:
    payload = _encode_persona(validate_persona(document))
    with _lock_directory(path.parent):
        mode = _regular_mode(path) if replace else None
        descriptor, name = mkstemp(dir=path.parent, prefix=".heming-persona-")
        temporary = Path(name)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as file:
                file.write(payload)
                file.flush()
                if mode is not None:
                    os.fchmod(file.fileno(), mode)
                os.fsync(file.fileno())
            if replace:
                os.replace(temporary, path)
            else:
                os.link(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def create_persona(path: str | os.PathLike[str], document: object) -> None:
    """Create a validated persona file at an unused path.

    Parameters
    ----------
    path : str or path-like
        File path in an existing directory.
    document : object
        Complete decoded persona JSON.

    Raises
    ------
    FileExistsError
        If the path is occupied.
    PersonaError
        If the document is invalid.
    OSError
        If the file cannot be created.
    """
    _publish(Path(path), document, replace=False)


def read_persona(path: str | os.PathLike[str]) -> JSONObject:
    """Read and validate a persona JSON file.

    Parameters
    ----------
    path : str or path-like
        Path to a regular file containing UTF-8 persona JSON.

    Returns
    -------
    JSONObject
        The complete document, including any wrapper and metadata.

    Raises
    ------
    PersonaError
        If the target is not a regular file or the document is invalid.
    OSError
        If the file cannot be read.
    """
    target = Path(path)
    _regular_mode(target)
    try:
        return parse_persona(target.read_bytes())
    except PersonaError as error:
        raise PersonaError(f"{target}: {error}") from error


def load_persona(path: str | os.PathLike[str]) -> JSONObject:
    """Read and validate a persona file encoded as JSON or YAML.

    Parameters
    ----------
    path : str or path-like
        Path to a regular ``.json``, ``.yaml``, or ``.yml`` persona file.

    Returns
    -------
    JSONObject
        The complete validated document, including any wrapper and metadata.

    Raises
    ------
    PersonaError
        If the target is not a regular file or cannot be parsed as a valid persona.
    OSError
        If the file cannot be read.
    """
    target = Path(path)
    _regular_mode(target)
    raw = target.read_bytes()
    if target.suffix.lower() in {".yaml", ".yml"}:
        try:
            text = raw.decode("utf-8")
            decoded = yaml.safe_load(text)
            return validate_persona(decoded)
        except UnicodeDecodeError as error:
            raise PersonaError(f"{target}: Invalid UTF-8 at byte {error.start}") from error
        except yaml.YAMLError as error:
            raise PersonaError(f"{target}: Invalid YAML: {error}") from error
        except PersonaError as error:
            raise PersonaError(f"{target}: {error}") from error
    try:
        return parse_persona(raw)
    except PersonaError as error:
        raise PersonaError(f"{target}: {error}") from error


def update_persona(path: str | os.PathLike[str], document: object) -> None:
    """Replace an existing file with a complete validated persona.

    Parameters
    ----------
    path : str or path-like
        Path to an existing regular file.
    document : object
        Complete replacement persona JSON, already decoded.

    Raises
    ------
    PersonaError
        If the target is not a regular file or the replacement is invalid.
    OSError
        If the file cannot be replaced, including when the target is missing.
    """
    _publish(Path(path), document, replace=True)


def delete_persona(path: str | os.PathLike[str]) -> None:
    """Remove an existing persona file, including a malformed one.

    Parameters
    ----------
    path : str or path-like
        Path to the regular file to delete.

    Raises
    ------
    PersonaError
        If the target is not a regular file.
    OSError
        If the file cannot be removed, including when the target is missing.
    """
    target = Path(path)
    with _lock_directory(target.parent):
        _regular_mode(target)
        target.unlink()
