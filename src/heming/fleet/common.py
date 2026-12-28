"""Shared fleet text and file handling. No service or runtime dependencies."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from jinja2 import StrictUndefined, TemplateError
from jinja2.sandbox import SandboxedEnvironment

_JINJA = SandboxedEnvironment(
    undefined=StrictUndefined, keep_trailing_newline=True, autoescape=False
)
_RECORD = "provenance/manifest.yaml"
_SECRET = re.compile(
    r"(secret|password|api[_-]?key|(?:access|auth|refresh)[_-]?token|^token$|private[_-]?key|proxy|credential(?!_ref))",
    re.IGNORECASE,
)


class _Loader(yaml.SafeLoader):  # type: ignore[misc]
    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        result = super().construct_mapping(node, deep=deep)
        if len(result) != len(node.value):
            raise ValueError(
                f"duplicate mapping key at line {node.start_mark.line + 1}"
            )
        return result


def parse_yaml(text: str) -> dict[str, Any]:
    """Decode a single YAML or JSON mapping without constructor extensions.

    Parameters
    ----------
    text : str
        UTF-8 YAML or JSON document text.

    Returns
    -------
    dict of str to Any
        Decoded top-level mapping with string keys.
    """
    try:
        data = yaml.load(text, Loader=_Loader)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ValueError("invalid YAML" + where) from None
    if not isinstance(data, dict) or not all(isinstance(k, str) for k in data):
        raise ValueError("expected a mapping with string keys")
    return data


def read_yaml(path: Path) -> dict[str, Any]:
    """Read a UTF-8 fleet document and identify the source of parsing errors.

    Parameters
    ----------
    path : Path
        File path to read and decode.

    Returns
    -------
    dict of str to Any
        Decoded YAML mapping.
    """
    try:
        return parse_yaml(path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        detail = exc.strerror if isinstance(exc, OSError) else str(exc)
        raise ValueError(f"{path.name}: {detail}") from None


def yaml_bytes(value: Any) -> bytes:
    """Serialize portable YAML while preserving declaration order.

    Parameters
    ----------
    value : Any
        YAML-serializable object.

    Returns
    -------
    bytes
        UTF-8 encoded YAML text.
    """
    return yaml.safe_dump(value, allow_unicode=True, sort_keys=False).encode()


def write_yaml(path: Path, mapping: Mapping[str, Any]) -> None:
    """Atomically write one generated YAML document.

    Parameters
    ----------
    path : Path
        Target file path.
    mapping : Mapping of str to Any
        Mapping to serialize and atomically install.
    """
    body = yaml_bytes(dict(mapping))
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as temp:
        candidate = Path(temp) / "document"
        candidate.write_bytes(body)
        candidate.replace(path)


def render(text: str, context: Mapping[str, Any]) -> str:
    """Evaluate one plain-text Jinja2 template exactly once.

    Parameters
    ----------
    text : str
        Template source text.
    context : Mapping of str to Any
        Template variable mapping.

    Returns
    -------
    str
        Rendered text output.
    """
    try:
        return _JINJA.from_string(text).render(context)
    except TemplateError as exc:
        raise ValueError(f"Jinja2: {exc}") from None


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_revision(data: Mapping[str, object]) -> str:
    """Compute a canonical SHA-256 digest of a JSON mapping, excluding ``revision``.

    Parameters
    ----------
    data : Mapping of str to object
        JSON-serializable mapping to hash canonically.

    Returns
    -------
    str
        Lowercase hexadecimal SHA-256 digest.
    """
    payload = {k: v for k, v in data.items() if k != "revision"}
    return hashlib.sha256(
        json.dumps(
            payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


def _public_arguments(value: Any) -> Any:
    if isinstance(value, Mapping):
        result = {}
        for key, item in value.items():
            if _SECRET.search(str(key)) or key in {
                "prompt_overlays",
                "persona_overrides",
                "persona_arguments",
                "agent_guides",
                "agent_guidance",
                "guidance",
            }:
                continue
            public = _public_arguments(item)
            # A name by itself can disclose that a worker has a private override.
            if isinstance(item, Mapping) and item and not public:
                continue
            result[key] = public
        return result
    if isinstance(value, list):
        return [_public_arguments(item) for item in value]
    if isinstance(value, str) and re.search(r"://[^/\s]+@", value):
        return "[redacted]"
    return value


def inventory(
    root: Path, *, inputs: bool = False, frozen: bool = False
) -> dict[str, str]:
    """Fingerprint regular fleet files without entering native or private trees.

    Parameters
    ----------
    root : Path
        Material directory root to walk.
    inputs : bool, optional
        Exclude dotfiles, tools, and secret-named files when fingerprinting sources.
    frozen : bool, optional
        Exclude the provenance manifest itself when verifying frozen snapshots.

    Returns
    -------
    dict of str to str
        Sorted mapping from POSIX relative paths to SHA-256 hex digests.
    """
    if not root.is_dir() or root.is_symlink():
        raise ValueError("expected a material directory")
    items: dict[str, str] = {}
    for directory, dirs, files in os.walk(root):
        for name in sorted(dirs + files):
            path = Path(directory) / name
            key = path.relative_to(root).as_posix()
            if inputs and (name.startswith(".") or _SECRET.search(name)):
                if name in dirs:
                    dirs.remove(name)
                continue
            if path.is_symlink():
                raise ValueError(f"unsupported symbolic link: {key}")
            if frozen and key == _RECORD:
                continue
            if name in dirs:
                if (not frozen and key in ("houmao", "provenance")) or (
                    inputs and key == "tools"
                ):
                    dirs.remove(name)
                continue
            if not path.is_file():
                raise ValueError(f"unsupported file: {key}")
            items[key] = _digest(path.read_bytes())
    return dict(sorted(items.items()))


def verify_inventory(source: Path) -> None:
    """Refuse changed, missing or unrecognised frozen inputs.

    Parameters
    ----------
    source : Path
        Frozen inputs directory containing ``provenance/manifest.yaml``.
    """
    record = source / _RECORD
    if record.is_symlink() or record.parent.is_symlink():
        raise ValueError("redirected snapshot record")
    data = read_yaml(record).get("freeze")
    if not isinstance(data, dict) or data.get("outputs") != inventory(
        source, frozen=True
    ):
        raise ValueError("frozen input integrity check failed")


def compare(root: Path, other: Path | None = None) -> dict[str, list[str]]:
    """Compare two material directories or report drift from initial file hashes.

    Parameters
    ----------
    root : Path
        Primary material directory.
    other : Path or None, optional
        Optional second material directory to compare against ``root``.

    Returns
    -------
    dict of str to list of str
        Mapping with ``added``, ``removed``, and ``changed`` relative paths.
    """
    if other is None:
        manifest = read_yaml(root / _RECORD)
        previous = next(
            (
                manifest[s]["outputs"]
                for s in ("bind", "specialize", "freeze")
                if s in manifest
            ),
            None,
        )
        if not isinstance(previous, dict):
            raise ValueError(
                "no generation baseline, supply another material directory"
            )
        current = inventory(root)
    else:
        previous, current = inventory(root), inventory(other)
    return {
        "added": sorted(current.keys() - previous.keys()),
        "removed": sorted(previous.keys() - current.keys()),
        "changed": sorted(
            k for k in current.keys() & previous.keys() if previous[k] != current[k]
        ),
    }


def _safe_key(key: str) -> None:
    path = Path(key)
    if (
        not path.parts
        or path.is_absolute()
        or ".." in path.parts
        or path.as_posix() != key
        or path.parts[0] in {"houmao", "provenance", ".git"}
    ):
        raise ValueError(f"unsafe output member: {key}")


def check_destination(target: Path) -> None:
    """Keep authoring writes out of snapshots, registries and native projects.

    Parameters
    ----------
    target : Path
        Destination file or directory path to verify before mutation.
    """
    dest = target.absolute()
    if (
        dest.resolve() != dest
        or dest == Path.home()
        or Path.cwd().resolve().is_relative_to(dest)
    ):
        raise ValueError("unsafe or redirected destination")
    for parent in (dest, *dest.parents):
        if parent.name in (".houmao", "houmao-registry") or (
            parent.name == "houmao" and (parent / ".houmao").is_dir()
        ):
            raise ValueError("native project and registry are managed by Houmao")
        record = parent / _RECORD
        if record.is_symlink() or record.parent.is_symlink():
            raise ValueError("redirected generation record")
        if record.is_file():
            if "freeze" in read_yaml(record):
                raise ValueError("frozen inputs cannot be replaced")
            if dest.is_relative_to(record.parent) or dest.is_relative_to(
                parent / "houmao"
            ):
                raise ValueError("protected project or generation record")


def _replaceable(output: Path, stage: str) -> None:
    if stage == "freeze":
        raise ValueError("frozen inputs cannot be replaced")
    if any(
        (output / key).exists()
        for key in (".git", "runs", "tools", "inputs", "houmao", "houmao-registry")
    ):
        raise ValueError("replacement would affect other stages or native state")
    if stage == "bind":
        # A binding directory can hold operator or runtime state outside our ownership.
        manifest = read_yaml(output / _RECORD)
        if "prepare" in manifest or "bind" not in manifest:
            raise ValueError("only an unprepared binding can be replaced")
        if inventory(output).keys() - manifest["bind"]["outputs"].keys():
            raise ValueError("binding contains unrelated files")


def publish(
    output: Path,
    files: dict[str, bytes],
    *,
    source: Path | None = None,
    force: bool = False,
    dry_run: bool = False,
    stage: str,
    arguments: dict[str, Any] | None = None,
    system_skills: dict[str, dict[str, str]] | None = None,
    guidance_binding_sha256: str | None = None,
) -> dict[str, Any]:
    """Publish one generated tree, with a rollback on a failed directory swap.

    Parameters
    ----------
    output, files
        Destination directory and portable relative file names with encoded contents.
    source
        Material directory that must remain independent from the output.
    force, dry_run
        Replace an existing editable stage or only describe the planned operation.
    system_skills
        Selected versions and digests at the time of publication.
    guidance_binding_sha256
        Optional public digest of the operator's protected per-worker binding.
    stage, arguments
        Transformation and resolved operator selections for the generation record.

    Returns
    -------
    dict
        The selected operation and files, without input values.
    """
    dest = output.absolute()
    check_destination(dest)
    if stage in ("bind", "freeze") and dest.name == "guidance":
        raise ValueError("output overlaps protected guidance")
    if source is not None:
        origin = source.resolve(strict=True)
        if dest.is_relative_to(origin) or origin.is_relative_to(dest):
            raise ValueError("source and output overlap")
        if stage == "bind" and dest.is_relative_to(origin.parent / "guidance"):
            raise ValueError("binding overlaps protected guidance")
    exists = dest.exists()
    if exists and not dest.is_dir():
        raise ValueError("expected a directory destination")
    if exists and any(dest.iterdir()):
        if not force:
            raise ValueError(
                "destination not empty, choose a new target or use --force for editable output"
            )
        _replaceable(dest, stage)
        if not any((dest / key).is_file() for key in files):
            raise ValueError("destination is not the selected editable stage")
    for key in files:
        _safe_key(key)
    plan: dict[str, Any] = {"stage": stage, "dry_run": dry_run, "files": sorted(files)}
    if guidance_binding_sha256 is not None:
        if stage != "bind" or not re.fullmatch("[a-f0-9]{64}", guidance_binding_sha256):
            raise ValueError("invalid guidance binding digest")
        plan["guidance_binding_sha256"] = guidance_binding_sha256
    if dry_run:
        return plan
    result = dict(files)
    if stage in ("specialize", "bind", "freeze"):
        # A frozen stage already excludes private sources. Include every
        # frozen byte, even if a class name happens to contain "proxy".
        sources = {}
        if source is not None:
            sources = inventory(source, frozen=stage == "bind", inputs=stage != "bind")
        if stage == "freeze":
            # Editable task paths and private migration evidence stay with the operator.
            sources = {key: digest for key, digest in sources.items() if key in files}
        record: dict[str, Any] = {
            "source": str(source.resolve()) if source and stage != "freeze" else None,
            "sources": sources,
            "arguments": _public_arguments(arguments or {}),
            "tool_version": version("heming"),
            "timestamp": datetime.now(UTC).isoformat(),
            "outputs": {k: _digest(v) for k, v in sorted(files.items())},
        }
        if system_skills is not None:
            record["system_skills"] = system_skills
        if guidance_binding_sha256 is not None:
            record["guidance_binding_sha256"] = guidance_binding_sha256
        result[_RECORD] = yaml_bytes({stage: record})
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".fleet-", dir=dest.parent) as temporary:
        draft = Path(temporary) / "draft"
        draft.mkdir()
        for key, content in result.items():
            path = draft / key
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        previous = Path(temporary) / "previous"
        if exists:
            dest.rename(previous)
        try:
            draft.rename(dest)
        except OSError:
            if exists:
                previous.rename(dest)
            raise
    return plan
