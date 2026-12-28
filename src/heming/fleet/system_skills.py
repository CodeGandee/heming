"""Portable system skill identities, plugin augmentation, and bundle validation."""

from __future__ import annotations

import hashlib
import os
import posixpath
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from urllib.parse import unquote, urlsplit

import yaml  # type: ignore[import-untyped]

from heming.plugins import PluginRegistry, SkillFragment, get_registry

from .common import parse_yaml, read_yaml

HARNESS = "heming-agent-harness"
OPERATIONS = ("start", "discover", "check", "how", "use", "recover", "help")
_NAME = re.compile(r"heming-[a-z0-9]+(?:-[a-z0-9]+)*")
_RELEASE = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
_LINK = re.compile(r"\]\(\s*<?([^>\s)]+)|^\s*\[[^\]]+\]:\s*<?([^>\s]+)", re.MULTILINE)


@dataclass(frozen=True)
class Bundle:
    """One validated system skill.

    Attributes
    ----------
    name, description, version
        Identity, invocation trigger and last reviewed release.
    files, digest
        Complete immutable tree and its length-delimited SHA-256 digest.
    operations, dependencies
        Local command pages and declared required tools.
    """

    name: str
    description: str
    version: str
    files: Mapping[str, bytes]
    digest: str
    operations: tuple[str, ...]
    dependencies: tuple[str, ...]


def check_version(
    component: str, declared: object, release: str
) -> list[dict[str, str]]:
    """Return compatible drift diagnostics or reject an unverifiable release.

    Parameters
    ----------
    component, declared, release
        Component identifier or relative path, observed value and installed release.

    Returns
    -------
    list of dict of str to str
        A single warning for compatible version drift, otherwise empty.
    """
    if not _RELEASE.fullmatch(release):
        raise ValueError(f"invalid infrastructure release {release!r}")
    if not isinstance(declared, str) or not _RELEASE.fullmatch(declared):
        raise ValueError(
            f"{component}: invalid or missing version, expected {release}. Inspect and migrate"
        )
    if declared == release:
        return []
    if declared.split(".")[0] != release.split(".")[0]:
        raise ValueError(
            f"{component}: observed {declared}, expected {release}. Run migrate before deployment"
        )
    return [
        {
            "component": component,
            "path": component,
            "expected": release,
            "observed": declared,
            "severity": "warning",
            "remediation": "Review the installed original and reconcile local edits",
        }
    ]


def tree_digest(files: Mapping[str, bytes]) -> str:
    """Return a SHA-256 digest over sorted relative names and exact bytes.

    Parameters
    ----------
    files : Mapping of str to bytes
        Relative POSIX paths mapped to raw file contents.

    Returns
    -------
    str
        Lowercase SHA-256 hexadecimal digest.
    """
    hasher = hashlib.sha256()
    for key, content in sorted(files.items()):
        for field in (key.encode(), content):
            hasher.update(len(field).to_bytes(8, "big"))
            hasher.update(field)
    return hasher.hexdigest()


def _frontmatter(content: bytes, name: str) -> tuple[str, str, tuple[str, ...]]:
    lines = content.decode().splitlines()
    if not lines or lines[0] != "---" or "---" not in lines[1:]:
        raise ValueError("missing YAML frontmatter")
    header = "\n".join(lines[1 : lines.index("---", 1)])
    data = parse_yaml(header)
    if data.get("name") != name:
        raise ValueError("name must match the directory")
    description = data.get("description")
    if (
        not isinstance(description, str)
        or not description.startswith("Use when ")
        or not description[9:].strip()
    ):
        raise ValueError("expected a 'Use when' description")
    metadata = data.get("metadata")
    if not isinstance(metadata, dict) or "version" not in metadata:
        raise ValueError("missing metadata.version, migrate before deployment")
    declared_version = metadata.get("version")
    root = yaml.compose(header, Loader=yaml.SafeLoader)
    quoted = any(
        k.value == "version"
        and isinstance(v, yaml.ScalarNode)
        and v.style in ("'", '"')
        for key, value in root.value
        if key.value == "metadata"
        for k, v in value.value
    )
    if (
        not quoted
        or not isinstance(declared_version, str)
        or not _RELEASE.fullmatch(declared_version)
    ):
        raise ValueError(
            "metadata.version must be a quoted MAJOR.MINOR.PATCH, migrate before deployment"
        )
    dependencies = metadata.get("dependencies", [])
    if not isinstance(dependencies, list) or not all(
        isinstance(d, str) and d.strip() for d in dependencies
    ):
        raise ValueError("metadata.dependencies must list names")
    return description, declared_version, tuple(dependencies)


def _links(key: str, content: bytes, files: Mapping[str, bytes]) -> set[str]:
    links = set()
    for match in _LINK.finditer(content.decode()):
        url = urlsplit(match[1] or match[2])
        if url.scheme in {"https", "http", "mailto"}:
            continue
        path = unquote(url.path)
        target = (
            posixpath.normpath(posixpath.join(posixpath.dirname(key), path))
            if path
            else key
        )
        if url.scheme or url.netloc or target not in files:
            raise ValueError(f"{key}: broken or escaping local link {target}")
        links.add(target)
    return links


def validate_bundle(name: str, files: Mapping[str, bytes]) -> Bundle:
    """Validate one complete in-memory tree before publication or use.

    Parameters
    ----------
    name, files
        Skill directory name and all relative POSIX file names with their bytes.

    Returns
    -------
    Bundle
        Independent immutable snapshot of the supplied tree.
    """
    if not _NAME.fullmatch(name) or "SKILL.md" not in files:
        raise ValueError(f"{name}: invalid system skill name or missing SKILL.md")
    try:
        description, declared_version, dependencies = _frontmatter(
            files["SKILL.md"], name
        )
        entry_links = _links("SKILL.md", files["SKILL.md"], files)
    except ValueError as exc:
        raise ValueError(f"{name}/SKILL.md: {exc}") from None
    commands = []
    seen: set[str] = set()
    for key, body in sorted(files.items()):
        path = PurePosixPath(key)
        if (
            not path.parts
            or path.is_absolute()
            or key != path.as_posix()
            or "\\" in key
            or not key.isprintable()
            or any(p.startswith(".") for p in path.parts)
            or key.casefold() in seen
            or any(p.as_posix() in files for p in path.parents)
            or path.suffix.lower() in {".j2", ".pem", ".key", ".p12"}
            or path.stem.lower()
            in {"credentials", "secrets", "private", "auth", "persona", "proxy"}
        ):
            raise ValueError(f"{name}: unsafe system skill file {key}")
        seen.add(key.casefold())
        if path.name.lower() == "skill.md" and key != "SKILL.md":
            raise ValueError(f"{name}/{key}: ambiguous entrypoint")
        for i, part in enumerate(path.parts):
            if part == "subskills":
                main = "/".join((*path.parts[: i + 2], "SKILL-MAIN.md"))
                if i + 2 >= len(path.parts) or main not in files:
                    raise ValueError(f"{name}/{key}: missing subskill SKILL-MAIN.md")
        if path.name == "SKILL-MAIN.md" and path.parent.parent.name != "subskills":
            raise ValueError(f"{name}/{key}: unscoped subskill")
        if key != "SKILL.md" and path.suffix.lower() == ".md":
            try:
                _links(key, body, files)
            except ValueError as exc:
                raise ValueError(f"{name}/{key}: {exc}") from None
            if path.parent.as_posix() == "commands":
                commands.append(path.stem)
    if name == HARNESS:
        for operation in OPERATIONS:
            if f"commands/{operation}.md" not in entry_links:
                raise ValueError(
                    f"{name}/SKILL.md: missing operation link commands/{operation}.md"
                )
    return Bundle(
        name,
        description,
        declared_version,
        MappingProxyType(dict(files)),
        tree_digest(files),
        tuple(commands),
        dependencies,
    )


def _fragment_title(content: bytes, fallback: str) -> str:
    for line in content.decode("utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            title = stripped[2:].strip()
            if title:
                return title
    return fallback.replace("-", " ").replace("_", " ").title()


def _facility_question(summary: str, topic: str) -> str:
    cleaned = " ".join(summary.split())
    if not cleaned:
        return f"How can I use {topic}?"
    if not cleaned.endswith("?"):
        cleaned = cleaned.rstrip(".") + "?"
    return cleaned


def augment_harness_bundle(
    bundle: Bundle,
    fragments: Sequence[SkillFragment] | None = None,
    *,
    registry: PluginRegistry | None = None,
) -> Bundle:
    """Merge ``FacilityPlugin`` skill fragments into ``heming-agent-harness``.

    Parameters
    ----------
    bundle : Bundle
        Base validated ``heming-agent-harness`` bundle.
    fragments : sequence of SkillFragment or None, optional
        Explicit fragments to mount. When ``None``, loads fragments from
        ``registry`` (or the global :class:`PluginRegistry`).
    registry : PluginRegistry or None, optional
        Optional registry override used when ``fragments`` is ``None``.

    Returns
    -------
    Bundle
        Re-validated bundle including contributed facility pages and updated
        ``references/facilities.md`` index rows.
    """
    selected = (
        list(fragments)
        if fragments is not None
        else (registry or get_registry()).facility_skill_fragments()
    )
    if not selected:
        return bundle
    if bundle.name != HARNESS:
        raise ValueError(f"facility fragments only augment {HARNESS}")

    updated = dict(bundle.files)
    index_rows: list[str] = []
    for fragment in selected:
        rel = fragment.relative_path.strip()
        path = PurePosixPath(rel)
        if not rel or path.is_absolute() or ".." in path.parts or "\\" in rel:
            raise ValueError(f"unsafe plugin skill fragment path: {rel!r}")
        mounted = f"references/{rel}" if rel.startswith("facilities/") else rel
        if mounted in updated:
            raise ValueError(
                f"plugin skill fragment collides with existing file: {mounted}"
            )
        updated[mounted] = fragment.content
        mounted_path = PurePosixPath(mounted)
        if (
            mounted_path.parent.as_posix() == "references/facilities"
            and mounted_path.suffix.lower() == ".md"
        ):
            topic = mounted_path.stem
            question = _facility_question(fragment.facility_summary, topic)
            title = _fragment_title(fragment.content, topic)
            index_rows.append(
                f"| `{topic}` | {question} | [{title}](facilities/{mounted_path.name}) |"
            )

    if index_rows and "references/facilities.md" in updated:
        base_index = updated["references/facilities.md"].decode("utf-8").rstrip("\n")
        updated["references/facilities.md"] = (
            base_index + "\n" + "\n".join(index_rows) + "\n"
        ).encode("utf-8")

    return validate_bundle(bundle.name, updated)


def read_bundle(path: Path) -> Bundle:
    """Read one complete directory, rejecting links and special files.

    Parameters
    ----------
    path : Path
        Directory containing ``SKILL.md`` and supporting skill files.

    Returns
    -------
    Bundle
        Validated immutable skill bundle.
    """
    if path.resolve() != path.absolute() or not path.is_dir():
        raise ValueError(f"{path.name}: missing or redirected system skill")
    files: dict[str, bytes] = {}

    def failed(exc: OSError) -> None:
        raise exc

    for parent, dirs, children in os.walk(path, onerror=failed):
        for child in dirs + children:
            item = Path(parent) / child
            key = item.relative_to(path).as_posix()
            if item.is_symlink() or not (item.is_file() or item.is_dir()):
                raise ValueError(
                    f"{path.name}/{key}: redirected or non-regular skill member"
                )
            if item.is_file():
                files[key] = item.read_bytes()
    return validate_bundle(path.name, files)


def baseline_digest(source: Path, name: str) -> str | None:
    """Return the recorded catalog digest, or unknown for direct materials.

    Parameters
    ----------
    source : Path
        Specialization directory containing optional ``provenance/manifest.yaml``.
    name : str
        System skill name.

    Returns
    -------
    str or None
        Recorded baseline SHA-256 digest when present.
    """
    record = source / "provenance/manifest.yaml"
    if record.parent.is_symlink() or record.is_symlink():
        raise ValueError("redirected generation record")
    if not record.is_file():
        return None
    value: object = read_yaml(record)
    for field in ("specialize", "system_skills", name, "digest"):
        if not isinstance(value, dict):
            return None
        value = value.get(field)
    return (
        value
        if isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)
        else None
    )
