"""Build and deploy non-editable Heming core, manager, and plugin wheels."""

from __future__ import annotations

import argparse
import configparser
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from email.parser import BytesParser
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit
from urllib.request import urlopen
from zipfile import ZipFile

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_WHEELS_DIR_NAME = "wheels"
CORE_DISTRIBUTION = "heming"
MANAGERS: tuple[str, ...] = (
    "heming-fleet-mgr",
    "heming-host-mgr",
    "heming-run-mgr",
    "heming-support-mgr",
)
SUPPORTED_PLATFORMS: frozenset[str] = frozenset({"linux-64", "linux-aarch64"})

_SECTION_HEADER_RE = re.compile(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$")
_KEY_ASSIGN_RE = re.compile(r'^\s*("([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_.-]+))\s*=')
_SEMVER_RE = re.compile(r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}")


@dataclass(frozen=True)
class DeployedWheel:
    """Metadata recorded for one wheel built and deployed into a workspace.

    Attributes
    ----------
    distribution
        Canonical PEP 503 distribution name (lowercase, hyphen-normalized).
    source_dir
        Host source directory from which the wheel was built.
    wheel_filename
        Filename of the built ``.whl`` archive inside the workspace wheelhouse.
    relative_path
        Relative non-editable wheel path written into ``pixi.toml``.
    sha256
        Hex-encoded SHA-256 digest of the built wheel file.
    """

    distribution: str
    source_dir: str
    wheel_filename: str
    relative_path: str
    sha256: str


@dataclass(frozen=True)
class DeploymentReceipt:
    """Structured result of a workspace wheelhouse deployment run.

    Attributes
    ----------
    workspace
        Resolved workspace root containing ``pixi.toml``.
    pixi_manifest
        Path to the updated ``pixi.toml``.
    wheels_dir
        Path to the workspace-local wheelhouse directory.
    deployed
        Wheels built and written into ``pixi.toml``.
    pruned_wheels
        Superseded wheel filenames removed from ``wheels_dir``.
    pixi_lock_sha256
        SHA-256 digest of ``<workspace>/pixi.lock`` if present after deployment.
    installed
        Whether ``pixi install`` was executed.
    dry_run
        Whether the invocation ran without modifying files or executing tools.
    """

    workspace: str
    pixi_manifest: str
    wheels_dir: str
    deployed: list[DeployedWheel]
    pruned_wheels: list[str]
    pixi_lock_sha256: str | None
    installed: bool
    dry_run: bool


def normalize_distribution_name(name: str) -> str:
    """Normalize a Python distribution name per PEP 503 (lowercase, hyphenated)."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def wheel_distribution_prefix(name: str) -> str:
    """Return the normalized wheel filename prefix per PEP 427."""
    return re.sub(r"[-_.]+", "_", name.strip()).lower()


def read_distribution_name(package_dir: Path) -> str:
    """Read and normalize ``[project].name`` from a package's ``pyproject.toml``."""
    manifest = package_dir / "pyproject.toml"
    if not manifest.is_file():
        raise FileNotFoundError(f"Missing pyproject.toml in {package_dir}")
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    project = data.get("project")
    if not isinstance(project, Mapping):
        raise TypeError(f"Missing [project] table in {manifest}")
    raw_name = project.get("name")
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ValueError(f"Missing or invalid [project].name in {manifest}")
    return normalize_distribution_name(raw_name)


def discover_managers(repo_root: Path, *, require_all: bool = False) -> tuple[str, ...]:
    """Return present manager distribution names under ``packages/`` in build order."""
    resolved = repo_root.resolve()
    present: list[str] = []
    missing: list[str] = []
    for name in MANAGERS:
        if (resolved / "packages" / name / "pyproject.toml").is_file():
            present.append(name)
        else:
            missing.append(name)
    if require_all and missing:
        raise FileNotFoundError(
            f"Missing required manager packages under {resolved / 'packages'}: {', '.join(missing)}"
        )
    return tuple(present)


def discover_plugins(repo_root: Path) -> tuple[str, ...]:
    """Return sorted plugin directory names under ``plugins/`` with ``pyproject.toml``."""
    plugins_root = repo_root.resolve() / "plugins"
    if not plugins_root.is_dir():
        return ()
    return tuple(
        sorted(
            child.name
            for child in plugins_root.iterdir()
            if child.is_dir() and (child / "pyproject.toml").is_file()
        )
    )


def resolve_package_dirs(
    repo_root: Path,
    packages: Sequence[str] = (),
    *,
    plugins: Sequence[str] = (),
    include_root: bool = True,
) -> list[Path]:
    """Resolve source directories for root, ``packages/<name>``, and ``plugins/<name>``.

    Parameters
    ----------
    repo_root
        Repository root containing root ``pyproject.toml``, ``packages/``, and ``plugins/``.
    packages
        Manager package names (under ``packages/``), plugin names (under ``plugins/``),
        or repo-relative/absolute paths.
    plugins
        Optional plugin names under ``plugins/`` (or repo-relative/absolute paths).
    include_root
        Whether to include ``repo_root`` (``heming``) first.

    Returns
    -------
    list[Path]
        Deduplicated, resolved package directories in build order.
    """
    resolved_root = repo_root.resolve()
    targets: list[Path] = []
    if include_root:
        targets.append(resolved_root)

    def _resolve_one(item: str, search_subdirs: tuple[str, ...]) -> Path:
        raw = Path(item)
        candidates = (
            [raw]
            if raw.is_absolute()
            else [
                *(resolved_root / sub / item for sub in search_subdirs),
                resolved_root / item,
            ]
        )
        matched = next(
            (
                cand.resolve()
                for cand in candidates
                if (cand / "pyproject.toml").is_file()
            ),
            None,
        )
        if matched is None:
            raise FileNotFoundError(
                f"Requested distribution {item!r} not found under {resolved_root}"
            )
        return matched

    for item in packages:
        matched = _resolve_one(item, ("packages", "plugins"))
        if matched not in targets:
            targets.append(matched)
    for item in plugins:
        matched = _resolve_one(item, ("plugins",))
        if matched not in targets:
            targets.append(matched)
    return targets


def _clean_pixi_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return an environment stripped of outer Pixi session selectors."""
    env = dict(os.environ if base_env is None else base_env)
    for key in list(env):
        if key.startswith("PIXI_") and key not in {"PIXI_HOME", "PIXI_CACHE_DIR"}:
            env.pop(key, None)
    return env


def _sha256_file(path: Path) -> str:
    """Compute the lowercase hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_wheel(package_dir: Path, out_dir: Path) -> Path:
    """Build one non-editable wheel into ``out_dir`` using ``uv build --wheel``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="heming-wheel-build-") as staging_str:
        staging = Path(staging_str)
        result = subprocess.run(
            ["uv", "build", "--wheel", "--out-dir", str(staging), str(package_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"uv build --wheel failed for {package_dir} "
                f"(exit {result.returncode}): {result.stderr.strip() or result.stdout.strip()}"
            )
        wheels = sorted(staging.glob("*.whl"))
        if len(wheels) != 1:
            raise RuntimeError(
                f"Expected exactly 1 wheel from {package_dir}, got {[w.name for w in wheels]}"
            )
        built = wheels[0]
        destination = out_dir / built.name
        with tempfile.TemporaryDirectory(dir=out_dir) as pending:
            tmp_dest = Path(pending) / built.name
            shutil.copy2(built, tmp_dest)
            tmp_dest.replace(destination)
        return destination


def prune_superseded_wheels(
    wheels_dir: Path, distribution: str, keep_filename: str
) -> list[str]:
    """Delete older wheel files for ``distribution`` from ``wheels_dir``."""
    if not wheels_dir.is_dir():
        return []
    prefix = f"{wheel_distribution_prefix(distribution)}-"
    removed: list[str] = []
    for candidate in sorted(wheels_dir.glob("*.whl")):
        if candidate.name == keep_filename:
            continue
        if candidate.name.lower().startswith(prefix):
            candidate.unlink()
            removed.append(candidate.name)
    return removed


def _extract_toml_key(line: str) -> str | None:
    match = _KEY_ASSIGN_RE.match(line)
    if not match:
        return None
    return match.group(2) or match.group(3) or match.group(4)


def _table_section_matches_subtable(
    header: str, section: str, targets: set[str]
) -> bool:
    prefix = f"{section}."
    if not header.startswith(prefix):
        return False
    remainder = header[len(prefix) :].strip()
    first_segment = remainder.split(".", 1)[0].strip().strip('"').strip("'")
    return normalize_distribution_name(first_segment) in targets


def update_pixi_manifest_text(
    manifest_text: str,
    wheel_entries: Mapping[str, str],
    *,
    section: str = "pypi-dependencies",
) -> str:
    """Rewrite a Pixi TOML manifest so deployed packages use relative non-editable wheels.

    Parameters
    ----------
    manifest_text
        Original text of ``<workspace>/pixi.toml``.
    wheel_entries
        Mapping of canonical distribution name to relative wheel path
        (e.g. ``{"heming": "./wheels/heming-0.1.0-py3-none-any.whl"}``).
    section
        TOML table name holding PyPI dependencies (default ``"pypi-dependencies"``).

    Returns
    -------
    str
        Updated TOML text validated via ``tomllib``.
    """
    normalized_entries: dict[str, str] = {}
    for dist_name, rel_path in wheel_entries.items():
        if not rel_path.startswith("./") or ".." in Path(rel_path).parts:
            raise ValueError(
                f"Wheel path for {dist_name!r} must be workspace-relative under './': {rel_path!r}"
            )
        normalized_entries[normalize_distribution_name(dist_name)] = rel_path
    target_names = set(normalized_entries)

    formatted_lines = [
        f'{dist} = {{ path = "{rel_path}" }}\n'
        for dist, rel_path in normalized_entries.items()
    ]

    lines = manifest_text.splitlines(keepends=True)
    output: list[str] = []
    current_section: str | None = None
    skipping_subtable = False
    skipping_multiline_value = False
    brace_depth = 0
    bracket_depth = 0
    section_found = False
    inserted_entries = False

    def flush_entries() -> None:
        nonlocal inserted_entries
        if not inserted_entries:
            if output and not output[-1].endswith("\n"):
                output[-1] = output[-1] + "\n"
            output.extend(formatted_lines)
            inserted_entries = True

    for line in lines:
        header_match = _SECTION_HEADER_RE.match(line)
        if header_match and not skipping_multiline_value:
            header = header_match.group(1).strip()
            if current_section == section and not inserted_entries:
                flush_entries()
                if output and output[-1].strip() != "":
                    output.append("\n")
            if _table_section_matches_subtable(header, section, target_names):
                current_section = header
                skipping_subtable = True
                continue
            skipping_subtable = False
            current_section = header
            if header == section:
                section_found = True
            output.append(line)
            continue

        if skipping_subtable:
            continue

        if current_section == section:
            if skipping_multiline_value:
                brace_depth += line.count("{") - line.count("}")
                bracket_depth += line.count("[") - line.count("]")
                if brace_depth <= 0 and bracket_depth <= 0:
                    skipping_multiline_value = False
                continue

            key = _extract_toml_key(line)
            if key is not None and normalize_distribution_name(key) in target_names:
                rhs = line.split("=", 1)[1]
                brace_depth = rhs.count("{") - rhs.count("}")
                bracket_depth = rhs.count("[") - rhs.count("]")
                if brace_depth > 0 or bracket_depth > 0:
                    skipping_multiline_value = True
                continue

        output.append(line)

    if current_section == section and not inserted_entries:
        flush_entries()

    if not section_found:
        if output and not output[-1].endswith("\n"):
            output[-1] = output[-1] + "\n"
        if output and output[-1].strip() != "":
            output.append("\n")
        output.append(f"[{section}]\n")
        output.extend(formatted_lines)

    updated = "".join(output)
    parsed = tomllib.loads(updated)
    table: Any = parsed
    for segment in section.split("."):
        table = table[segment]
    for dist, rel_path in normalized_entries.items():
        spec = table.get(dist)
        if spec != {"path": rel_path}:
            raise ValueError(
                f"Updated manifest verification failed for {dist!r}: got {spec!r}"
            )
    return updated


def _check_worker_destination(root: Path, wheels: str | None = None) -> None:
    """Reject writes inside host-only cache or template trees, including aliases."""
    reserved = {".worker-pixi-cache", "python-templates"}
    if (
        reserved.intersection(root.absolute().parts)
        or reserved.intersection(root.resolve().parts)
        or wheels in reserved
        or (root / "template.json").exists()
    ):
        raise ValueError("reserved worker cache or template destination")
    if wheels is None:
        return
    for name in ("pixi.toml", "pixi.lock", ".pixi", wheels):
        path = root / name
        if path.is_symlink() or (path.is_file() and path.stat().st_nlink != 1):
            raise ValueError("redirected or multiply linked worker project input")


def _validate_worker_manifest(manifest: Mapping[str, Any]) -> None:
    """Ensure a worker Pixi manifest contains no editable or host-escaping dependencies."""
    if not isinstance(manifest.get("workspace", manifest.get("project")), Mapping):
        raise TypeError("worker manifest requires [workspace] or [project]")
    tables: list[Mapping[str, Any]] = []
    if isinstance(manifest.get("pypi-dependencies"), Mapping):
        tables.append(manifest["pypi-dependencies"])
    features = manifest.get("feature")
    if isinstance(features, Mapping):
        for feat in features.values():
            if isinstance(feat, Mapping) and isinstance(
                feat.get("pypi-dependencies"), Mapping
            ):
                tables.append(feat["pypi-dependencies"])
    for table in tables:
        for raw_name, spec in table.items():
            dist = normalize_distribution_name(str(raw_name))
            if dist in MANAGERS:
                raise ValueError(f"worker manifest cannot depend on manager {dist!r}")
            if isinstance(spec, Mapping):
                if spec.get("editable"):
                    raise ValueError(f"worker manifest cannot use editable {dist!r}")
                raw_path = spec.get("path")
                if raw_path is not None and (
                    not isinstance(raw_path, str)
                    or not raw_path.startswith("./wheels/")
                    or ".." in Path(raw_path).parts
                ):
                    raise ValueError(
                        f"worker manifest path dependency must stay under ./wheels/: {raw_path!r}"
                    )


def _worker_install_env(space: Path) -> dict[str, str]:
    """Build a host-only Pixi cache environment scoped to ``space``."""
    env = _clean_pixi_env()
    cache = Path(
        env.get("HEMING_WORKER_CACHE_DIR") or str(space / ".worker-pixi-cache")
    )
    cache.mkdir(parents=True, mode=0o700, exist_ok=True)
    env["PIXI_CACHE_DIR"] = str(cache)
    return env


def deploy_wheels(
    workspace: Path,
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    packages: Sequence[str] = (),
    plugins: Sequence[str] = (),
    include_root: bool = True,
    wheels_dir_name: str = DEFAULT_WHEELS_DIR_NAME,
    feature: str | None = None,
    dry_run: bool = False,
    run_install: bool = True,
    environment: str = "default",
) -> DeploymentReceipt:
    """Build non-editable wheels, update ``<workspace>/pixi.toml``, and run ``pixi install``."""
    if "/" in wheels_dir_name or wheels_dir_name in {"", ".", ".."}:
        raise ValueError(f"Invalid wheels directory name: {wheels_dir_name!r}")
    _check_worker_destination(workspace, wheels_dir_name)
    resolved_workspace = workspace.resolve()
    if resolved_workspace.with_name(
        f".{resolved_workspace.name}.heming-project.json"
    ).exists():
        raise ValueError("refusing to replace a prepared worker project")
    manifest_path = resolved_workspace / "pixi.toml"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Workspace pixi.toml not found: {manifest_path}")
    package_dirs = resolve_package_dirs(
        repo_root, packages, plugins=plugins, include_root=include_root
    )
    wheels_dir = resolved_workspace / wheels_dir_name
    section = f"feature.{feature}.pypi-dependencies" if feature else "pypi-dependencies"

    deployed: list[DeployedWheel] = []
    pruned: list[str] = []
    wheel_entries: dict[str, str] = {}

    if dry_run:
        for pkg_dir in package_dirs:
            dist_name = read_distribution_name(pkg_dir)
            prefix = f"{wheel_distribution_prefix(dist_name)}-"
            if wheels_dir.is_dir():
                pruned.extend(
                    sorted(
                        p.name
                        for p in wheels_dir.glob("*.whl")
                        if p.name.lower().startswith(prefix)
                    )
                )
            placeholder = f"{wheel_distribution_prefix(dist_name)}-*.whl"
            rel_path = f"./{wheels_dir_name}/{placeholder}"
            deployed.append(
                DeployedWheel(
                    distribution=dist_name,
                    source_dir=str(pkg_dir),
                    wheel_filename=placeholder,
                    relative_path=rel_path,
                    sha256="",
                )
            )
        lock_path = resolved_workspace / "pixi.lock"
        return DeploymentReceipt(
            workspace=str(resolved_workspace),
            pixi_manifest=str(manifest_path),
            wheels_dir=str(wheels_dir),
            deployed=deployed,
            pruned_wheels=sorted(set(pruned)),
            pixi_lock_sha256=_sha256_file(lock_path) if lock_path.is_file() else None,
            installed=False,
            dry_run=True,
        )

    for pkg_dir in package_dirs:
        dist_name = read_distribution_name(pkg_dir)
        built_wheel = build_wheel(pkg_dir, wheels_dir)
        pruned.extend(prune_superseded_wheels(wheels_dir, dist_name, built_wheel.name))
        rel_path = f"./{wheels_dir_name}/{built_wheel.name}"
        wheel_entries[dist_name] = rel_path
        deployed.append(
            DeployedWheel(
                distribution=dist_name,
                source_dir=str(pkg_dir),
                wheel_filename=built_wheel.name,
                relative_path=rel_path,
                sha256=_sha256_file(built_wheel),
            )
        )

    original_text = manifest_path.read_text(encoding="utf-8")
    updated_text = update_pixi_manifest_text(
        original_text, wheel_entries, section=section
    )
    with tempfile.TemporaryDirectory(dir=resolved_workspace) as pending:
        tmp_manifest = Path(pending) / "pixi.toml"
        tmp_manifest.write_text(updated_text, encoding="utf-8")
        tmp_manifest.replace(manifest_path)

    installed = False
    if run_install:
        install_result = subprocess.run(
            [
                "pixi",
                "install",
                "--manifest-path",
                str(manifest_path),
                "--environment",
                environment,
            ],
            cwd=resolved_workspace,
            env=_clean_pixi_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        if install_result.returncode != 0:
            raise RuntimeError(
                f"pixi install failed in {resolved_workspace} "
                f"(exit {install_result.returncode}): "
                f"{install_result.stderr.strip() or install_result.stdout.strip()}"
            )
        installed = True

    lock_path = resolved_workspace / "pixi.lock"
    return DeploymentReceipt(
        workspace=str(resolved_workspace),
        pixi_manifest=str(manifest_path),
        wheels_dir=str(wheels_dir),
        deployed=deployed,
        pruned_wheels=sorted(set(pruned)),
        pixi_lock_sha256=_sha256_file(lock_path) if lock_path.is_file() else None,
        installed=installed,
        dry_run=False,
    )


def _check_release(
    name: str,
    expected: str,
    observed: str,
    dependencies: Sequence[str],
    *,
    is_plugin: bool = False,
) -> None:
    if observed != expected:
        raise ValueError(f"{name} expected {expected}, observed {observed}")
    if name in MANAGERS or is_plugin:
        allowed_pins = {f"{CORE_DISTRIBUTION}=={expected}"}
        if name in {"heming-host-mgr", "heming-support-mgr"} or is_plugin:
            allowed_pins.add(f"{CORE_DISTRIBUTION}[postgres]=={expected}")
        pins = [
            re.sub(r"\s+", "", raw)
            for raw in dependencies
            if re.match(
                r"(?i)^heming(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|<|>|$)", raw.strip()
            )
        ]
        if len(pins) != 1 or pins[0] not in allowed_pins:
            raise ValueError(
                f"{name} expected pin in {sorted(allowed_pins)}, observed {pins}"
            )


def _release_version(
    root: Path,
    *,
    plugins: Sequence[str] = (),
    require_all_managers: bool = False,
) -> str:
    core = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]
    release = str(core["version"])
    if core["name"] != CORE_DISTRIBUTION or not _SEMVER_RE.fullmatch(release):
        raise ValueError(f"invalid core release {release}")
    for name in discover_managers(root, require_all=require_all_managers):
        path = root / "packages" / name / "pyproject.toml"
        package = tomllib.loads(path.read_text(encoding="utf-8"))["project"]
        if normalize_distribution_name(package["name"]) != name:
            raise ValueError(f"expected {name}, observed {package['name']}")
        _check_release(
            name, release, package["version"], package.get("dependencies", [])
        )
    for plugin_ref in plugins:
        plugin_dirs = resolve_package_dirs(
            root, plugins=(plugin_ref,), include_root=False
        )
        plugin_dir = plugin_dirs[0]
        package = tomllib.loads(
            (plugin_dir / "pyproject.toml").read_text(encoding="utf-8")
        )["project"]
        dist_name = normalize_distribution_name(package["name"])
        _check_release(
            dist_name,
            release,
            package["version"],
            package.get("dependencies", []),
            is_plugin=True,
        )
    return release


def _verify_wheel(
    wheel: Path, name: str, release: str, *, is_plugin: bool = False
) -> None:
    with ZipFile(wheel) as archive:
        metadata = [n for n in archive.namelist() if n.endswith(".dist-info/METADATA")]
        if len(metadata) != 1 or not wheel.name.startswith(
            f"{wheel_distribution_prefix(name)}-{release}-"
        ):
            raise ValueError(f"expected {name} {release}, observed {wheel.name}")
        package = BytesParser().parsebytes(archive.read(metadata[0]))
        if normalize_distribution_name(str(package["Name"])) != name:
            raise ValueError(f"expected {name}, observed {package['Name']}")
        _check_release(
            name,
            release,
            str(package["Version"]),
            package.get_all("Requires-Dist", []),
            is_plugin=is_plugin,
        )
        entries = [
            n for n in archive.namelist() if n.endswith(".dist-info/entry_points.txt")
        ]
        parser = configparser.ConfigParser()
        for entry in entries:
            parser.read_string(archive.read(entry).decode("utf-8"))
        if is_plugin:
            return
        actual = (
            dict(parser["console_scripts"])
            if parser.has_section("console_scripts")
            else {}
        )
        expected = (
            {}
            if name == CORE_DISTRIBUTION
            else {name: f"{name.replace('-', '_')}.cli:main"}
        )
        if actual != expected:
            raise ValueError(f"unexpected console scripts in {name}: {actual!r}")


def _runtime_artifacts(
    lockfile: Path,
    platforms: Sequence[str],
    release: str,
    *,
    distributions: Sequence[str],
    environment: str = "default",
) -> dict[str, str]:
    import yaml  # type: ignore[import-untyped]
    from packaging.requirements import Requirement

    lock = yaml.safe_load(lockfile.read_bytes())
    envs = lock.get("environments") or {}
    if environment not in envs:
        raise ValueError(f"unknown Pixi lock environment: {environment!r}")
    selected = envs[environment]["packages"]
    records = {row["pypi"]: row for row in lock.get("packages", []) if "pypi" in row}
    dist_set = set(distributions)
    urls: dict[str, str] = {}
    for platform in platforms:
        if platform not in SUPPORTED_PLATFORMS:
            raise ValueError(f"unsupported target platform: {platform!r}")
        platform_env = {
            "platform_machine": "aarch64" if platform == "linux-aarch64" else "x86_64",
            "platform_system": "Linux",
            "python_version": "3.12",
            "sys_platform": "linux",
        }
        graph = {
            normalize_distribution_name(row["name"]): row
            for item in selected[platform]
            if "pypi" in item
            for row in (records[item["pypi"]],)
        }
        for name in distributions:
            if name not in graph:
                continue
            project = graph[name]
            _check_release(
                name,
                release,
                project.get("version", release),
                project.get("requires_dist", []),
                is_plugin=name not in MANAGERS and name != CORE_DISTRIBUTION,
            )
        stack: list[tuple[str, str]] = [
            (name, "") for name in distributions if name in graph
        ] + [(CORE_DISTRIBUTION, "postgres")]
        seen: set[tuple[str, str]] = set()
        while stack:
            name, extra = stack.pop()
            if (name, extra) in seen or name not in graph:
                continue
            seen.add((name, extra))
            row = graph[name]
            if name not in dist_set:
                url = row["pypi"]
                if not url.startswith("https://") or not re.fullmatch(
                    "[a-f0-9]{64}", str(row.get("sha256", ""))
                ):
                    raise ValueError(f"unverified dependency {name}")
                urls[url] = row["sha256"]
            for raw in row.get("requires_dist", []):
                dependency = Requirement(raw)
                if not dependency.marker or dependency.marker.evaluate(
                    {**platform_env, "extra": extra}
                ):
                    stack.extend(
                        (normalize_distribution_name(dependency.name), feature)
                        for feature in ("", *dependency.extras)
                    )
    return urls


def extension_inventory(
    directory: Path, plugins: Sequence[str], release: str
) -> list[dict[str, str]]:
    """Inspect matched wheel metadata without importing any released code."""
    pins = []
    seen = set()
    for name in sorted(plugins):
        wheels = list(directory.glob(f"{wheel_distribution_prefix(name)}-*.whl"))
        if len(wheels) != 1:
            raise ValueError("missing or ambiguous plugin release")
        _verify_wheel(wheels[0], name, release, is_plugin=True)
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = lambda optionstr: optionstr  # type: ignore[method-assign]
        with ZipFile(wheels[0]) as archive:
            for entry in archive.namelist():
                if entry.endswith(".dist-info/entry_points.txt"):
                    parser.read_string(archive.read(entry).decode())
        for group in sorted(parser.sections()):
            if not group.startswith("heming."):
                continue
            for key in sorted(parser[group]):
                if (group, key) in seen:
                    raise ValueError("duplicate release extension")
                seen.add((group, key))
                pins.append(
                    {
                        "distribution": name,
                        "version": release,
                        "group": group,
                        "name": key,
                    }
                )
    return pins


def release_wheels(
    destination: Path,
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    platforms: Sequence[str] = ("linux-64", "linux-aarch64"),
    plugins: Sequence[str] = (),
    require_all_managers: bool = False,
    environment: str = "default",
) -> dict[str, Any]:
    """Build one immutable, offline-installable release from the Pixi lock.

    Parameters
    ----------
    destination
        New release directory on the publishing host.
    repo_root
        Source checkout containing core ``heming``, manager packages, optional
        plugins, and ``pixi.lock``.
    platforms
        Locked Linux target identifiers to include.
    plugins
        Optional plugin names (under ``plugins/``) or paths to bundle alongside
        core and manager wheels.
    require_all_managers
        When ``True``, fail unless all four manager packages exist in ``packages/``.
    environment
        Pixi lock environment name used to resolve third-party runtime artifacts.

    Returns
    -------
    dict of str to Any
        Versioned lock, platform, distribution, plugin, and wheel digest inventory.
    """
    if not platforms or destination.exists() or destination.is_symlink():
        raise ValueError("select a new release directory and at least one target")
    destination.parent.mkdir(parents=True, exist_ok=True)
    lock = repo_root / "pixi.lock"
    release = _release_version(
        repo_root, plugins=plugins, require_all_managers=require_all_managers
    )
    managers = discover_managers(repo_root, require_all=require_all_managers)
    plugin_dirs = resolve_package_dirs(repo_root, plugins=plugins, include_root=False)
    plugin_names = tuple(read_distribution_name(d) for d in plugin_dirs)
    all_dists = (CORE_DISTRIBUTION, *managers, *plugin_names)
    packages = _runtime_artifacts(
        lock,
        platforms,
        release,
        distributions=all_dists,
        environment=environment,
    )
    with tempfile.TemporaryDirectory(
        dir=destination.parent, prefix=".release-"
    ) as temp:
        staging = Path(temp)

        def fetch(pair: tuple[str, str]) -> None:
            url, expected = pair
            filename = unquote(urlsplit(url).path.rsplit("/", 1)[1])
            if Path(filename).name != filename or not filename.endswith(
                (".whl", ".tar.gz")
            ):
                raise ValueError("invalid wheelhouse artifact")
            target = staging / filename
            with urlopen(url, timeout=120) as reply, target.open("xb") as output:
                shutil.copyfileobj(reply, output)
            if _sha256_file(target) != expected:
                raise ValueError(f"dependency digest changed for {filename}")
            if filename.endswith(".tar.gz"):
                subprocess.run(
                    ["uv", "build", "--wheel", "--out-dir", str(staging), str(target)],
                    check=True,
                    capture_output=True,
                )
                target.unlink()

        with ThreadPoolExecutor(max_workers=6) as workers:
            list(workers.map(fetch, packages.items()))

        for name in (CORE_DISTRIBUTION, *managers):
            source = (
                repo_root
                if name == CORE_DISTRIBUTION
                else repo_root / "packages" / name
            )
            wheel = build_wheel(source, staging)
            _verify_wheel(wheel, name, release, is_plugin=False)
        for plugin_dir, plugin_name in zip(plugin_dirs, plugin_names, strict=True):
            wheel = build_wheel(plugin_dir, staging)
            _verify_wheel(wheel, plugin_name, release, is_plugin=True)

        receipt: dict[str, Any] = {
            "schema_version": 1,
            "release": release,
            "platforms": list(platforms),
            "distributions": [CORE_DISTRIBUTION, *managers],
            "plugins": list(plugin_names),
            "extensions": extension_inventory(staging, plugin_names, release),
            "pixi_lock_sha256": _sha256_file(lock),
            "wheels": {p.name: _sha256_file(p) for p in sorted(staging.glob("*.whl"))},
        }
        (staging / "release.json").write_text(
            json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        staging.rename(destination)
    return receipt


def prepare_template(
    destination: Path,
    *,
    manifest: Path,
    repo_root: Path = DEFAULT_REPO_ROOT,
    plugins: Sequence[str] = (),
) -> dict[str, Any]:
    """Build and atomically publish a fresh locked worker Pixi template.

    Parameters
    ----------
    destination
        New absolute directory under ``<space>/python-templates/<name>``.
    manifest
        Trusted input Pixi manifest without local or editable dependencies.
    repo_root
        Source checkout for the non-editable core (and optional plugin) wheels.
    plugins
        Optional plugin names under ``plugins/`` to deploy into the template.

    Returns
    -------
    dict of str to Any
        Operator inventory of the published template.
    """
    if (
        not destination.is_absolute()
        or destination.parent.name != "python-templates"
        or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", destination.name)
        or destination.is_relative_to(repo_root.resolve())
        or destination.exists()
        or destination.is_symlink()
    ):
        raise ValueError("select a new named worker template outside the checkout")
    if not manifest.is_file() or manifest.resolve() != manifest.absolute():
        raise ValueError("missing or redirected worker template manifest")
    original = manifest.read_bytes()
    _validate_worker_manifest(tomllib.loads(original.decode("utf-8")))
    space = destination.parents[1]
    _check_worker_destination(space)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=space) as tmp:
        work = Path(tmp) / "build"
        work.mkdir()
        (work / "pixi.toml").write_bytes(original)
        deploy_wheels(work, repo_root=repo_root, plugins=plugins, run_install=False)
        subprocess.run(
            ["pixi", "install", "--all", "--manifest-path", str(work / "pixi.toml")],
            cwd=work,
            env=_worker_install_env(space),
            check=True,
        )
        stage = Path(tmp) / "python-templates" / destination.name
        stage.mkdir(mode=0o700, parents=True)
        for item in ("pixi.toml", "pixi.lock", "wheels"):
            (work / item).rename(stage / item)
        files = {
            str(p.relative_to(stage)): _sha256_file(p)
            for p in sorted(stage.rglob("*"))
            if p.is_file()
        }
        record: dict[str, Any] = {
            "schema_version": 1,
            "name": destination.name,
            "files": files,
        }
        (stage / "template.json").write_text(
            json.dumps(record, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        stage.rename(destination)
    return record


def install_host(
    release: Path,
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    managers: Sequence[str] = ("heming-host-mgr", "heming-fleet-mgr"),
) -> dict[str, str]:
    """Provision matched host managers and external Houmao from a verified release.

    Parameters
    ----------
    release
        Complete staged wheelhouse containing ``release.json`` and ``*.whl``.
    repo_root
        Source repository root providing ``dockers/heming-support/houmao_tool.py``.
    managers
        Manager CLI tools to install from ``release``.

    Returns
    -------
    dict of str to str
        Verified tool versions and executable paths.
    """
    release = release.resolve(strict=True)
    receipt = json.loads((release / "release.json").read_bytes())
    if (
        receipt.get("schema_version") != 1
        or not receipt.get("wheels")
        or {
            w.name: _sha256_file(w) for w in release.glob("*.whl") if not w.is_symlink()
        }
        != receipt["wheels"]
        or any(w.is_symlink() for w in release.iterdir())
    ):
        raise ValueError("unverified wheelhouse")
    required_dists = (CORE_DISTRIBUTION, *managers)
    for name in required_dists:
        prefix = wheel_distribution_prefix(name) + "-"
        matches = [w for w in receipt["wheels"] if w.startswith(prefix)]
        if len(matches) != 1:
            raise ValueError(f"missing or ambiguous release wheel for {name}")
        if not matches[0].startswith(f"{prefix}{receipt.get('release')}-"):
            raise ValueError(
                f"{name} expected {receipt.get('release')}, observed {matches[0]}"
            )
    env = _clean_pixi_env()
    for key in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"):
        env.pop(key, None)
    if not shutil.which("pixi", path=env["PATH"]) or not shutil.which(
        "uv", path=env["PATH"]
    ):
        raise ValueError("host requires pixi and uv")
    if any(shutil.which(exe, path=env["PATH"]) for exe in MANAGERS):
        raise ValueError("host already has a management installation")
    verifier = str(repo_root / "dockers/heming-support/houmao_tool.py")
    expected_houmao = subprocess.check_output(
        [sys.executable, "-I", verifier, "resolve"], env=env, text=True
    ).strip()
    for manager in managers:
        subprocess.run(
            [
                "uv",
                "tool",
                "install",
                "--python",
                "3.12",
                "--no-index",
                "--find-links",
                str(release),
                manager,
            ],
            cwd=release,
            env=env,
            check=True,
        )
    subprocess.run(
        ["uv", "tool", "install", "--python", "3.12", "--upgrade", "houmao"],
        cwd=release,
        env=env,
        check=True,
    )
    installed: dict[str, str] = {}
    for name in (*managers, "houmao-mgr"):
        path = shutil.which(name, path=env["PATH"])
        binary = (
            Path(
                subprocess.check_output(
                    ["uv", "tool", "dir", "--bin"], text=True, env=env
                ).strip()
            )
            / name
        )
        if not path or Path(path) != binary or not binary.is_file():
            raise ValueError(f"unavailable or shadowed host tool {name}")
        installed[name] = subprocess.check_output(
            [path, "--version"], cwd=release, text=True, env=env
        ).strip()
        installed[name + "_path"] = path
        if name != "houmao-mgr":
            expected = (
                wheel_distribution_prefix(name)
                + "-"
                + installed[name].split()[-1]
                + "-"
            )
            if sum(w.startswith(expected) for w in receipt["wheels"]) != 1:
                raise ValueError(f"unmatched release version for {name}")
            interpreter = binary.resolve().with_name("python")
            core = subprocess.check_output(
                [
                    str(interpreter),
                    "-I",
                    "-c",
                    "from importlib.metadata import version;print(version('heming'))",
                ],
                cwd=release,
                env=env,
                text=True,
            ).strip()
            if core != receipt["release"]:
                raise ValueError(
                    f"{name} core expected {receipt['release']}, observed {core}"
                )
            installed[name + "_core"] = core
    evidence = json.loads(
        subprocess.check_output(
            [sys.executable, "-I", verifier, "verify", expected_houmao],
            env=env,
            text=True,
        )
    )
    for name, path in evidence["executables"].items():
        installed[name + "_path"] = path
        installed[name + "_sha256"] = evidence["sha256"][name]
    installed["houmao_version"] = evidence["version"]
    return installed


def main(argv: Sequence[str] | None = None) -> None:
    """CLI entrypoint for Heming wheelhouse deployment and release building."""
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument(
        "--install-host",
        type=Path,
        help="Install matched host managers from a verified release plus Houmao.",
    )
    target.add_argument(
        "--release-dir",
        type=Path,
        help="Publish core, manager, and optional plugin wheels into a new release directory.",
    )
    target.add_argument(
        "--prepare-template",
        type=Path,
        help="Publish a new locked worker template under SPACE/python-templates/NAME.",
    )
    target.add_argument(
        "--workspace",
        type=Path,
        help="Target workspace directory containing pixi.toml.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        help="Trusted source pixi.toml for --prepare-template.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="Host repository root containing root pyproject.toml, packages/, and plugins/.",
    )
    parser.add_argument(
        "--package",
        action="append",
        default=[],
        help="Optional package name under packages/ (repeatable, --workspace only).",
    )
    parser.add_argument(
        "--plugin",
        action="append",
        default=[],
        help="Optional plugin name under plugins/ (repeatable).",
    )
    parser.add_argument(
        "--all-plugins",
        action="store_true",
        help="Include all plugins discovered under plugins/.",
    )
    parser.add_argument(
        "--require-all-managers",
        action="store_true",
        help="Fail --release-dir unless all four heming-*-mgr packages are present.",
    )
    parser.add_argument(
        "--environment",
        default="default",
        help="Pixi environment name (default: default).",
    )
    parser.add_argument(
        "--no-root",
        action="store_true",
        help="Skip building root heming and deploy only --package/--plugin distributions.",
    )
    parser.add_argument(
        "--wheels-dir-name",
        default=DEFAULT_WHEELS_DIR_NAME,
        help="Workspace-relative wheelhouse directory name (default: wheels).",
    )
    parser.add_argument(
        "--feature",
        default=None,
        help="Optional Pixi feature name for [feature.<name>.pypi-dependencies].",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Plan actions without building wheels, editing pixi.toml, or running Pixi.",
    )
    parser.add_argument(
        "--no-install",
        action="store_true",
        help="Build wheels and update pixi.toml without running pixi install.",
    )
    args = parser.parse_args(argv)
    if bool(args.prepare_template) != bool(args.manifest):
        parser.error("--prepare-template and --manifest must be supplied together")
    selected_plugins = list(args.plugin)
    if args.all_plugins:
        for discovered in discover_plugins(args.repo_root):
            if discovered not in selected_plugins:
                selected_plugins.append(discovered)

    if args.install_host or args.release_dir or args.prepare_template:
        if (
            args.no_root
            or args.dry_run
            or args.no_install
            or args.package
            or args.feature
            or args.wheels_dir_name != DEFAULT_WHEELS_DIR_NAME
        ):
            parser.error("Workspace overrides apply only to --workspace")
        if args.prepare_template:
            result = prepare_template(
                args.prepare_template,
                manifest=args.manifest,
                repo_root=args.repo_root,
                plugins=selected_plugins,
            )
            print(json.dumps(result, indent=2))
            return
        if args.install_host:
            print(
                json.dumps(
                    install_host(args.install_host, repo_root=args.repo_root),
                    indent=2,
                )
            )
            return
        print(
            json.dumps(
                release_wheels(
                    args.release_dir,
                    repo_root=args.repo_root,
                    plugins=selected_plugins,
                    require_all_managers=args.require_all_managers,
                    environment=args.environment,
                ),
                indent=2,
            )
        )
        return

    receipt = deploy_wheels(
        args.workspace,
        environment=args.environment,
        repo_root=args.repo_root,
        packages=args.package,
        plugins=selected_plugins,
        include_root=not args.no_root,
        wheels_dir_name=args.wheels_dir_name,
        feature=args.feature,
        dry_run=args.dry_run,
        run_install=not args.no_install,
    )
    print(json.dumps(asdict(receipt), indent=2))


if __name__ == "__main__":
    main()
