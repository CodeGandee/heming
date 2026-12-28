"""Build a pinned Heming support release bundle for host deployment."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from heming.support_installation import digest, require
from scripts.release.deploy_wheels import (
    CORE_DISTRIBUTION,
    DEFAULT_REPO_ROOT,
    _release_version,
    build_wheel,
    read_distribution_name,
    resolve_package_dirs,
    wheel_distribution_prefix,
)

Object = Mapping[str, Any]


def checked_path(raw: object) -> Path:
    """Resolve and validate an absolute, non-symlink file path."""
    if not isinstance(raw, (str, Path)) or not str(raw):
        require(False, "path")
        raise AssertionError("unreachable")
    path = Path(raw)
    require(
        path.is_absolute()
        and not path.is_symlink()
        and path.resolve() == path
        and path.is_file(),
        "input file path",
    )
    return path


def _copy(source: Path, target: Path, mode: int = 0o600) -> None:
    require(not target.exists() and not target.is_symlink(), "foreign input target")
    expected = digest(source)
    shutil.copyfile(source, target)
    target.chmod(mode)
    require(digest(target) == expected, "staged input changed")


def _clean_pixi_env() -> dict[str, str]:
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("PIXI_") and key not in {"PIXI_HOME", "PIXI_CACHE_DIR"}:
            env.pop(key, None)
    return env


def _admin(
    settings: Object,
    support: Path,
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    plugins: Sequence[str] = (),
) -> None:
    wheels = support / "wheels"
    config = support / "config"
    if "admin_wheel" in settings:
        source = checked_path(settings["admin_wheel"])
        require(
            source.match("heming_support_mgr-*.whl")
            and digest(source) == settings["wheel_sha256"],
            "administration wheel digest",
        )
        wheel = wheels / source.name
        _copy(source, wheel)
    else:
        wheel = build_wheel(repo_root / "packages/heming-support-mgr", wheels)
    require(
        settings.get("wheel_sha256", digest(wheel)) == digest(wheel),
        "stale administration wheel",
    )
    core = build_wheel(repo_root, wheels)
    release = _release_version(repo_root, plugins=plugins)
    for name, path in (("heming_support_mgr", wheel), ("heming", core)):
        require(
            path.name.startswith(f"{name}-{release}-"),
            f"{name} expected {release}, observed {path.name}",
        )
    plugin_wheels: list[tuple[str, Path]] = []
    for plugin_dir in resolve_package_dirs(
        repo_root, plugins=plugins, include_root=False
    ):
        dist_name = read_distribution_name(plugin_dir)
        built = build_wheel(plugin_dir, wheels)
        prefix = wheel_distribution_prefix(dist_name)
        require(
            built.name.startswith(f"{prefix}-{release}-"),
            f"{dist_name} expected {release}, observed {built.name}",
        )
        plugin_wheels.append((dist_name, built))

    # Pixi may inspect environments while locking; keep temporary files outside
    # the sealed config directory at the same depth for ../wheels references.
    with tempfile.TemporaryDirectory(dir=support, prefix=".admin-lock-") as directory:
        project = Path(directory)
        _resolve_admin_project(settings, project, core, wheel, plugin_wheels)
        for name in ("pixi.toml", "pixi.lock"):
            _copy(project / name, config / name)


def _resolve_admin_project(
    settings: Object,
    project: Path,
    core: Path,
    wheel: Path,
    plugin_wheels: Sequence[tuple[str, Path]] = (),
) -> None:
    manifest = project / "pixi.toml"
    plugin_lines = "".join(
        f'{dist} = {{ path = "../wheels/{path.name}" }}\n'
        for dist, path in plugin_wheels
    )
    manifest.write_text(
        '[workspace]\nname="heming-support-admin"\nchannels=["conda-forge"]\n'
        'platforms=["linux-64","linux-aarch64"]\n'
        '[dependencies]\npython="3.12.*"\n[pypi-dependencies]\n'
        'fastapi=">=0.115,<1"\nuvicorn=">=0.30,<1"\nhttpx=">=0.27,<1"\n'
        f'{CORE_DISTRIBUTION} = {{ path = "../wheels/{core.name}" }}\n'
        f'heming-support-mgr = {{ path = "../wheels/{wheel.name}" }}\n'
        f"{plugin_lines}",
        encoding="utf-8",
    )
    lock = project / "pixi.lock"
    timeout_s = int(settings.get("setup_seconds", 300))
    if "admin_lock" in settings:
        _copy(checked_path(settings["admin_lock"]), lock)
        require(
            digest(lock) == settings["lock_sha256"], "stale administration lock digest"
        )
    else:
        subprocess.run(
            ["pixi", "lock", "--manifest-path", str(manifest)],
            check=True,
            capture_output=True,
            env=_clean_pixi_env(),
            timeout=timeout_s,
        )
    require(
        settings.get("lock_sha256", digest(lock)) == digest(lock),
        "administration lock digest",
    )
    lock_text = lock.read_text(encoding="utf-8")
    require(f"../wheels/{wheel.name}" in lock_text, "administration lock wheel path")
    for _, plugin_path in plugin_wheels:
        require(
            f"../wheels/{plugin_path.name}" in lock_text,
            f"administration lock plugin path {plugin_path.name}",
        )
    subprocess.run(
        ["pixi", "lock", "--check", "--manifest-path", str(manifest)],
        check=True,
        capture_output=True,
        env=_clean_pixi_env(),
        timeout=timeout_s,
    )


def build_release(
    destination: Path,
    *,
    repo_root: Path = DEFAULT_REPO_ROOT,
    plugins: Sequence[str] = (),
    settings: Object | None = None,
) -> str:
    """Create administration wheels, locked project, Compose, and observer assets.

    Parameters
    ----------
    destination
        Fresh operator-selected release directory.
    repo_root
        Source checkout containing ``dockers/heming-support/`` and packages.
    plugins
        Optional plugin names under ``plugins/`` to include in the support admin env.
    settings
        Optional pinned settings dictionary (for example ``admin_wheel`` / ``admin_lock``).

    Returns
    -------
    str
        SHA-256 of the generated ``inventory.json`` to pin in protected settings.
    """
    destination = destination.absolute()
    destination.mkdir(mode=0o700, parents=True)
    for name in ("config", "wheels"):
        (destination / name).mkdir()
    bundle = repo_root / "dockers/heming-support"
    _admin(settings or {}, destination, repo_root=repo_root, plugins=plugins)
    _copy(bundle / "compose.yaml", destination / "compose.yaml")
    shutil.copytree(
        bundle / "extensions/observer",
        destination / "source/observer",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        symlinks=True,
    )
    files = {
        str(p.relative_to(destination)): digest(p)
        for p in sorted(destination.rglob("*"))
        if p.is_file()
    }
    path = destination / "inventory.json"
    path.write_text(
        json.dumps(
            {
                "version": _release_version(repo_root, plugins=plugins),
                "plugins": list(plugins),
                "files": files,
            },
            sort_keys=True,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return digest(path)


def main(argv: Sequence[str] | None = None) -> None:
    """CLI entrypoint for building a pinned Heming support release bundle."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repo-root", type=Path, default=DEFAULT_REPO_ROOT)
    parser.add_argument("--plugin", action="append", default=[])
    args = parser.parse_args(argv)
    print(
        build_release(
            args.output,
            repo_root=args.repo_root,
            plugins=args.plugin,
        )
    )


if __name__ == "__main__":
    main()
