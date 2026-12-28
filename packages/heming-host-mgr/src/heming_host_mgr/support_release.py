"""Verify immutable inputs for a named Heming support installation."""

from __future__ import annotations

import shutil
from importlib.metadata import version
from pathlib import Path

from .support_inputs import Object, checked_path, digest, document, require


def reject_checkout(path: Path) -> bool:
    """Return whether a prospective worker location excludes trusted project trees.

    Parameters
    ----------
    path : Path
        Candidate workspace or project directory.

    Returns
    -------
    bool
        ``True`` if no Heming repository source or manager package tree overlaps ``path``.
    """
    for root in (path, *path.parents):
        if (root / "src/heming").exists() or (
            root / "packages/heming-host-mgr"
        ).exists():
            return False
    return not any(
        (path / name).exists()
        for name in ("scripts/release", "packages/heming-host-mgr")
    )


def verify_release(settings: Object, installed: Path | None = None) -> dict[str, str]:
    """Check the pinned release or installed files, without running build tools.

    Parameters
    ----------
    settings, installed
        Selected installation with a trusted release pin and optional existing root.

    Returns
    -------
    dict of str to str
        Verified installation-relative paths and their SHA-256 checksums.
    """
    release = checked_path(settings["release"])
    index = release / "inventory.json"
    require(digest(index) == settings["release_sha256"], "support release inventory")
    data = document(index)
    current = version("heming")
    require(data["version"] == current, "incompatible support release")
    files: dict[str, str] = data["files"]
    base = installed or release
    required = {"config/pixi.toml", "config/pixi.lock", "compose.yaml"}
    for package in ("heming_support_mgr", "heming"):
        matches = [
            k
            for k in files
            if k.startswith(f"wheels/{package}-{current}-") and k.endswith(".whl")
        ]
        require(len(matches) == 1, "support wheel inventory")
        required.add(matches[0])
    require(required <= files.keys(), "support release incomplete")
    extensions = {k for k in files if k.startswith("source/observer/")}
    require(
        required | extensions == files.keys()
        and "source/observer/serve.py" in extensions,
        "support release contents",
    )
    if not installed:
        require(
            {p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file()}
            == files.keys() | {"inventory.json"},
            "unlisted release assets",
        )
    if installed:
        existing = {
            p.relative_to(base).as_posix()
            for directory in ("wheels", "source")
            for p in (base / directory).rglob("*")
            if p.is_file()
        }
        wheels = {k for k in required if k.startswith("wheels/")}
        expected = wheels | (
            extensions
            if "observer" in document(base / "config/installation.json")["services"]
            else set()
        )
        require(existing == expected, "incompatible installation assets")
        files = {k: v for k, v in files.items() if k in required | expected}
    for name, sha in files.items():
        target = checked_path(base / name)
        require(
            target.is_relative_to(base) and digest(target) == sha,
            "support release drift",
        )
    for name in required:
        if name.startswith("wheels/"):
            require(
                all(
                    "../" + name in (base / key).read_text()
                    for key in ("config/pixi.lock", "config/pixi.toml")
                ),
                "support lock references",
            )
    return files


def copy_release(settings: Object, destination: Path, observer: bool) -> None:
    """Materialize only verified files for the selected local services.

    Parameters
    ----------
    settings, destination, observer
        Release pins, new support root and observer selection.
    """
    source = checked_path(settings["release"])
    (destination / "source").mkdir(mode=0o755)
    for name, sha in verify_release(settings).items():
        extension = name.startswith("source/")
        if extension and not observer:
            continue
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with (source / name).open("rb") as incoming, path.open("xb") as out:
            shutil.copyfileobj(incoming, out)
        path.chmod(0o644 if extension else 0o600)
        require(digest(path) == sha, "support release changed during copy")
    for path in [destination / "source", *(destination / "source").rglob("*")]:
        if path.is_dir():
            path.chmod(0o755)
