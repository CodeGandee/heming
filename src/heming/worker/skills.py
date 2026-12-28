"""Bundled Houmao mail-event handler skills and notifier prompt assets."""

from __future__ import annotations

from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path

MAIL_HANDLER_SKILL_NAME = "heming-peer-mail"
NOTIFIER_APPENDIX_ASSET = "heming-peer-mail.md"


def _assets_root() -> Traversable:
    """Return the package's bundled ``assets/`` resource directory."""
    return resources.files("heming.worker").joinpath("assets")


def list_bundled_skills() -> tuple[str, ...]:
    """Return the sorted names of all skills packaged with ``heming``.

    Returns
    -------
    tuple[str, ...]
        Sorted bundled skill directory names containing a ``SKILL.md`` file.
    """
    skills_dir = _assets_root().joinpath("skills")
    if not skills_dir.is_dir():
        return ()
    names = [
        entry.name
        for entry in skills_dir.iterdir()
        if entry.is_dir() and entry.joinpath("SKILL.md").is_file()
    ]
    return tuple(sorted(names))


def read_skill_markdown(skill_name: str = MAIL_HANDLER_SKILL_NAME) -> str:
    """Read the ``SKILL.md`` content for one bundled fleet skill.

    Parameters
    ----------
    skill_name : str, optional
        Bundled skill directory name (defaults to ``"heming-peer-mail"``).

    Returns
    -------
    str
        UTF-8 Markdown content of the requested skill's ``SKILL.md``.
    """
    available = list_bundled_skills()
    if skill_name not in available:
        raise ValueError(
            f"Unknown bundled skill {skill_name!r}; available: {', '.join(available)}"
        )
    return (
        _assets_root()
        .joinpath("skills", skill_name, "SKILL.md")
        .read_text(encoding="utf-8")
    )


def load_mail_notifier_appendix() -> str:
    """Load the packaged Houmao mail-notifier appendix text.

    Returns
    -------
    str
        Stripped Markdown prompt appendix configured for ``unread_only`` mail
        notifier wakeups pointing to ``heming-peer-mail``.
    """
    return (
        _assets_root()
        .joinpath("notifier-prompts", NOTIFIER_APPENDIX_ASSET)
        .read_text(encoding="utf-8")
        .strip()
    )


def _safe_destination(path: Path) -> Path:
    """Reject symlinks and aliased file targets before touching an export."""
    target = path.absolute()
    if target.resolve() != target or target.is_symlink():
        raise ValueError("Unsafe export destination")
    if (
        target.exists()
        and not target.is_dir()
        and (not target.is_file() or target.stat().st_nlink != 1)
    ):
        raise ValueError("Unsafe export file")
    return target


def _copy_traversable_tree(source: Traversable, destination: Path) -> None:
    """Recursively copy a resource directory tree onto the local filesystem."""
    destination.mkdir(parents=True, exist_ok=True)
    for child in source.iterdir():
        target = _safe_destination(destination / child.name)
        if child.is_dir():
            _copy_traversable_tree(child, target)
        elif child.is_file():
            target.write_bytes(child.read_bytes())


def export_skill(
    destination: Path,
    *,
    skill_name: str = MAIL_HANDLER_SKILL_NAME,
    overwrite: bool = False,
) -> Path:
    """Materialize a bundled skill directory for ``houmao-mgr --with-skill``.

    Parameters
    ----------
    destination : Path
        Parent directory into which ``<destination>/<skill_name>/`` will be written.
    skill_name : str, optional
        Bundled skill name (defaults to ``"heming-peer-mail"``).
    overwrite : bool, optional
        Replace an existing exported skill directory when ``True``.

    Returns
    -------
    Path
        Resolved path to the materialized skill directory containing ``SKILL.md``.
    """
    available = list_bundled_skills()
    if skill_name not in available:
        raise ValueError(
            f"Unknown bundled skill {skill_name!r}; available: {', '.join(available)}"
        )
    target_dir = _safe_destination(destination / skill_name)
    if target_dir.exists() and not overwrite:
        raise FileExistsError(
            f"Refusing to overwrite existing skill directory {target_dir}; pass overwrite=True"
        )
    source_dir = _assets_root().joinpath("skills", skill_name)
    _copy_traversable_tree(source_dir, target_dir)
    return target_dir


def export_notifier_appendix(destination: Path, *, overwrite: bool = False) -> Path:
    """Write the packaged mail-notifier appendix to a filesystem file.

    Parameters
    ----------
    destination : Path
        Target file path for the rendered appendix Markdown.
    overwrite : bool, optional
        Replace an existing file when ``True``.

    Returns
    -------
    Path
        Resolved path to the written appendix file.
    """
    target = _safe_destination(destination)
    if target.exists() and not overwrite:
        raise FileExistsError(
            f"Refusing to overwrite existing appendix file {target}; pass overwrite=True"
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(load_mail_notifier_appendix() + "\n", encoding="utf-8")
    return target
