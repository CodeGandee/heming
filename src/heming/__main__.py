"""Minimal module entrypoint for verifying the installed ``heming`` package."""

from __future__ import annotations

from heming import __version__


def main() -> int:
    """Print package name and version."""
    print(f"heming {__version__}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
