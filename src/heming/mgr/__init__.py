"""Standalone per-run resource manager daemon and client library for Heming."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("heming")
except PackageNotFoundError:
    __version__ = "0.1.0"

__all__ = ["__version__"]
