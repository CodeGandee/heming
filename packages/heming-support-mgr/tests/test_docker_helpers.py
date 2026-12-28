"""Verify Docker helper scripts and base container hygiene."""

from __future__ import annotations

import runpy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


def test_postgres_configure_clients() -> None:
    """Postgres helper defaults to core clients and validates custom plugin clients."""
    mod = runpy.run_path(str(ROOT / "dockers/postgres/configure.py"))
    clients_fn = mod["_clients"]

    assert clients_fn({}) == ("forgejo", "stalwart")
    assert clients_fn({"HEMING_POSTGRES_CLIENTS": "forgejo, stalwart, artifacts"}) == (
        "forgejo",
        "stalwart",
        "artifacts",
    )
    for bad in ("postgres", "BadCase", "forgejo,forgejo", "bad-name"):
        with pytest.raises(ValueError):
            clients_fn({"HEMING_POSTGRES_CLIENTS": bad})


def test_agent_base_dockerfile_is_cpu_only_and_clean() -> None:
    """Base agent Dockerfile ships core managers and accounts without CUDA or domain stages."""
    dockerfile = (ROOT / "dockers/heming-agent-base/Dockerfile").read_text()
    assert "heming-run-mgr" in dockerfile
    assert "heming-fleet-mgr" in dockerfile
    assert "heming-service" in dockerfile
    assert "heming-worker" in dockerfile
    assert "houmao" in dockerfile
    assert dockerfile.count("\nFROM ") == 3  # pixi-bin, uv-bin, base
    assert "FROM ${BASE_IMAGE} AS base" in dockerfile
    for parts in (
        ("nvidia", "/cuda"),
        ("nv", "cc"),
        ("kernel", "bot"),
        ("sol_", "candidate"),
        ("rsi", "kern"),
    ):
        assert "".join(parts) not in dockerfile.lower()
