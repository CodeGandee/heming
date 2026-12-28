"""Validate the standalone checklist and report independent host health checks."""

from __future__ import annotations

import json
import multiprocessing
import os
import signal
import time
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any

import click
import yaml  # type: ignore[import-untyped]

from heming.commands import PublicError, ReportedFailure

from .doctor_types import (
    Checklist,
    Docker,
    DockerImage,
    Outcome,
    Pixi,
    Probe,
    ResourceBackend,
)


class _Unique(yaml.SafeLoader):
    def construct_mapping(
        self, node: yaml.MappingNode, deep: bool = False
    ) -> dict[str, Any]:
        result = super().construct_mapping(node, deep)
        if len(result) != len(node.value):
            raise ValueError("duplicate setting")
        return result


def _select(config: Path, only: tuple[str, ...]) -> dict[str, Probe]:
    try:
        base = config.absolute().parent
        raw = yaml.load(config.read_bytes(), Loader=_Unique)
        entries = Checklist.model_validate(raw).resources
        if not set(only) <= entries.keys():
            raise PublicError(
                "unknown_resource", "Select names declared in the checklist."
            )
        return {
            name: probe.model_copy(
                update={
                    key: base / value for key, value in probe if isinstance(value, Path)
                }
            )
            for name, probe in entries.items()
            if not only or name in only
        }
    except (
        OSError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
        yaml.YAMLError,
    ):
        raise PublicError(
            "invalid_checklist",
            "Check the YAML resource names, kinds, fields and file permissions.",
        ) from None


def _probe(check: Probe, output: Connection) -> None:
    try:
        os.setsid()
        with open(os.devnull, "wb") as sink:
            os.dup2(sink.fileno(), 1)
            os.dup2(sink.fileno(), 2)
        if isinstance(check, (Docker, DockerImage, ResourceBackend, Pixi)):
            from .doctor_local import check_local

            outcome = check_local(check)
        else:
            from .doctor_network import check_network

            outcome = check_network(check)
    except (OSError, ValueError, RuntimeError, ImportError, TypeError):
        outcome = Outcome("UNVERIFIED", "Check could not be completed.")
    output.send(outcome)
    output.close()


def _bounded(check: Probe) -> Outcome:
    if not check.enabled:
        return Outcome("SKIP", "Disabled by configuration.")
    context = multiprocessing.get_context("forkserver")
    reader, writer = context.Pipe(duplex=False)
    with reader, writer:
        proc = context.Process(target=_probe, args=(check, writer))
        proc.start()
        writer.close()
        try:
            proc.join(check.timeout_seconds)
            if proc.is_alive():
                return Outcome("UNVERIFIED", "Check timed out.")
            if proc.exitcode != 0 or not reader.poll():
                return Outcome("UNVERIFIED", "Check exited without a result.")
            result: Outcome = reader.recv()
            return result
        finally:
            if proc.is_alive() and proc.pid is not None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    proc.kill()
                proc.join()
            proc.close()


def diagnose(config: Path, only: tuple[str, ...], as_json: bool) -> None:
    """Check the selected host resources in declaration order.

    Parameters
    ----------
    config : Path
        Standalone YAML checklist. Relative paths use this file's directory.
    only : tuple of str
        Optional subset of declared names.
    as_json : bool
        Emit a single report even when individual checks fail.
    """
    selected = _select(config, only)
    results = []
    ok = True
    for name, check in selected.items():
        start = time.monotonic()
        try:
            outcome = _bounded(check)
        except (EOFError, OSError, RuntimeError):
            outcome = Outcome("UNVERIFIED", "Check could not be completed.")
        elapsed = round((time.monotonic() - start) * 1000, 1)
        ok &= outcome.status not in ("FAIL", "UNVERIFIED")
        results.append(
            {
                "name": name,
                "status": outcome.status,
                "duration_ms": elapsed,
                "detail": outcome.detail,
            }
        )
        if not as_json:
            click.echo(
                f"{outcome.status:<10} {name}  {elapsed:.1f} ms  {outcome.detail}"
            )
    if as_json:
        click.echo(json.dumps({"ok": ok, "results": results}))
    elif not results:
        click.echo("No resources declared.")
    if not ok:
        raise ReportedFailure()
