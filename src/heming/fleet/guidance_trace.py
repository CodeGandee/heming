"""Private provenance for the inputs and outputs of a native guidance merge."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any

from omegaconf._utils import split_key
from omegaconf.grammar_parser import parse
from omegaconf.grammar_visitor import GrammarVisitor

type _Row = dict[str, Any]
type _Path = tuple[str | int, ...]


def _entries(value: Any, path: _Path = ("task",)) -> Iterator[tuple[_Path, Any]]:
    yield path, value
    if isinstance(value, dict):
        for name, child in value.items():
            yield from _entries(child, (*path, name))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _entries(child, (*path, index))


def _state(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, dict):
        return "mapping" if value else "empty"
    if isinstance(value, list) and not value:
        return "empty"
    return "value"


def _references(
    text: str, source_path: _Path, resolved: _Row, paths: dict[_Path, _Row]
) -> list[_Row]:
    """Use the native visitor to identify interpolations, including nested keys."""
    references: list[_Row] = []

    def record(key: str, memo: set[int] | None) -> Any:
        absolute = key.lstrip(".")
        levels = len(key) - len(absolute)
        start = source_path[:-levels] if levels else ()
        path: _Path = ()
        current: Any = resolved
        source = None
        for component in (*start, *split_key(absolute)):
            if isinstance(current, list):
                component = int(component)
                if component < 0:
                    component += len(current)
            path = (*path, component)
            current = current[component]
            if path in paths and paths[path]["source"] is not None:
                source = paths[path]["source"]
        references.append({"key": key, "path": list(path), "source": source})
        return current

    def forbidden(**_: Any) -> None:
        raise ValueError("resolver calls are forbidden")

    GrammarVisitor(record, forbidden, None).visit(parse(text))
    return references


def source_trace(
    sources: Sequence[tuple[str, _Row]],
    authored: _Row,
    resolved: _Row,
    *,
    literal: bool = False,
) -> _Row:
    """Explain a selected task without computing a second merge.

    Parameters
    ----------
    sources
        Only the selected task sources, in declaration order.
    authored, resolved
        Task projections before and after reference expansion.
    literal
        Record version 1 text without interpreting markers or references.

    Returns
    -------
    dict of str to Any
        Provenance trace with ordered source names and per-path histories.
    """
    history: dict[_Path, list[_Row]] = {}
    for label, layer in sources:
        for path, value in _entries(layer):
            state = _state(value)
            if not literal and value == "???":
                state = "missing"
            history.setdefault(path, []).append({"source": label, "state": state})
            if (
                value is None
                or isinstance(value, list)
                or (isinstance(value, str) and value.startswith("${") and not literal)
            ):
                for child, events in history.items():
                    if (
                        len(child) > len(path)
                        and child[: len(path)] == path
                        and events[-1]["state"] != "displaced"
                    ):
                        events.append(
                            {"source": label, "state": "displaced", "via": list(path)}
                        )

    for key in ("constraints", "custom", "reminders"):
        history.setdefault(("task", key), [])
    for key in ("allows", "forbids", "extra"):
        history.setdefault(("task", "constraints", key), [])

    final = dict(_entries(authored))
    paths: dict[_Path, _Row] = {}
    for path in dict.fromkeys((*history, *final)):
        events = history.get(path, [])
        source = None
        state = "absent"
        if path in final and (not literal or events):
            state = _state(final[path])
            for entry in reversed(events):
                if entry["state"] == "missing" or (
                    state == "mapping" and entry["state"] == "empty"
                ):
                    continue
                if entry["state"] != "displaced":
                    source = entry["source"]
                break
        paths[path] = {
            "path": list(path),
            "source": source,
            "state": state,
            "history": events,
            "references": [],
        }

    if not literal:
        for path, text in final.items():
            if isinstance(text, str) and "${" in text:
                refs = _references(text, path, {"task": resolved}, paths)
                if refs:
                    paths[path].update(state="reference", references=refs)
    return {"sources": [name for name, _ in sources], "paths": list(paths.values())}
