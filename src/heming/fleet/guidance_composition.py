"""Private authoring inputs and per-worker Hydra guidance composition."""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from omegaconf import ListConfig, OmegaConf
from omegaconf.errors import OmegaConfBaseException
from omegaconf.grammar_parser import parse
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from heming.worker_guidance import GUIDANCE_SECRET, GuidanceDocument, Task

from .common import parse_yaml
from .composition import check_references, compose

type _Row = dict[str, Any]
type Source = tuple[str, bytes]


def _container_expression(value: str) -> str:
    if value != "???" and parse(value).getChild(0).getChildCount() != 1:
        raise ValueError("expected a single reference")
    return value


_Text = Annotated[str, Field(pattern=r"\S")]
_Expression = Annotated[
    str, Field(pattern=r"^(\?\?\?|\$\{.+\})$"), AfterValidator(_container_expression)
]
_List = list[_Text] | _Expression
_Objectives = Annotated[list[_Text], Field(min_length=1)] | _Expression


def guidance_path(value: str) -> str:
    """Check a portable source reference relative to its selected tree.

    Parameters
    ----------
    value : str
        File reference as authored, before any path normalization.

    Returns
    -------
    str
        The validated relative POSIX path.
    """
    path = Path(value)
    if (
        not value.strip()
        or not path.parts
        or path.is_absolute()
        or path.as_posix() != value
        or any(part.startswith(".") for part in path.parts)
        or re.search(r"[\\\x00-\x1f\x7f]", value)
        or path.parts[0]
        in {
            "skills",
            "provenance",
            "houmao",
            "agents",
            "teams",
            "personas",
            "message-schemas",
        }
        or value == "fleet-spec.yaml"
    ):
        raise ValueError("invalid relative guidance reference")
    return value


GuidancePath = Annotated[
    str,
    Field(
        pattern=r"^[^./\\\x00-\x1f\x7f][^/\\\x00-\x1f\x7f]*(/[^./\\\x00-\x1f\x7f][^/\\\x00-\x1f\x7f]*)*$"
    ),
    AfterValidator(guidance_path),
]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class AgentGuide(_Strict):
    """Ordered reusable sources plus an optional final agent overlay.

    Attributes
    ----------
    overlays, patch
        Paths within the operator's selected material or recipe tree.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "anyOf": [
                {"required": ["overlays"], "properties": {"overlays": {"minItems": 1}}},
                {"required": ["patch"], "properties": {"patch": {"type": "string"}}},
            ]
        }
    )
    overlays: list[GuidancePath] = Field(default_factory=list)
    patch: GuidancePath | None = None

    @property
    def paths(self) -> list[str]:
        """Return source paths in native merge order."""
        return [*self.overlays, *([self.patch] if self.patch else [])]

    @model_validator(mode="after")
    def _nonempty(self) -> Self:
        if not self.paths:
            raise ValueError("a guide requires at least one source")
        return self


class _RecipeTask(_Strict):
    guidance: GuidancePath
    kind: _Text | None = None
    task_id: _Text | None = None


class GuidanceRecipe(_Strict):
    """Resolved recipe selecting sources independently of the final roster.

    Attributes
    ----------
    task, agent
        Base task selection and optional guide chosen by Hydra.
    """

    task: _RecipeTask
    agent: AgentGuide | None = None


class _Rules(_Strict):
    allows: _List | None = None
    forbids: _List | None = None
    extra: _List | None = None


class _Section(_Strict):
    title: Annotated[_Text, Field(pattern=r"^[^\r\n]*\S[^\r\n]*$")] = Field(
        default_factory=str
    )
    description: _Text = Field(default_factory=str)
    content: _Text = Field(default_factory=str)


class _Patch(_Strict):
    objectives: _Objectives = Field(default_factory=list)
    constraints: _Rules | _Expression | None = None
    custom: (
        Annotated[
            dict[_Text, _Section | _Expression | None],
            Field(json_schema_extra={"additionalProperties": False}),
        ]
        | _Expression
        | None
    ) = None
    reminders: _List | None = None


class _BaseTask(_Patch):
    objectives: _Objectives = Field(...)


class _Version2(_Strict):
    schema_version: Literal[2]

    @field_validator("schema_version", mode="before")
    @classmethod
    def _integer(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("expected an integer schema version")
        return value

    @model_validator(mode="before")
    @classmethod
    def _syntax(cls, values: object) -> object:
        check_references(values, "guidance")
        return values


class GuidanceLayer(_Version2):
    """Sparse version 2 layer with optional task fields.

    Attributes
    ----------
    task
        Only explicitly supplied fields participate in the merge.
    """

    task: _Patch


class GuidanceExport(_Version2):
    """Self-contained version 2 authoring export.

    Attributes
    ----------
    task
        One merged assignment, preserving expressions and explicit nulls.
    """

    task: _BaseTask


class GuidanceBase(GuidanceExport):
    """Shared version 2 input and sparse overrides keyed by final name.

    Attributes
    ----------
    by_instance
        Optional last layer for each selected worker.
    """

    by_instance: dict[_Text, _Patch] = Field(
        default_factory=dict, json_schema_extra={"additionalProperties": False}
    )


@dataclass(frozen=True)
class ComposedGuidance:
    """One operator preview and the exact worker task it represents.

    Attributes
    ----------
    document
        Standalone export preserving authored expressions and clears.
    task
        Fully resolved instructions in the worker's existing schema.
    trace
        Private nested source history for the selected worker alone.
    """

    document: _Row
    task: Task
    trace: _Row


def _validate[T: BaseModel](model: type[T], data: object, context: str) -> T:
    try:
        return model.model_validate(data)
    except RecursionError:
        raise ValueError(f"{context}: recursive input") from None
    except ValidationError as exc:
        error = exc.errors(include_input=False)[0]
        path = ".".join(map(str, error["loc"]))
        detail = error["type"]
        if not path and error["type"] == "value_error":
            message = str(error.get("ctx", {}).get("error", ""))
            if message.startswith("guidance."):
                raise ValueError(message) from None
        raise ValueError(f"{context}.{path}: {detail}") from None


def _decode(raw: bytes) -> _Row:
    try:
        return parse_yaml(raw.decode("utf-8"))
    except (ValueError, OverflowError, RecursionError) as exc:
        if str(exc).startswith(
            ("invalid YAML", "expected a mapping", "duplicate mapping key")
        ):
            raise
        raise ValueError("invalid guidance YAML") from None


def parse_base(raw: bytes) -> GuidanceDocument | GuidanceBase:
    """Validate a shared input without resolving task references.

    Parameters
    ----------
    raw : bytes
        UTF-8 bytes of the original version 1 or version 2 task.

    Returns
    -------
    GuidanceDocument or GuidanceBase
        Validated base document.
    """
    data = _decode(raw)
    if data.get("schema_version") == 1:
        return _validate(GuidanceDocument, data, "guidance")
    return _validate(GuidanceBase, data, "guidance")


def parse_layer(raw: bytes) -> GuidanceLayer:
    """Validate only the structure and syntax of a version 2 overlay.

    Parameters
    ----------
    raw : bytes
        UTF-8 bytes of a sparse overlay file.

    Returns
    -------
    GuidanceLayer
        Validated overlay model.
    """
    return _validate(GuidanceLayer, _decode(raw), "guidance")


@contextmanager
def guidance_directory(directory: Path, *, create: bool = False) -> Iterator[int]:
    """Open an operator directory without traversing symbolic links.

    Parameters
    ----------
    directory : Path
        Parent of a selected input or output.
    create : bool, optional
        Create missing output directories with owner-only permissions.

    Yields
    ------
    int
        Directory descriptor valid for the lifetime of the context.
    """
    absolute = directory.absolute()
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(absolute.anchor, flags)
    try:
        for part in absolute.parts[1:]:
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o700, dir_fd=fd)
                child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_source(path: Path) -> Source:
    """Read one regular source file without following redirected paths.

    Parameters
    ----------
    path : Path
        Operator-supplied file or a reference already scoped to a recipe.

    Returns
    -------
    Source
        Pair of source path label and raw file bytes.
    """
    try:
        with guidance_directory(path.parent) as directory:
            if not stat.S_ISREG(
                os.stat(path.name, dir_fd=directory, follow_symlinks=False).st_mode
            ):
                raise ValueError("redirected or non-regular guidance source")
            fd = os.open(path.name, os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("expected a single-link regular guidance source")
                return str(path), stream.read()
    except OSError:
        raise ValueError("missing, redirected or unreadable guidance source") from None


def load_recipe(
    directory: Path, name: str, overrides: Sequence[str] = ()
) -> tuple[Source, list[Source]]:
    """Select a base and ordered sources with Hydra's defaults and overrides.

    Parameters
    ----------
    directory, name
        Root directory and relative primary configuration name.
    overrides
        Ordered Hydra selection overrides.

    Returns
    -------
    tuple of (Source, list of Source)
        Selected base source and ordered overlay/patch sources.
    """
    row = compose(directory, name, overrides)
    recipe = _validate(GuidanceRecipe, row, "recipe")

    def source(reference: str) -> Source:
        return reference, read_source(directory / reference)[1]

    layers = recipe.agent.paths if recipe.agent else []
    return source(recipe.task.guidance), [source(path) for path in layers]


def _config_error(exc: Exception) -> ValueError:
    key = getattr(exc, "full_key", None) or "task"
    return ValueError(f"guidance.{key}: {type(exc).__name__}")


def shared_objectives(raw: bytes, *, force: bool = False) -> list[str]:
    """Resolve only the fleet's public objectives against the shared task.

    Parameters
    ----------
    raw : bytes
        Unmodified base source, without guide layers.
    force : bool, optional
        Interpret a version 1 base as a version 2 composition input.

    Returns
    -------
    list of str
        Resolved shared objectives.
    """
    base = parse_base(raw)
    if isinstance(base, GuidanceDocument) and not force:
        return base.task.objectives.copy()
    data = {"task": base.task.model_dump(exclude_unset=True)}
    check_references(data, "guidance")
    try:
        config = OmegaConf.create(data)
        value = OmegaConf.select(config, "task.objectives", throw_on_missing=True)
        if isinstance(value, ListConfig):
            value = OmegaConf.to_container(value, resolve=True, throw_on_missing=True)
    except (OmegaConfBaseException, RecursionError) as exc:
        raise _config_error(exc) from None
    return _worker_task({"objectives": value}).objectives


def _worker_task(resolved: _Row) -> Task:
    data = dict(resolved)
    for key in ("constraints", "custom", "reminders"):
        if data.get(key) is None:
            data.pop(key, None)
    for key in ("constraints", "custom"):
        if isinstance(data.get(key), dict):
            data[key] = {k: v for k, v in data[key].items() if v is not None}
    task = _validate(Task, data, "guidance.task")
    if GUIDANCE_SECRET.search(json.dumps(task.wire())):
        raise ValueError(
            "guidance.task: resolved instructions contain sensitive material"
        )
    return task


def compose_guidance(
    base: Source,
    layers: Sequence[Source] = (),
    *,
    agent: str | None = None,
    force: bool = False,
) -> ComposedGuidance:
    """Compose one worker's task without exposing other workers to references.

    Parameters
    ----------
    base
        Source name for the operator trace and the original document bytes.
    layers
        Ordered reusable overlays followed by any agent patch.
    agent
        Final logical name selecting an optional last base-file exception.
    force
        Opt a version 1 base into native composition even without overlays.

    Returns
    -------
    ComposedGuidance
        A reusable export, a validated worker assignment and its provenance.
    """
    from .guidance_trace import source_trace

    name, raw = base
    try:
        document = parse_base(raw)
    except ValueError as exc:
        raise ValueError(f"base {Path(name).name}: {exc}") from None
    sources = [(name, document.task.model_dump(exclude_unset=True))]
    for index, (filename, content) in enumerate(layers, start=1):
        try:
            layer = parse_layer(content)
        except ValueError as exc:
            raise ValueError(f"overlay {index} {Path(filename).name}: {exc}") from None
        sources.append((filename, layer.task.model_dump(exclude_unset=True)))
    if agent is not None and agent in document.by_instance:
        final = document.by_instance[agent].model_dump(exclude_unset=True)
        if (
            isinstance(document, GuidanceDocument)
            and (layers or force)
            and final.get("custom") == {}
        ):
            final["custom"] = None
        sources.append((f"{name}#by_instance.{agent}", final))

    if isinstance(document, GuidanceDocument):
        if not layers and not force:
            task = document.resolve(agent)
            value = task.model_dump()
            return ComposedGuidance(
                {"schema_version": 1, "task": value},
                task,
                source_trace(sources, value, value, literal=True),
            )
        for _, item in sources:
            check_references(item, "guidance.task")

    try:
        merged = OmegaConf.merge(*({"task": item} for _, item in sources))
        authored = OmegaConf.to_container(merged, resolve=False)
        resolved = OmegaConf.to_container(merged, resolve=True, throw_on_missing=True)
    except (OmegaConfBaseException, RecursionError) as exc:
        raise _config_error(exc) from None
    assert isinstance(authored, dict) and isinstance(resolved, dict)
    export = {"schema_version": 2, "task": authored["task"]}
    task = _worker_task(resolved["task"])
    trace = source_trace(sources, authored["task"], resolved["task"])
    return ComposedGuidance(export, task, trace)
