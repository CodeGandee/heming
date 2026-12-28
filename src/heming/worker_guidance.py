"""Literal worker instructions shared by fleet authoring, service and client."""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal, Self, TypedDict

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

CATALOG_VERSION = 1
# Check the same resolved strings at authoring, publication and live revision.
GUIDANCE_SECRET = re.compile(
    r"(?i)bearer\s|(?:token|password|secret|api_key)\s*[:=]|admin\.sock|manager-state/|manager\.sqlite3|private.pass|postgres(?:ql)?(?:\+\w+)?://|://[^/\s]+@"
)
GATEWAY_PROMPT = (
    "Run `heming-run-mgr agent reminders` to check your current reminders. "
    "Follow them only while authorized."
)
_Text = Annotated[str, Field(pattern=r"\S")]
_Objectives = Annotated[list[_Text], Field(min_length=1)]
type _Row = dict[str, Any]


class _UniqueYamlLoader(yaml.SafeLoader):  # type: ignore[misc]
    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        result = super().construct_mapping(node, deep=deep)
        if len(result) != len(node.value):
            raise ValueError(
                f"duplicate mapping key at line {node.start_mark.line + 1}"
            )
        return result


def _parse_yaml_mapping(text: str) -> dict[str, Any]:
    """Decode one YAML mapping strictly, rejecting duplicate keys."""
    try:
        data = yaml.load(text, Loader=_UniqueYamlLoader)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ValueError("invalid YAML" + where) from None
    if not isinstance(data, dict) or not all(isinstance(k, str) for k in data):
        raise ValueError("expected a mapping with string keys")
    return data


def channel_bindings(channels: _Row) -> _Row:
    """Project stable membership independently of the current agent gateway.

    Parameters
    ----------
    channels
        Public contacts verified by the attachment controller.

    Returns
    -------
    dict
        Binding fields that must survive a restart, including the selected
        plugin instance and actor generation.
    """
    result = dict(channels)
    if "cccc" in channels:
        result["cccc"] = {
            k: v for k, v in channels["cccc"].items() if k != "gateway_incarnation"
        }
    return result


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Constraints(_Strict):
    """Independent, instructional lists in display order."""

    allows: list[_Text] = Field(default_factory=list)
    forbids: list[_Text] = Field(default_factory=list)
    extra: list[_Text] = Field(default_factory=list)


class CustomBlock(_Strict):
    """One complete author-named Markdown section."""

    title: Annotated[
        _Text, Field(json_schema_extra={"allOf": [{"pattern": r"^[^\r\n]+$"}]})
    ]

    @field_validator("title")
    @classmethod
    def _single_line(cls, text: str) -> str:
        if "\n" in text or "\r" in text:
            raise ValueError("expected a single line")
        return text

    description: _Text
    content: _Text


def _wire(data: _Row) -> _Row:
    # Sorted JSON object keys must never change the order of authored blocks.
    if "custom" in data:
        data["custom"] = [{"name": k, **v} for k, v in data["custom"].items()]
    return data


def _unwire(row: _Row) -> _Row:
    if not isinstance(row, dict):
        raise TypeError("invalid guidance task")
    if "custom" not in row:
        return row
    if not isinstance(row["custom"], list):
        raise TypeError("invalid ordered custom blocks")
    custom: dict[str, _Row] = {}
    for entry in row["custom"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            raise TypeError("invalid ordered custom block")
        name = entry["name"]
        if name in custom:
            raise ValueError("duplicate custom block")
        custom[name] = {k: v for k, v in entry.items() if k != "name"}
    return {**row, "custom": custom}


class TaskPatch(_Strict):
    """Partial assignment with omission tracked separately from explicit clears.

    Attributes
    ----------
    objectives, constraints, custom, reminders
        Only explicitly supplied fields participate in resolution.
    """

    objectives: _Objectives = Field(default_factory=list)
    constraints: Constraints = Field(default_factory=Constraints)
    custom: dict[_Text, CustomBlock] = Field(
        default_factory=dict, json_schema_extra={"additionalProperties": False}
    )
    reminders: list[_Text] = Field(default_factory=list)

    def wire(self) -> _Row:
        """Return the sparse update with custom order preserved."""
        return _wire(self.model_dump(exclude_unset=True))


class Task(TaskPatch):
    """Fully resolved instructions for one logical member."""

    objectives: _Objectives = Field(...)

    def merge(self, patch: TaskPatch) -> Task:
        """Apply one sparse change without sharing mutable values.

        Parameters
        ----------
        patch
            Initial override or subsequent authenticated edit.
        """
        data = self.model_dump()
        changes = patch.model_dump(exclude_unset=True)
        for key in ("constraints", "custom"):
            if key in changes and (key == "constraints" or changes[key]):
                data[key].update(changes.pop(key))
        return Task.model_validate(data | changes)

    def wire(self) -> _Row:
        """Return the full effective task for durable, order-sensitive storage."""
        return _wire(self.model_dump())

    @classmethod
    def from_wire(cls, row: _Row) -> Self:
        """Revalidate a task with ordered custom entries from storage."""
        return cls.model_validate(_unwire(row))


class GuidanceDocument(_Strict):
    """Versioned seed for an entire fleet.

    Attributes
    ----------
    task
        Shared base task.
    by_instance
        Sparse overrides keyed by final logical member name.
    """

    schema_version: Literal[1]
    task: Task
    by_instance: dict[_Text, TaskPatch] = Field(
        default_factory=dict, json_schema_extra={"additionalProperties": False}
    )

    @field_validator("schema_version", mode="before")
    @classmethod
    def _integer(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("expected an integer schema version")
        return value

    def resolve(self, name: str | None = None) -> Task:
        """Resolve one name, using shared instructions when there is no override."""
        return self.task.merge(self.by_instance.get(name or "", TaskPatch()))

    def wire(self) -> _Row:
        """Serialize the shared task once and retain sparse overrides."""
        return {
            "schema_version": self.schema_version,
            "task": self.task.wire(),
            "by_instance": {k: v.wire() for k, v in self.by_instance.items()},
        }

    @classmethod
    def from_wire(cls, row: _Row) -> Self:
        """Restore and validate a seed after SQL or JSON transport."""
        if not isinstance(row, dict) or not isinstance(
            row.get("by_instance", {}), dict
        ):
            raise TypeError("invalid guidance seed")
        return cls.model_validate(
            {
                **row,
                "task": _unwire(row.get("task", {})),
                "by_instance": {
                    k: _unwire(v) for k, v in row.get("by_instance", {}).items()
                },
            }
        )


def parse_guidance(raw: bytes) -> GuidanceDocument:
    """Validate literal UTF-8 YAML, reporting locations without input values.

    Parameters
    ----------
    raw
        Contents of one authoring or protected seed file.
    """
    try:
        return GuidanceDocument.model_validate(_parse_yaml_mapping(raw.decode("utf-8")))
    except ValidationError as exc:
        error = exc.errors(include_input=False)[0]
        path = ".".join(map(str, error["loc"]))
        raise ValueError(f"guidance.{path}: {error['type']}") from None
    except (UnicodeError, OverflowError, RecursionError):
        raise ValueError("invalid UTF-8 guidance document") from None
    except ValueError as exc:
        # PyYAML's scalar constructors can raise errors containing source text.
        if str(exc).startswith(
            ("invalid YAML", "duplicate mapping key", "expected a mapping")
        ):
            raise
        raise ValueError("invalid guidance scalar") from None


class GuidanceBlock(TypedDict):
    """An authored block with independent presentation metadata and typed content."""

    id: str
    title: str
    description: str
    content: list[str] | dict[str, list[str]] | str


_DESCRIPTIONS = {
    "objectives": ("Objectives", "Use these goals to plan and assess your work."),
    "constraints": (
        "Constraints",
        "Follow these rules within the permissions available to you.",
    ),
    "reminders": (
        "Reminders",
        "Consider these instructions only while authorized to work.",
    ),
}


def _block(key: str, content: list[str] | dict[str, list[str]]) -> GuidanceBlock:
    title, description = _DESCRIPTIONS[key]
    return GuidanceBlock(id=key, title=title, description=description, content=content)


def task_blocks(task: Task) -> list[_Row]:
    """Build objectives, populated constraints and custom sections in order."""
    blocks: list[_Row] = [dict(_block("objectives", task.objectives.copy()))]
    rules = {k: v for k, v in task.constraints.model_dump().items() if v}
    if rules:
        blocks.append(dict(_block("constraints", rules)))
    blocks.extend(
        {"id": "custom." + k, **v.model_dump()} for k, v in task.custom.items()
    )
    return blocks


def reminder_blocks(task: Task) -> list[_Row]:
    """Build the authorized reminder view, with no implicit defaults."""
    return [dict(_block("reminders", task.reminders.copy()))] if task.reminders else []


def validate_blocks(blocks: list[_Row], *, reminders: bool = False) -> None:
    """Check one authored view against the catalog, types and declaration order.

    Parameters
    ----------
    blocks
        Authored sections only, independently of runtime evidence.
    reminders
        Select the dedicated reminder view.
    """
    if not isinstance(blocks, list):
        raise TypeError("expected guidance blocks")
    values: _Row = {"objectives": ["unused"]} if reminders else {}
    for block in blocks:
        if not isinstance(block, dict) or not isinstance(block.get("id"), str):
            raise TypeError("invalid guidance block")
        key = block["id"]
        if key.startswith("custom."):
            values.setdefault("custom", {})[key[7:]] = {
                k: v for k, v in block.items() if k != "id"
            }
        elif key in _DESCRIPTIONS:
            values[key] = block.get("content")
        else:
            raise ValueError("unknown guidance block")
    task = Task.model_validate(values)
    if blocks != (reminder_blocks(task) if reminders else task_blocks(task)):
        raise ValueError("inconsistent guidance blocks")


def _items(items: list[str]) -> str:
    return "\n".join("- " + item.rstrip("\n").replace("\n", "\n  ") for item in items)


def render_blocks(blocks: list[_Row]) -> str:
    """Format validated assignment blocks, ending nonempty output with one LF."""
    parts = []
    for block in blocks:
        body = block["content"]
        if block["id"] == "constraints":
            body = "\n\n".join(
                f"### {name.title()}\n\n{_items(body[name])}"
                for name in ("allows", "forbids", "extra")
                if name in body
            )
        elif isinstance(body, list):
            body = _items(body)
        description = block["description"].rstrip("\n")
        parts.append(f"## {block['title']}\n\n{description}\n\n" + body.rstrip("\n"))
    return "\n\n".join(parts) + ("\n" if parts else "")
