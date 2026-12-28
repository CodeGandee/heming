"""JSON documents and the packaged persona schema."""

from __future__ import annotations

import json
import math
from collections.abc import Iterable
from functools import cache
from importlib.resources import files
from typing import cast

from jsonschema import Draft202012Validator, ValidationError

type JSONValue = None | bool | int | float | str | list[JSONValue] | JSONObject
type JSONObject = dict[str, JSONValue]


class PersonaError(ValueError):
    """Report invalid persona data or rendering options."""


def persona_schema() -> JSONObject:
    """Load a fresh copy of the packaged persona JSON Schema.

    Returns
    -------
    JSONObject
        Draft 2020-12 schema for standalone and wrapped persona documents.
    """
    resource = files("heming.personas").joinpath("persona.schema.json")
    return cast(JSONObject, json.loads(resource.read_text(encoding="utf-8")))


@cache
def _validator() -> Draft202012Validator:
    return Draft202012Validator(persona_schema())


def _field(path: Iterable[str | int]) -> str:
    field = "$"
    for key in path:
        if isinstance(key, str) and key.isidentifier():
            field += f".{key}"
        else:
            field += f"[{json.dumps(key)}]"
    return field


def _check_json(value: object, path: tuple[str | int, ...] = ()) -> None:
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as error:
            raise PersonaError(f"{_field(path)} must be valid UTF-8 text") from error
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise PersonaError(f"{_field(path)} must have string keys")
            child = (*path, key)
            _check_json(key, child)
            _check_json(item, child)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _check_json(item, (*path, index))
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise PersonaError(f"{_field(path)} must be a finite JSON number")
    elif value is not None and not isinstance(value, int):
        raise PersonaError(f"{_field(path)} must be a JSON value")


def _decode_json(data: str | bytes) -> object:
    try:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        return json.loads(text)
    except UnicodeDecodeError as error:
        raise PersonaError(f"Invalid UTF-8 at byte {error.start}") from error
    except json.JSONDecodeError as error:
        raise PersonaError(
            f"Invalid JSON at line {error.lineno}, column {error.colno}: {error.msg}"
        ) from error
    except (ValueError, RecursionError) as error:
        raise PersonaError(f"Invalid JSON: {error}") from error


def validate_persona(document: object) -> JSONObject:
    """Validate a decoded persona and return its complete document.

    Parameters
    ----------
    document : object
        A standalone profile or a document containing a profile under
        ``persona``. Values must be representable as JSON.

    Returns
    -------
    JSONObject
        The validated document, including any wrapper or metadata.

    Raises
    ------
    PersonaError
        If the document contains invalid JSON values or violates the schema.
    """
    try:
        _check_json(document)
        _validator().validate(document)
    except ValidationError as error:
        raise PersonaError(f"{_field(error.absolute_path)}: {error.message}") from error
    except RecursionError as error:
        raise PersonaError("JSON nesting exceeds the supported depth") from error
    return cast(JSONObject, document)


def parse_persona(data: str | bytes) -> JSONObject:
    """Decode and validate a persona JSON document.

    Parameters
    ----------
    data : str or bytes
        JSON text or UTF-8 bytes.

    Returns
    -------
    JSONObject
        The full validated document.

    Raises
    ------
    PersonaError
        If the text cannot be decoded as a valid persona.
    """
    return validate_persona(_decode_json(data))


def extract_profile(document: JSONObject) -> JSONObject:
    """Return the inner profile object from a standalone or wrapped persona.

    Parameters
    ----------
    document : JSONObject
        Validated standalone or wrapped persona document.

    Returns
    -------
    JSONObject
        The profile mapping containing ``name`` and optional persona fields.
    """
    if "persona" in document:
        return cast(JSONObject, document["persona"])
    return document


_profile = extract_profile


def _encode_persona(document: JSONObject) -> str:
    try:
        return (
            json.dumps(document, ensure_ascii=False, allow_nan=False, indent=2) + "\n"
        )
    except (ValueError, RecursionError) as error:
        raise PersonaError(f"Cannot encode persona JSON: {error}") from error
