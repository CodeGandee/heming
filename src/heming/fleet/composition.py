"""Compose generation arguments and interpret structured persona input."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from threading import RLock
from typing import Any

from hydra import compose as hydra_compose
from hydra import initialize_config_dir
from hydra.core.global_hydra import GlobalHydra
from hydra.core.object_type import ObjectType
from hydra.core.override_parser.overrides_parser import OverridesParser
from hydra.errors import HydraException
from hydra.plugins.config_source import ConfigResult, ConfigSource
from omegaconf import OmegaConf
from omegaconf.errors import OmegaConfBaseException
from omegaconf.grammar.gen.OmegaConfGrammarParser import OmegaConfGrammarParser
from omegaconf.grammar_parser import parse
from yaml import YAMLError  # type: ignore[import-untyped]

from heming.personas import JSONObject, validate_persona

from .common import read_yaml, render

_LOCK = RLock()
_RESERVED = re.compile(r"(?:^|[.@/ ])hydra(?:$|[.@/])")


def _has_resolver(value: str) -> bool:
    nodes = [parse(value)]
    while nodes:
        node = nodes.pop()
        if isinstance(node, OmegaConfGrammarParser.InterpolationResolverContext):
            return True
        nodes.extend(node.getChild(i) for i in range(node.getChildCount()))
    return False


def check_references(value: object, location: str = "configuration") -> None:
    """Check interpolation syntax without evaluating any resolver.

    Parameters
    ----------
    value : object
        Unresolved ordinary data, before merging or accessing config nodes.
    location : str, optional
        Safe diagnostic path for this mapping, sequence or value.
    """
    if isinstance(value, dict):
        for key, item in value.items():
            check_references(item, f"{location}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            check_references(item, f"{location}[{index}]")
    elif isinstance(value, str) and "${" in value:
        try:
            if _has_resolver(value):
                raise ValueError(f"{location}: resolver calls are forbidden")
        except (OmegaConfBaseException, RecursionError):
            raise ValueError(f"{location}: invalid interpolation") from None


def _check_selection(value: object) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            _check_selection(key)
            _check_selection(item)
    elif isinstance(value, list):
        for item in value:
            _check_selection(item)
    elif isinstance(value, str) and (
        _RESERVED.search(value) or ".." in Path(value).parts or "://" in value
    ):
        raise ValueError("unsafe Hydra configuration selection")


class _RetainedSource(ConfigSource):
    """Check each selected file before Hydra can evaluate its defaults."""

    def __init__(self, delegate: ConfigSource) -> None:
        super().__init__(delegate.provider, delegate.full_path())
        self.delegate = delegate

    @staticmethod
    def scheme() -> str:
        return "file"

    def _check_path(self, key: str) -> None:
        root = Path(self.path)
        path = root / key
        if not path.is_relative_to(root) or path.resolve() != path:
            raise ValueError("redirected configuration reference")

    def available(self) -> bool:
        return self.delegate.available()

    def is_group(self, config_path: str) -> bool:
        self._check_path(config_path)
        return self.delegate.is_group(config_path)

    def is_config(self, config_path: str) -> bool:
        self._check_path(self._normalize_file_name(config_path))
        return self.delegate.is_config(config_path)

    def list(self, config_path: str, results_filter: ObjectType | None) -> list[str]:
        self._check_path(config_path)
        return self.delegate.list(config_path, results_filter)

    def load_config(self, config_path: str) -> ConfigResult:
        filename = self._normalize_file_name(config_path)
        self._check_path(filename)
        if (Path(self.path) / filename).stat().st_nlink != 1:
            raise ValueError("linked configuration source")
        try:
            result = self.delegate.load_config(config_path)
        except (ValueError, OverflowError):
            raise ValueError("invalid configuration source") from None
        data = OmegaConf.to_container(result.config, resolve=False)
        check_references(data)
        _check_selection(result.header.get("package"))
        if isinstance(data, dict):
            if "hydra" in data:
                raise ValueError("Hydra runtime settings are reserved")
            _check_selection(data.get("defaults"))
        return result


def _protect_inputs(overrides: Sequence[str]) -> None:
    for override in OverridesParser.create().parse_overrides(list(overrides)):
        _check_selection(override.key_or_group)
        _check_selection(override.package)
        if override.is_sweep_override():
            raise ValueError("expected a single configuration selection")
        check_references(override.value(), "override")
    loader = GlobalHydra.instance().config_loader()
    sources = loader.get_sources()
    for index, source in enumerate(sources):
        if source.provider == "main" and source.scheme() == "file":
            sources[index] = _RetainedSource(source)
            if loader.get_sources()[index] is sources[index]:
                return
    raise ValueError("expected a local Hydra configuration source")


def compose(
    directory: Path,
    name: str,
    overrides: Sequence[str] = (),
    *,
    standalone: bool = False,
) -> dict[str, Any]:
    """Resolve one Hydra entry without changing the working directory.

    Parameters
    ----------
    directory, name
        Configuration root and relative primary config name.
    overrides
        Ordered, single-run Hydra overrides.
    standalone
        Allow ordinary OmegaConf resolvers when the caller only requests
        a standalone composition and no generation record will be retained.

    Returns
    -------
    dict
        A standalone mapping with interpolations resolved.
    """
    if not name or Path(name).is_absolute() or ".." in Path(name).parts:
        raise ValueError("expected a relative configuration name")
    if not directory.is_dir():
        raise ValueError("configuration directory does not exist")
    if not standalone and directory.resolve() != directory.absolute():
        raise ValueError("redirected configuration directory")
    try:
        with (
            _LOCK,
            initialize_config_dir(
                config_dir=str(directory.resolve()), version_base="1.3"
            ),
        ):
            if not standalone:
                _protect_inputs(overrides)
            config = hydra_compose(config_name=name, overrides=list(overrides))
            if not standalone:
                check_references(OmegaConf.to_container(config, resolve=False))
            result = OmegaConf.to_container(config, resolve=True, throw_on_missing=True)
    except (
        HydraException,
        OmegaConfBaseException,
        YAMLError,
        OSError,
        RuntimeError,
    ) as exc:
        key = getattr(exc, "full_key", None) or getattr(exc, "missing_cfg_file", None)
        field = f" at {key}" if key else ""
        raise ValueError(
            f"configuration {name}{field}: {type(exc).__name__}, check defaults, references and overrides"
        ) from None
    if not isinstance(result, dict):
        raise TypeError("expected a configuration mapping")
    if not all(isinstance(k, str) for k in result):
        raise ValueError("expected string configuration keys")
    return {str(k): v for k, v in result.items()}


def persona(path: Path, context: Mapping[str, Any]) -> JSONObject:
    """Render persona string values for operator or specialization interpretation.

    Parameters
    ----------
    path, context
        Selected YAML/JSON persona file and template variables. Only values
        are rendered.

    Returns
    -------
    JSONObject
        Validated persona with the original wrapper and metadata.
    """

    def visit(item: Any) -> Any:
        if isinstance(item, dict):
            return {k: visit(v) for k, v in item.items()}
        if isinstance(item, list):
            return [visit(v) for v in item]
        return render(item, context) if isinstance(item, str) else item

    return validate_persona(visit(read_yaml(path)))
