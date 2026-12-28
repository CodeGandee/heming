"""Keep the initial per-worker guidance handoff outside the public run tree."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any

from heming.worker_guidance import GuidanceDocument, parse_guidance

from .common import canonical_revision, yaml_bytes
from .guidance_catalog import (
    FrozenCatalog,
    protect_guidance,
    read_protected_guidance,
)
from .guidance_composition import (
    ComposedGuidance,
    compose_guidance,
    parse_base,
    shared_objectives,
)
from .materials import frozen_catalog

type _Row = dict[str, Any]
type _Rows = dict[str, _Row]


@dataclass(frozen=True, slots=True)
class BoundGuidance:
    """Verified private assignment paired with a public instantiation.

    Attributes
    ----------
    seed, seed_sha256
        Ordinary service document and digest of its exact serialized bytes.
    binding_sha256
        Identity of the private composition record, absent for a plain v1 fleet.
    members
        The initial operator views, when the run used composition.
    """

    seed: GuidanceDocument
    seed_sha256: str
    binding_sha256: str | None
    members: dict[str, ComposedGuidance]


@dataclass(frozen=True, slots=True)
class _Prepared:
    seed: bytes
    receipt: bytes

    @property
    def digest(self) -> str:
        return sha256(self.receipt).hexdigest()

    def protect(self, output: Path, *, dry_run: bool) -> None:
        for body in (self.seed, self.receipt):
            protect_guidance(
                output.parent / "inputs",
                sha256(body).hexdigest(),
                body,
                dry_run=dry_run,
            )


def binding_reference(fleet: _Row, record: _Row) -> str | None:
    """Validate the public reference without opening private files.

    Parameters
    ----------
    fleet, record
        Verified snapshot specification and its public binding record.

    Returns
    -------
    str or None
        Verified SHA-256 digest of the private guidance binding receipt, if any.
    """
    key = "guidance_binding_sha256"
    if "guidance_catalog_sha256" not in fleet:
        if key in record:
            raise ValueError("unexpected private guidance reference")
        return None
    digest = record.get(key)
    if not isinstance(digest, str) or re.fullmatch("[0-9a-f]{64}", digest) is None:
        raise ValueError("missing or invalid guidance binding reference")
    return digest


def _identity(fleet: _Row, config: _Row, agents: _Rows) -> _Row:
    return {
        "version": 1,
        "task": fleet["task"],
        "catalog_sha256": fleet["guidance_catalog_sha256"],
        **{key: config[key] for key in ("fleet_id", "run_id", "registration")},
        "roster": {
            name: {key: row[key] for key in ("class", "team", "role")}
            for name, row in sorted(agents.items())
        },
    }


def _check_names(names: set[str], agents: _Rows) -> None:
    if not names <= agents.keys():
        raise ValueError("guidance.by_instance references unknown or renamed workers")


def _seed(objectives: list[str], members: dict[str, ComposedGuidance]) -> bytes:
    body = yaml_bytes(
        {
            "schema_version": 1,
            "task": {"objectives": objectives},
            "by_instance": {
                name: member.task.model_dump(mode="json")
                for name, member in members.items()
            },
        }
    )
    document = parse_guidance(body)
    for name, member in members.items():
        if document.resolve(name).wire() != member.task.wire():
            raise ValueError(f"guidance for {name} changed during serialization")
    return body


def _sources(catalog: FrozenCatalog, choice: str | None) -> list[str]:
    return [
        sha256(raw).hexdigest() for _, raw in (catalog.base, *catalog.layers(choice))
    ]


def prepare_guidance(
    fleet: _Row,
    config: _Row,
    agents: _Rows,
    catalog: FrozenCatalog,
    selections: dict[str, str | None],
) -> _Prepared | None:
    """Validate every selected member and build the protected handoff in memory.

    Parameters
    ----------
    fleet, config, agents
        Frozen selection, run identity and final expanded roster.
    catalog, selections
        Verified sources and single guide choice per final name.

    Returns
    -------
    _Prepared or None
        Protected bytes for a composed binding. A plain v1 run keeps its seed.
    """
    raw = catalog.base[1]
    if "guidance_catalog_sha256" not in fleet:
        _legacy(raw, agents)
        return None
    _check_names(set(parse_base(raw).by_instance), agents)
    objectives = shared_objectives(raw, force=True)
    members = {}
    records = {}
    for name in sorted(agents):
        choice = selections[name]
        try:
            member = compose_guidance(
                catalog.base, catalog.layers(choice), agent=name, force=True
            )
        except ValueError as exc:
            raise ValueError(f"guidance for {name}: {exc}") from None
        members[name] = member
        records[name] = {
            "guide": choice,
            "sources": _sources(catalog, choice),
            "document": member.document,
            "trace": member.trace,
            "effective_sha256": canonical_revision(member.task.wire()),
        }
    seed = _seed(objectives, members)
    receipt = {
        "identity": _identity(fleet, config, agents),
        "seed_sha256": sha256(seed).hexdigest(),
        "members": records,
    }
    return _Prepared(seed, json.dumps(receipt, separators=(",", ":")).encode())


def _legacy(raw: bytes, agents: _Rows) -> GuidanceDocument:
    seed = parse_guidance(raw)
    _check_names(set(seed.by_instance), agents)
    for name in agents:
        seed.resolve(name)
    return seed


def read_binding(
    inputs: Path, fleet: _Row, docs: _Rows, reference: str | None
) -> BoundGuidance:
    """Verify the immutable binding and its seed without evaluating instructions.

    Parameters
    ----------
    inputs, fleet, docs, reference
        Public snapshot path, verified fleet and run documents, and the checked
        binding reference from the public provenance record.

    Returns
    -------
    BoundGuidance
        Verified initial guidance and per-member traces.
    """
    catalog = frozen_catalog(inputs)
    agents = docs["agents"]
    if reference is None:
        return BoundGuidance(
            _legacy(catalog.base[1], agents), fleet["task"]["guidance_sha256"], None, {}
        )
    body = read_protected_guidance(inputs, reference)
    try:
        receipt = json.loads(body)
        if receipt["identity"] != _identity(fleet, docs["config"], agents):
            raise ValueError
        digest = receipt["seed_sha256"]
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError
        records = receipt["members"]
        if not isinstance(records, dict) or records.keys() != agents.keys():
            raise ValueError
    except (ValueError, TypeError, KeyError, RecursionError):
        raise ValueError(
            "guidance binding differs from the frozen run or roster"
        ) from None
    seed = parse_guidance(read_protected_guidance(inputs, digest))
    if seed.by_instance.keys() != agents.keys():
        raise ValueError("guidance seed differs from the bound roster")
    members = {}
    for name, entry in records.items():
        task = seed.resolve(name)
        try:
            if (
                entry["sources"] != _sources(catalog, entry["guide"])
                or entry["effective_sha256"] != canonical_revision(task.wire())
                or not isinstance(entry["document"], dict)
                or not isinstance(entry["trace"], dict)
            ):
                raise ValueError
            members[name] = ComposedGuidance(
                document=entry["document"],
                task=task,
                trace={**entry["trace"], "agent_guidance": entry["guide"]},
            )
        except (ValueError, TypeError, KeyError):
            raise ValueError(f"guidance binding mismatch for {name}") from None
    return BoundGuidance(seed, digest, reference, members)


def bound_guidance(path: Path) -> dict[str, ComposedGuidance]:
    """Return the verified initial guidance for every bound worker.

    Parameters
    ----------
    path : Path
        Public instantiation directory with its adjacent operator handoff.

    Returns
    -------
    dict of str to ComposedGuidance
        Verified initial guidance per logical worker.
    """
    from .binding import verified_binding

    _, docs, bound = verified_binding(path)
    if bound.binding_sha256:
        return bound.members
    base = ("guidance.yaml", yaml_bytes(bound.seed.model_dump(exclude_unset=True)))
    return {name: compose_guidance(base, agent=name) for name in docs["agents"]}
