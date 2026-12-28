"""First-class typed persona and peer-directory card models."""

from __future__ import annotations

import copy
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, cast

from ._documents import (
    JSONObject,
    JSONValue,
    PersonaError,
    extract_profile,
    validate_persona,
)
from ._files import load_persona


def _clean_text(value: JSONValue | None) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


def _clean_list(value: JSONValue | None) -> tuple[str, ...]:
    if isinstance(value, str):
        cleaned = value.strip()
        return (cleaned,) if cleaned else ()
    if not isinstance(value, list):
        return ()
    items: list[str] = []
    for entry in value:
        if isinstance(entry, str):
            text = entry.strip()
            if text:
                items.append(text)
    return tuple(items)


@dataclass(frozen=True, slots=True)
class PeerPersonaCard:
    """Public peer-discovery projection of an agent's persona and placement.

    Attributes
    ----------
    name : str
        Persona display name.
    agent_id : str or None
        Logical agent instance name in a bound fleet, when known.
    role : str or None
        Logical role name inside the agent's team, when known.
    team : str or None
        Logical team name, when known.
    occupation_title : str or None
        Public occupation title from the persona profile.
    summary : str or None
        Explicit public summary authored for peer discovery.
    skills : tuple of str
        Public areas of expertise.
    style : str or None
        Communication style summary.
    communication_norms : tuple of str
        Preferred collaboration and communication norms.
    channels : tuple of str
        Communication channels or group names where this peer is reachable.
    """

    name: str
    agent_id: str | None = None
    role: str | None = None
    team: str | None = None
    occupation_title: str | None = None
    summary: str | None = None
    skills: tuple[str, ...] = ()
    style: str | None = None
    communication_norms: tuple[str, ...] = ()
    channels: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise PersonaError("PeerPersonaCard.name must be nonblank text")

    @property
    def effective_summary(self) -> str | None:
        """Return the authored summary or a concise public fallback."""
        if self.summary:
            return self.summary
        parts: list[str] = []
        if self.occupation_title:
            parts.append(self.occupation_title)
        if self.skills:
            parts.append(", ".join(self.skills[:3]))
        if not parts:
            return None
        return " — ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the card to a compact JSON-compatible public mapping.

        Returns
        -------
        dict of str to Any
            Public peer metadata safe for teammate discovery directories.
        """
        data: dict[str, Any] = {"name": self.name}
        if self.agent_id:
            data["agent_id"] = self.agent_id
        if self.team:
            data["team"] = self.team
        if self.role:
            data["role"] = self.role
        if self.occupation_title:
            data["occupation_title"] = self.occupation_title
        if summary := self.effective_summary:
            data["summary"] = summary
        if self.skills:
            data["skills"] = list(self.skills)
        if self.style:
            data["style"] = self.style
        if self.communication_norms:
            data["communication_norms"] = list(self.communication_norms)
        if self.channels:
            data["channels"] = list(self.channels)
        return data


@dataclass(frozen=True, slots=True)
class Persona:
    """First-class validated persona profile with system and peer projections.

    Attributes
    ----------
    name : str
        Required nonblank persona name.
    summary : str or None
        Optional public summary for peer discovery.
    occupation : Mapping of str to JSONValue
        Occupation metadata mapping (may include ``title``, ``domain``, etc.).
    occupation_title : str or None
        Normalized ``occupation.title`` text if present.
    skills : tuple of str
        Normalized list of persona skills and areas of expertise.
    traits : tuple of str
        Normalized ``personality.traits`` entries.
    behaviors : tuple of str
        Normalized ``behaviors.general`` work habits.
    style : str or None
        Normalized communication style text.
    communication_norms : tuple of str
        Normalized communication and collaboration norms.
    document : JSONObject
        Full validated source document, including any envelope metadata.
    """

    name: str
    summary: str | None
    occupation: Mapping[str, JSONValue]
    occupation_title: str | None
    skills: tuple[str, ...]
    traits: tuple[str, ...]
    behaviors: tuple[str, ...]
    style: str | None
    communication_norms: tuple[str, ...]
    document: JSONObject

    @classmethod
    def from_document(cls, document: object) -> Persona:
        """Validate a decoded persona document and construct a typed model.

        Parameters
        ----------
        document : object
            Standalone profile or wrapped persona mapping.

        Returns
        -------
        Persona
            Validated first-class persona instance.
        """
        validated = validate_persona(document)
        stored = cast(JSONObject, copy.deepcopy(validated))
        profile = extract_profile(stored)

        raw_occ = profile.get("occupation")
        occupation: Mapping[str, JSONValue] = (
            MappingProxyType(dict(raw_occ))
            if isinstance(raw_occ, dict)
            else MappingProxyType({})
        )
        raw_personality = profile.get("personality")
        traits = (
            _clean_list(raw_personality.get("traits"))
            if isinstance(raw_personality, dict)
            else ()
        )
        raw_behaviors = profile.get("behaviors")
        behaviors = (
            _clean_list(raw_behaviors.get("general"))
            if isinstance(raw_behaviors, dict)
            else ()
        )

        return cls(
            name=str(profile["name"]).strip(),
            summary=_clean_text(profile.get("summary")),
            occupation=occupation,
            occupation_title=_clean_text(occupation.get("title")),
            skills=_clean_list(profile.get("skills")),
            traits=traits,
            behaviors=behaviors,
            style=_clean_text(profile.get("style")),
            communication_norms=_clean_list(profile.get("communication_norms")),
            document=stored,
        )

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> Persona:
        """Load and validate a persona model from a JSON or YAML file.

        Parameters
        ----------
        path : str or path-like
            Path to a regular persona file.

        Returns
        -------
        Persona
            Validated first-class persona instance.
        """
        return cls.from_document(load_persona(path))

    def to_document(self) -> JSONObject:
        """Return an independent copy of the full validated persona document.

        Returns
        -------
        JSONObject
            Complete validated document preserving any wrapper and metadata.
        """
        return cast(JSONObject, copy.deepcopy(self.document))

    def to_peer_card(
        self,
        *,
        agent_id: str | None = None,
        role: str | None = None,
        team: str | None = None,
        channels: Sequence[str] = (),
    ) -> PeerPersonaCard:
        """Build a public peer-directory card suitable for teammate discovery.

        Parameters
        ----------
        agent_id : str or None, optional
            Logical agent instance ID in a bound fleet.
        role : str or None, optional
            Team role name.
        team : str or None, optional
            Team identifier.
        channels : sequence of str, optional
            Reachable communication channels or groups.

        Returns
        -------
        PeerPersonaCard
            Public discovery card omitting private internal work habits and envelope secrets.
        """
        clean_channels = tuple(
            ch.strip() for ch in channels if isinstance(ch, str) and ch.strip()
        )
        return PeerPersonaCard(
            name=self.name,
            agent_id=agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None,
            role=role.strip() if isinstance(role, str) and role.strip() else None,
            team=team.strip() if isinstance(team, str) and team.strip() else None,
            occupation_title=self.occupation_title,
            summary=self.summary,
            skills=self.skills,
            style=self.style,
            communication_norms=self.communication_norms,
            channels=clean_channels,
        )
