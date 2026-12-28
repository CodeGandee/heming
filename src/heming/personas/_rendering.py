"""Render validated personas for system prompts and public peer directories."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from textwrap import indent

from ._documents import (
    JSONObject,
    JSONValue,
    PersonaError,
    _field,
    extract_profile,
    validate_persona,
)
from ._model import PeerPersonaCard, Persona


@dataclass(frozen=True, slots=True)
class PersonaSection:
    """Select a profile value and optionally give it a Markdown heading.

    Attributes
    ----------
    path : tuple of str
        Keys to follow from the profile object to a text value or array.
    heading : str or None
        Heading text without the Markdown heading marker.
    """

    path: tuple[str, ...]
    heading: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.path, tuple)
            or not self.path
            or any(not isinstance(key, str) for key in self.path)
        ):
            raise PersonaError("A section path must be a nonempty tuple of keys")
        if self.heading is not None and (
            not isinstance(self.heading, str)
            or not self.heading.strip()
            or self.heading.splitlines() != [self.heading]
        ):
            raise PersonaError("A section heading must be nonblank single-line text")


_DEFAULT_SECTIONS = (
    PersonaSection(("occupation", "title")),
    PersonaSection(("summary",), "Summary"),
    PersonaSection(("skills",), "Expertise"),
    PersonaSection(("personality", "traits"), "Working tendencies"),
    PersonaSection(("behaviors", "general"), "Work habits"),
    PersonaSection(("style",), "Communication style"),
    PersonaSection(("communication_norms",), "Communication norms"),
)


def _format_bullets(items: Sequence[str]) -> str:
    bullets: list[str] = []
    for item in items:
        text = item.strip()
        if text:
            bullets.append("- " + indent(text, "  ").removeprefix("  "))
    return "\n".join(bullets)


def _section_content(profile: JSONObject, path: tuple[str, ...]) -> str:
    value: JSONValue = profile
    for index, key in enumerate(path):
        if not isinstance(value, dict):
            raise PersonaError(
                f"{_field(path[:index])} must be an object to select {_field(path)}"
            )
        if key not in value:
            return ""
        value = value[key]

    if isinstance(value, str):
        return value.strip()
    if not isinstance(value, list):
        raise PersonaError(f"{_field(path)} must be text or an array of text")

    texts: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise PersonaError(f"{_field((*path, index))} must be text")
        texts.append(item)
    return _format_bullets(texts)


def render_persona(
    document: object, *, sections: Sequence[PersonaSection] | None = None
) -> str:
    """Render a persona as Markdown for use in a system message.

    Parameters
    ----------
    document : object
        Decoded persona JSON (standalone or wrapped) or a ``Persona`` instance.
    sections : sequence of PersonaSection or None, optional
        Profile fields and optional headings in the desired order. The
        default uses the occupation title, summary, skills, traits, work
        habits, communication style, and communication norms. Missing or
        blank sections are omitted.

    Returns
    -------
    str
        A Markdown fragment, or an empty string if there is no text to render.

    Raises
    ------
    PersonaError
        If the document violates the schema or a section cannot be rendered.
    """
    raw = document.to_document() if isinstance(document, Persona) else document
    profile = extract_profile(validate_persona(raw))
    selection = _DEFAULT_SECTIONS if sections is None else sections
    if not isinstance(selection, Sequence):
        raise PersonaError(
            "Sections must be an ordered sequence of PersonaSection values"
        )
    blocks = ["## Working persona"]
    for section in selection:
        if not isinstance(section, PersonaSection):
            raise PersonaError("Sections must be PersonaSection values")
        content = _section_content(profile, section.path)
        if content:
            if section.heading is not None:
                content = f"### {section.heading.strip()}\n\n{content}"
            blocks.append(content)
    if len(blocks) == 1:
        return ""
    return "\n\n".join(blocks) + "\n"


def build_peer_card(
    document: object,
    *,
    agent_id: str | None = None,
    role: str | None = None,
    team: str | None = None,
    channels: Sequence[str] = (),
) -> PeerPersonaCard:
    """Construct a public peer-discovery card from a persona document or model.

    Parameters
    ----------
    document : object
        Decoded persona document or ``Persona`` instance.
    agent_id : str or None, optional
        Logical agent instance name in a bound fleet.
    role : str or None, optional
        Role assigned to the agent inside its team.
    team : str or None, optional
        Team identifier.
    channels : sequence of str, optional
        Channels or communication groups where this peer can be reached.

    Returns
    -------
    PeerPersonaCard
        Public peer-discovery card.
    """
    model = (
        document
        if isinstance(document, Persona)
        else Persona.from_document(document)
    )
    return model.to_peer_card(
        agent_id=agent_id, role=role, team=team, channels=channels
    )


def render_peer_card(
    source: object,
    *,
    agent_id: str | None = None,
    role: str | None = None,
    team: str | None = None,
    channels: Sequence[str] = (),
) -> str:
    """Render one public peer-directory card as Markdown.

    Parameters
    ----------
    source : object
        A ``PeerPersonaCard``, a ``Persona``, or a decoded persona document.
    agent_id, role, team, channels
        Optional placement context used when ``source`` is not already a
        ``PeerPersonaCard``.

    Returns
    -------
    str
        A concise Markdown card suitable for peer discovery directories.
    """
    card = (
        source
        if isinstance(source, PeerPersonaCard)
        else build_peer_card(
            source, agent_id=agent_id, role=role, team=team, channels=channels
        )
    )
    heading = f"### {card.agent_id} ({card.name})" if card.agent_id and card.agent_id != card.name else f"### {card.agent_id or card.name}"
    meta_parts: list[str] = []
    if card.team:
        meta_parts.append(f"Team: `{card.team}`")
    if card.role:
        meta_parts.append(f"Role: `{card.role}`")
    if card.occupation_title:
        meta_parts.append(f"Title: {card.occupation_title}")
    if card.channels:
        meta_parts.append("Channels: " + ", ".join(f"`{ch}`" for ch in card.channels))

    lines: list[str] = [heading]
    if meta_parts:
        lines.append(" | ".join(meta_parts))
    if summary := card.effective_summary:
        lines.append("")
        lines.append(summary)
    if card.skills:
        lines.append("")
        lines.append("**Expertise:**")
        lines.append(_format_bullets(card.skills))
    if card.style:
        lines.append("")
        lines.append(f"**Communication style:** {card.style}")
    if card.communication_norms:
        lines.append("")
        lines.append("**Communication norms:**")
        lines.append(_format_bullets(card.communication_norms))
    return "\n".join(lines) + "\n"


def render_peer_directory(
    cards: Sequence[PeerPersonaCard], *, title: str = "Peer directory"
) -> str:
    """Render a fleet or team peer directory from public persona cards.

    Parameters
    ----------
    cards : sequence of PeerPersonaCard
        Public cards for reachable teammates.
    title : str, optional
        Top-level Markdown heading text.

    Returns
    -------
    str
        Complete Markdown peer directory, or an empty string if ``cards`` is empty.
    """
    if not cards:
        return ""
    heading = title.strip() or "Peer directory"
    rendered_cards = [render_peer_card(card).rstrip("\n") for card in cards]
    return f"## {heading}\n\n" + "\n\n".join(rendered_cards) + "\n"
