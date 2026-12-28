"""Validate, model, manage, and render first-class agent personas."""

from ._documents import (
    JSONObject,
    JSONValue,
    PersonaError,
    extract_profile,
    parse_persona,
    persona_schema,
    validate_persona,
)
from ._files import (
    create_persona,
    delete_persona,
    load_persona,
    read_persona,
    update_persona,
)
from ._model import PeerPersonaCard, Persona
from ._rendering import (
    PersonaSection,
    build_peer_card,
    render_peer_card,
    render_peer_directory,
    render_persona,
)

__all__ = [
    "JSONObject",
    "JSONValue",
    "PeerPersonaCard",
    "Persona",
    "PersonaError",
    "PersonaSection",
    "build_peer_card",
    "create_persona",
    "delete_persona",
    "extract_profile",
    "load_persona",
    "parse_persona",
    "persona_schema",
    "read_persona",
    "render_peer_card",
    "render_peer_directory",
    "render_persona",
    "update_persona",
    "validate_persona",
]
