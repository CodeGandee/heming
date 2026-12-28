"""Unit tests for first-class personas, validation, file CRUD, and peer cards."""

from __future__ import annotations

from pathlib import Path
from stat import S_IMODE

import pytest

from heming.personas import (
    PeerPersonaCard,
    Persona,
    PersonaError,
    PersonaSection,
    build_peer_card,
    create_persona,
    delete_persona,
    load_persona,
    parse_persona,
    persona_schema,
    read_persona,
    render_peer_card,
    render_peer_directory,
    render_persona,
    update_persona,
    validate_persona,
)


def test_schema_is_accessible_and_independent() -> None:
    schema = persona_schema()
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    profile_props = schema["$defs"]["profile"]["properties"]
    assert "summary" in profile_props
    assert "communication_norms" in profile_props
    schema.clear()
    assert persona_schema()["type"] == "object"


def test_parse_preserves_wrapped_profile_and_metadata() -> None:
    document = parse_persona(
        b'{"type":"AgentEnvelope","agent_id":"a01","group":"research",'
        b'"persona":{"name":"Ada","summary":"Skeptical systems reviewer.",'
        b'"skills":["Static analysis"],"occupation":{"title":"Staff engineer","team":"Research"},'
        b'"communication_norms":["Cite commit hashes.","State assumptions explicitly."],'
        b'"details":{"preferences":[null,true,5]}}}'
    )
    assert document["agent_id"] == "a01"
    persona_obj = Persona.from_document(document)
    assert persona_obj.name == "Ada"
    assert persona_obj.summary == "Skeptical systems reviewer."
    assert persona_obj.occupation_title == "Staff engineer"
    assert persona_obj.skills == ("Static analysis",)
    assert persona_obj.communication_norms == (
        "Cite commit hashes.",
        "State assumptions explicitly.",
    )
    assert persona_obj.to_document() == document


def test_parse_accepts_string_communication_norms() -> None:
    doc = parse_persona(
        '{"name":"Lin","style":"Direct.","communication_norms":"Prefer concise tables."}'
    )
    model = Persona.from_document(doc)
    assert model.communication_norms == ("Prefer concise tables.",)


@pytest.mark.parametrize(
    ("document", "field"),
    [
        ({}, r"\$.*name"),
        ({"name": " \t"}, r"\$\.name"),
        ({"persona": "A", "name": "A"}, r"\$\.persona"),
        ({"name": "A", "occupation": "Engineer"}, r"\$\.occupation"),
        ({"name": "A", "skills": ["Test", 1]}, r"\$\.skills\[1\]"),
        ({"name": "A", "summary": 42}, r"\$\.summary"),
        ({"name": "A", "communication_norms": 123}, r"\$\.communication_norms"),
        (
            {"persona": {"name": "A", "behaviors": {"general": "Test"}}},
            r"\$\.persona\.behaviors\.general",
        ),
        ({"name": "A", "metadata": {"score": float("inf")}}, r"\$\.metadata\.score"),
    ],
)
def test_validate_identifies_invalid_field(document: object, field: str) -> None:
    with pytest.raises(PersonaError, match=field):
        validate_persona(document)


def test_parse_reports_json_error_location() -> None:
    with pytest.raises(PersonaError, match="line 2, column 9"):
        parse_persona('{\n"name": }')


def test_persona_file_lifecycle_and_yaml_loading(tmp_path: Path) -> None:
    json_path = tmp_path / "persona.json"
    document = {
        "type": "WrappedPersona",
        "agent_id": "reviewer",
        "persona": {"name": "reviewer", "metadata": ["café", 1]},
    }
    create_persona(json_path, document)
    assert read_persona(json_path) == document
    assert load_persona(json_path) == document

    replacement = {"name": "reviewer", "style": "Concise."}
    update_persona(json_path, replacement)
    assert read_persona(json_path) == replacement
    assert Persona.from_file(json_path).style == "Concise."

    yaml_path = tmp_path / "skeptic.yaml"
    yaml_path.write_text(
        "name: Skeptic\n"
        "summary: Challenges fragile assumptions.\n"
        "skills:\n"
        "  - Adversarial testing\n"
        "communication_norms:\n"
        "  - Ask for reproduction steps\n",
        encoding="utf-8",
    )
    loaded = Persona.from_file(yaml_path)
    assert loaded.name == "Skeptic"
    assert loaded.summary == "Challenges fragile assumptions."
    assert loaded.skills == ("Adversarial testing",)
    assert loaded.communication_norms == ("Ask for reproduction steps",)

    delete_persona(json_path)
    with pytest.raises(FileNotFoundError):
        read_persona(json_path)
    with pytest.raises(FileNotFoundError):
        update_persona(json_path, replacement)
    with pytest.raises(FileNotFoundError):
        delete_persona(json_path)


def test_rejected_writes_and_symlink_safety(tmp_path: Path) -> None:
    path = tmp_path / "persona.json"
    path.write_bytes(b'{"name":"original"}\n')
    original = path.read_bytes()
    with pytest.raises(FileExistsError):
        create_persona(path, {"name": "other"})
    with pytest.raises(PersonaError, match=r"\$\.skills"):
        update_persona(path, {"name": "other", "skills": False})
    assert path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [path]

    path.write_text("{", encoding="utf-8")
    path.chmod(0o640)
    with pytest.raises(PersonaError, match=r"persona\.json: Invalid JSON"):
        read_persona(path)
    update_persona(path, {"name": "repaired"})
    assert S_IMODE(path.stat().st_mode) == 0o640

    symlink = tmp_path / "link.json"
    symlink.symlink_to(path)
    with pytest.raises(PersonaError, match="regular file"):
        read_persona(symlink)
    with pytest.raises(PersonaError, match="regular file"):
        load_persona(symlink)
    with pytest.raises(PersonaError, match="regular file"):
        update_persona(symlink, {"name": "replacement"})
    with pytest.raises(PersonaError, match="regular file"):
        delete_persona(symlink)


def test_render_working_persona_system_prompt() -> None:
    document = {
        "type": "Wrapped",
        "agent_id": "t19",
        "persona": {
            "name": "t19",
            "summary": "Empirical performance specialist.",
            "style": "Lead with the measurement.",
            "personality": {"traits": ["Favors small controlled experiments."]},
            "skills": ["Measures latency.", "Explains measurement conditions."],
            "occupation": {"title": "Software engineer", "organization": "Lab"},
            "behaviors": {"general": ["Records reproducible examples."]},
            "communication_norms": ["Share commit IDs when proposing changes."],
        },
    }
    rendered = render_persona(document)
    assert "## Working persona" in rendered
    assert "Software engineer" in rendered
    assert "### Summary\n\nEmpirical performance specialist." in rendered
    assert "### Expertise\n\n- Measures latency.\n- Explains measurement conditions." in rendered
    assert "### Working tendencies\n\n- Favors small controlled experiments." in rendered
    assert "### Work habits\n\n- Records reproducible examples." in rendered
    assert "### Communication style\n\nLead with the measurement." in rendered
    assert (
        "### Communication norms\n\n- Share commit IDs when proposing changes."
        in rendered
    )
    assert render_persona(Persona.from_document(document)) == rendered


def test_render_sparse_and_custom_sections() -> None:
    assert (
        render_persona({"name": "reviewer", "skills": [], "style": "  Brief.  "})
        == "## Working persona\n\n### Communication style\n\nBrief.\n"
    )
    assert (
        render_persona(
            {"name": "reviewer", "occupation": {}, "skills": ["  "], "style": ""}
        )
        == ""
    )
    custom = render_persona(
        {"name": "reviewer", "style": "Brief."},
        sections=[PersonaSection(("style",), "Voice")],
    )
    assert custom == "## Working persona\n\n### Voice\n\nBrief.\n"
    with pytest.raises(PersonaError, match="nonempty tuple of keys"):
        PersonaSection(())
    with pytest.raises(PersonaError, match="single-line text"):
        PersonaSection(("style",), "One\nTwo")


def test_peer_card_and_directory_rendering() -> None:
    analyst_doc = {
        "name": "Grace",
        "summary": "Focuses on architecture trade-offs and interface clarity.",
        "occupation": {"title": "Systems architect"},
        "skills": ["API design", "Concurrency analysis"],
        "behaviors": {"general": ["Private internal checklist item."]},
        "style": "Structured and concise.",
        "communication_norms": ["Post design trade-offs before large refactors."],
    }
    tester_doc = {
        "name": "Alan",
        "occupation": {"title": "Verification engineer"},
        "skills": ["Property testing", "Fuzzing"],
        "style": "Questions edge cases early.",
    }
    grace_card = build_peer_card(
        analyst_doc,
        agent_id="alpha-architect-001",
        role="architect",
        team="alpha",
        channels=("alpha-chat", "fleet-all"),
    )
    alan_card = build_peer_card(
        tester_doc,
        agent_id="alpha-verifier-001",
        role="verifier",
        team="alpha",
        channels=("alpha-chat",),
    )
    assert isinstance(grace_card, PeerPersonaCard)
    as_dict = grace_card.to_dict()
    assert as_dict["agent_id"] == "alpha-architect-001"
    assert as_dict["team"] == "alpha"
    assert as_dict["role"] == "architect"
    assert as_dict["summary"] == "Focuses on architecture trade-offs and interface clarity."
    # Private behaviors must not leak into public peer-discovery cards.
    assert "Private internal checklist item." not in str(as_dict)

    assert alan_card.effective_summary == "Verification engineer — Property testing, Fuzzing"
    card_md = render_peer_card(grace_card)
    assert "### alpha-architect-001 (Grace)" in card_md
    assert "Team: `alpha` | Role: `architect`" in card_md
    assert "Channels: `alpha-chat`, `fleet-all`" in card_md
    assert "Private internal checklist item." not in card_md

    directory = render_peer_directory([grace_card, alan_card])
    assert directory.startswith("## Peer directory\n\n")
    assert "### alpha-architect-001 (Grace)" in directory
    assert "### alpha-verifier-001 (Alan)" in directory
    assert render_peer_directory([]) == ""
