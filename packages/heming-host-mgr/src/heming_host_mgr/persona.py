"""Command-line interface for local Heming persona documents."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from heming.personas import (
    JSONObject,
    PersonaError,
    PersonaSection,
    build_peer_card,
    create_persona,
    delete_persona,
    load_persona,
    parse_persona,
    read_persona,
    render_peer_card,
    render_persona,
    update_persona,
)
from heming.personas._documents import _decode_json, _encode_persona


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="heming-host-mgr persona",
        description="Manage persona documents and render system prompts or peer cards.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("create", "create a new persona JSON file"),
        ("read", "print a validated persona as JSON"),
        ("update", "replace an existing persona JSON file"),
        ("delete", "remove an existing persona file"),
        ("render", "print a persona as system-prompt Markdown"),
        ("peer-card", "render a public peer-discovery card as Markdown or JSON"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("path", type=Path, help="persona file")
        if name in ("create", "update"):
            command.add_argument(
                "--from",
                dest="source",
                required=True,
                help="source JSON/YAML file, or - for standard input",
            )
        if name == "render":
            command.add_argument(
                "--sections",
                type=Path,
                help="JSON file with ordered section selections",
            )
        if name == "peer-card":
            command.add_argument(
                "--agent-id", help="optional logical agent instance ID"
            )
            command.add_argument("--team", help="optional logical team ID")
            command.add_argument("--role", help="optional team role name")
            command.add_argument(
                "--channel",
                dest="channels",
                action="append",
                default=[],
                help="reachable channel name (repeatable)",
            )
            command.add_argument(
                "--json",
                dest="as_json",
                action="store_true",
                help="emit compact public peer-card JSON instead of Markdown",
            )
    return parser


def _read_source(source: str) -> JSONObject:
    if source == "-":
        return parse_persona(sys.stdin.buffer.read())
    return load_persona(source)


def _read_sections(path: Path) -> list[PersonaSection]:
    try:
        value = _decode_json(path.read_bytes())
        if not isinstance(value, list):
            raise PersonaError("Section selections must be a JSON array")
        sections = []
        for index, item in enumerate(value):
            if not isinstance(item, dict) or item.keys() - {"path", "heading"}:
                raise PersonaError(
                    f"Section {index} must contain path and optional heading fields"
                )
            keys = item.get("path")
            if not isinstance(keys, list):
                raise PersonaError(f"Section {index} path must be a JSON array")
            try:
                sections.append(PersonaSection(tuple(keys), item.get("heading")))
            except PersonaError as error:
                raise PersonaError(f"Section {index}: {error}") from error
        return sections
    except PersonaError as error:
        raise PersonaError(f"{path}: {error}") from error


def main(argv: Sequence[str] | None = None) -> int:
    """Run the persona command.

    Parameters
    ----------
    argv : sequence of str or None, optional
        Command-line arguments. By default they come from the process.

    Returns
    -------
    int
        Exit status for the requested operation.
    """
    args = _parser().parse_args(argv)
    try:
        match args.command:
            case "create":
                create_persona(args.path, _read_source(args.source))
            case "read":
                sys.stdout.write(_encode_persona(read_persona(args.path)))
            case "update":
                update_persona(args.path, _read_source(args.source))
            case "delete":
                delete_persona(args.path)
            case "render":
                sections = _read_sections(args.sections) if args.sections else None
                sys.stdout.write(
                    render_persona(load_persona(args.path), sections=sections)
                )
            case "peer-card":
                card = build_peer_card(
                    load_persona(args.path),
                    agent_id=args.agent_id,
                    role=args.role,
                    team=args.team,
                    channels=args.channels,
                )
                if args.as_json:
                    sys.stdout.write(
                        json.dumps(card.to_dict(), ensure_ascii=False, indent=2) + "\n"
                    )
                else:
                    sys.stdout.write(render_peer_card(card))
    except (OSError, PersonaError, UnicodeError) as error:
        print(f"heming-host-mgr persona: {error}", file=sys.stderr)
        return 1
    return 0
