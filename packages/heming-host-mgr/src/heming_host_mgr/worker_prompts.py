"""Validate bound fleet prompt sources and format short operator prompts."""

from __future__ import annotations

import re

KICKOFF = """## Getting started
1. Follow the discovery steps in AGENTS.md in order.
2. Retrieve your assignment and inspect reachable peers.
3. Begin work when authorized.
"""

_DEPLOYMENT = re.compile(
    r"(?i)agents\.md|task\.md|https?://|\bheming[-_]|houmao|admin-operator|"
    r"\b(?:setup|preflight|kickoff|cutoff|deadline|lease|leases|quota|reminder|"
    r"workspace|bearer|api[-_ ]?token|password|credentials?|"
    r"task|run id|agent id|operator|campaign|worker-\d+)\b|"
    r"v\d+_\d+|\b(?:git|bash|python|curl|sh)\s+-|(?:^|\s)/\w|[\x00-\x1f`]"
)


def validate_prompt(prompt: str, *, forbidden: tuple[str, ...] = ()) -> None:
    """Reject deployment details in the bound prompt or operator overlay.

    Parameters
    ----------
    prompt : str
        Exact authored text. No templating or persona interpretation is performed.
    forbidden : tuple of str, optional
        Specific deployment identifiers to keep out of reusable instructions.
    """
    if not prompt.strip():
        raise ValueError("Empty prompt material")
    for line in prompt.splitlines():
        if (
            len(line) > 180
            or _DEPLOYMENT.search(line)
            or any(
                item
                and re.search(
                    (
                        r"(?i)\b(?:agent|worker|member)\s+"
                        if len(item) == 1
                        else r"(?i)(?<![\w-])"
                    )
                    + re.escape(item)
                    + r"(?![\w-])",
                    line,
                )
                for item in forbidden
            )
        ):
            raise ValueError(
                "Remove task, operational or deployment text from the prompt"
            )


def setup_prompt(instructions: list[str], command: str | None = None) -> str:
    """Format short ordered setup instructions and an optional exact shell command.

    Parameters
    ----------
    instructions : list of str
        One action per item, without launch or trial metadata.
    command : str or None, optional
        A host-approved shell example, passed through unchanged.

    Returns
    -------
    str
        A bounded setup prompt with a separate fenced command.
    """
    if not instructions or any(
        not item.strip()
        or len(item) > 180
        or len(item.splitlines()) != 1
        or "```" in item
        for item in instructions
    ):
        raise ValueError("Expected short, single-line setup steps")
    rows = ["## Setup", *(f"{i}. {text}" for i, text in enumerate(instructions, 1))]
    if command is not None:
        if not command.strip() or "```" in command or "\0" in command:
            raise ValueError("Invalid setup command")
        rows.extend(["", "```bash", command.rstrip("\n"), "```"])
    return "\n".join(rows) + "\n"
