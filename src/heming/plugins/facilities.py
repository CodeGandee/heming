"""Facility plugin SPI (``heming.facilities``) for topics, commands, and skills."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable


@dataclass(frozen=True)
class FacilityTopic:
    """Metadata for one discoverable worker guidance topic.

    Attributes
    ----------
    name
        Unique lowercase topic identifier (for example ``"git"`` or ``"accelerator"``).
    title
        Human-readable section heading shown in rendered worker guidance.
    summary
        Concise description displayed in facility discovery indexes.
    required_origins
        Origin keys required in member guidance when this topic is enabled.
    requires_branch
        Whether an assigned Git branch is required when this topic is enabled.
    requires_channels
        Whether verified communication channels are required when enabled.
    """

    name: str
    title: str
    summary: str
    required_origins: tuple[str, ...] = ()
    requires_branch: bool = False
    requires_channels: bool = False


@dataclass(frozen=True)
class SkillFragment:
    """One Markdown page or asset contributed to ``heming-agent-harness``.

    Attributes
    ----------
    relative_path
        Relative POSIX path inside the system-skill tree (for example
        ``"facilities/accelerator.md"``).
    content
        UTF-8 encoded Markdown bytes for the contributed page.
    facility_summary
        Optional one-line summary included when indexing contributed facilities.
    """

    relative_path: str
    content: bytes
    facility_summary: str = ""


@runtime_checkable
class FacilityPlugin(Protocol):
    """SPI for extending worker guidance topics, command catalogs, and system skills."""

    @property
    def name(self) -> str:
        """Return the unique facility plugin identifier."""
        ...

    def topics(self) -> Sequence[FacilityTopic]:
        """Return worker guidance topics contributed by this plugin."""
        ...

    def command_templates(self) -> Mapping[str, list[str]]:
        """Return command catalog entries ``{command_name: argv_template}``."""
        ...

    def skill_fragments(self) -> Sequence[SkillFragment]:
        """Return optional Markdown fragments for ``heming-agent-harness``."""
        ...

    def validate_member_fields(
        self,
        member: Mapping[str, Any],
        *,
        phase: str,
    ) -> None:
        """Validate plugin-owned extension fields on a published member record.

        Parameters
        ----------
        member
            Published member guidance mapping.
        phase
            Publication lifecycle phase (for example ``"prepared"`` or ``"active"``).
        """
        ...

    def render_topic(
        self,
        topic: str,
        context: Mapping[str, Any],
    ) -> str | None:
        """Render Markdown guidance for a contributed topic, or ``None`` for default."""
        ...


class BaseFacilityPlugin:
    """Convenience base class implementing default ``FacilityPlugin`` methods.

    Parameters
    ----------
    name
        Unique facility plugin identifier.
    """

    def __init__(self, name: str) -> None:
        self._name = name

    @property
    def name(self) -> str:
        """Return the unique facility plugin identifier."""
        return self._name

    def topics(self) -> Sequence[FacilityTopic]:
        """Return no topics by default."""
        return ()

    def command_templates(self) -> Mapping[str, list[str]]:
        """Return no command templates by default."""
        return {}

    def skill_fragments(self) -> Sequence[SkillFragment]:
        """Return no skill fragments by default."""
        return ()

    def validate_member_fields(
        self,
        member: Mapping[str, Any],
        *,
        phase: str,
    ) -> None:
        """Accept member fields without plugin-specific checks by default."""
        del member, phase

    def render_topic(
        self,
        topic: str,
        context: Mapping[str, Any],
    ) -> str | None:
        """Return ``None`` to fall back to generic topic rendering."""
        del topic, context
        return None
