"""Task kind plugin SPI (``heming.tasks``) and built-in ``general`` task plugin."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class TaskPlugin(Protocol):
    """SPI for domain-specific task kinds and run-policy extensions.

    Attributes
    ----------
    kind
        Stable task kind identifier referenced in ``FleetSpec.task.kind``.
    policy_section
        Optional key owned by this plugin under ``RunPolicy.extensions``.
        When ``None``, the plugin declares no run-policy extension section.
    """

    @property
    def kind(self) -> str:
        """Return the unique task kind identifier."""
        ...

    @property
    def policy_section(self) -> str | None:
        """Return the optional ``RunPolicy.extensions`` key owned by this plugin."""
        ...

    def validate_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        services: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate editable task-kind-specific fields.

        Parameters
        ----------
        task_spec
            Task-kind-specific ``spec`` mapping from ``FleetSpec.task``.
        services
            Optional declared fleet service map for cross-field validation.

        Returns
        -------
        dict of str to Any
            Normalized task specification payload.
        """
        ...

    def freeze_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        source_root: Path | None = None,
        files: Mapping[str, bytes] | None = None,
    ) -> dict[str, Any]:
        """Transform an editable task specification into a frozen specification.

        Parameters
        ----------
        task_spec
            Validated editable ``spec`` payload.
        source_root
            Optional authoring directory root for resolving local references.
        files
            Optional frozen file inventory keyed by relative POSIX path.

        Returns
        -------
        dict of str to Any
            Immutable frozen task specification payload.
        """
        ...

    def bind_task(
        self,
        frozen_spec: Mapping[str, Any],
        *,
        bindings: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate and derive bound task configuration for a target run.

        Parameters
        ----------
        frozen_spec
            Frozen task ``spec`` mapping from ``FrozenFleetSpec.task``.
        bindings
            Optional resolved host binding document.

        Returns
        -------
        dict of str to Any
            Bound task metadata embedded in generated run configuration.
        """
        ...

    def validate_policy(self, policy: Mapping[str, Any]) -> dict[str, Any]:
        """Validate this plugin's ``RunPolicy.extensions`` section.

        Parameters
        ----------
        policy
            Raw extension mapping supplied under ``policy_section``.

        Returns
        -------
        dict of str to Any
            Normalized policy extension payload.
        """
        ...

    def policy_schema(self) -> dict[str, Any] | None:
        """Return an optional JSON Schema describing ``policy_section``."""
        ...


class BaseTaskPlugin:
    """Convenience base class implementing default ``TaskPlugin`` hooks.

    Parameters
    ----------
    kind
        Stable task kind identifier.
    policy_section
        Optional ``RunPolicy.extensions`` section name.
    """

    def __init__(self, kind: str, *, policy_section: str | None = None) -> None:
        self._kind = kind
        self._policy_section = policy_section

    @property
    def kind(self) -> str:
        """Return the unique task kind identifier."""
        return self._kind

    @property
    def policy_section(self) -> str | None:
        """Return the optional ``RunPolicy.extensions`` key owned by this plugin."""
        return self._policy_section

    def validate_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        services: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate and shallow-copy the task specification mapping."""
        del services
        if not isinstance(task_spec, Mapping):
            raise TypeError("task.spec must be a mapping")
        return dict(task_spec)

    def freeze_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        source_root: Path | None = None,
        files: Mapping[str, bytes] | None = None,
    ) -> dict[str, Any]:
        """Freeze the task specification without domain-specific rewrites."""
        del source_root, files
        return self.validate_task(task_spec)

    def bind_task(
        self,
        frozen_spec: Mapping[str, Any],
        *,
        bindings: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Bind the frozen task specification without domain-specific rewrites."""
        del bindings
        return self.validate_task(frozen_spec)

    def validate_policy(self, policy: Mapping[str, Any]) -> dict[str, Any]:
        """Validate the optional policy extension mapping."""
        if not isinstance(policy, Mapping):
            raise TypeError("policy extension must be a mapping")
        return dict(policy)

    def policy_schema(self) -> dict[str, Any] | None:
        """Return ``None`` when no custom policy schema is defined."""
        return None


class GeneralTaskPlugin(BaseTaskPlugin):
    """Built-in general-purpose task plugin registered under kind ``"general"``."""

    def __init__(self) -> None:
        super().__init__(kind="general", policy_section=None)
