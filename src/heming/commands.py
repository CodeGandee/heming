"""Common Click error handling, plugin mounting, and lazy command loading for managers."""

from __future__ import annotations

import contextlib
import io
import json
import sys
from collections.abc import Callable, Sequence
from typing import Any

import click

from heming.plugins import CliTarget, get_registry

_CORE_EXPLANATIONS: dict[str, str] = {
    "access_denied": "Use the host operator's private administration socket.",
    "allocation_attached": "Verify removal and detach the current run instance first.",
    "stale_allocation": "Check the allocation identity and its generation.",
    "active_requests": "Wait for the current scoped operations to finish.",
    "outstanding_claims": "Inspect the active resource leases and queued requests.",
    "allocation_fenced": "Inspect active resource fences and reconcile each outstanding hold.",
    "outstanding_jobs": "Wait for the recorded execution sessions to settle.",
    "host_draining": "Retry the original request when the host authority returns.",
    "invalid_or_conflicting_request": "Check the selected generation, request ID and operation parameters.",
}


class AccessDenied(click.ClickException):
    """Reject an unavailable operation before attempting a service call."""


class ReportedFailure(click.ClickException):
    """Exit unsuccessfully after a command has emitted a complete result."""

    def __init__(self) -> None:
        super().__init__("Reported failure")

    def show(self, file: Any = None) -> None:
        """Keep the command's report as the only output."""


class PublicError(click.ClickException):
    """Carry a safe diagnostic through the interactive and JSON front ends.

    Parameters
    ----------
    code
        Locally recognized error identifier.
    hint
        Public guidance with no request data or server messages.
    retry_after_seconds
        Delay before the caller can retry, when supplied by the service.
    provider
        Public identifier of the provider whose request failed, when available.
    """

    def __init__(
        self,
        code: str,
        hint: str,
        *,
        retry_after_seconds: int | None = None,
        provider: str | None = None,
    ) -> None:
        self.code = code
        self.retry_after_seconds = retry_after_seconds
        self.provider = provider
        if retry_after_seconds is not None:
            hint += f" Retry after {retry_after_seconds} seconds."
        self.hint = hint
        prefix = f"{provider} " if provider else ""
        super().__init__(f"{prefix}{code}. {hint}")


def _diagnostic(error: BaseException, status: int) -> tuple[str, str]:
    if isinstance(error, PublicError):
        return error.code, error.hint
    if isinstance(error, click.ClickException):
        # Never reflect arbitrary transport errors. Only recognized public
        # protocol codes map to actionable remediations independent of input.
        explanations = dict(_CORE_EXPLANATIONS)
        explanations.update(get_registry().error_diagnostics())
        if error.message in explanations:
            return error.message, explanations[error.message]
    if isinstance(error, (PermissionError, AccessDenied)):
        return "access_denied", "Check the effective account and enabled operations."
    if isinstance(error, click.UsageError) or status == 2:
        return (
            "invalid_request",
            "Check command names, options and required arguments with --help.",
        )
    if isinstance(error, (ConnectionError, OSError)):
        return "unavailable", "Check the selected service and local file permissions."
    if isinstance(error, click.Abort):
        return "interrupted", "Inspect the previous result before retrying."
    return (
        "command_failed",
        "Check the service status, selected configuration and credentials.",
    )


class ManagerGroup(click.Group):
    """Report one machine-readable failure when JSON was requested."""

    def main(
        self,
        args: Sequence[str] | None = None,
        prog_name: str | None = None,
        complete_var: str | None = None,
        standalone_mode: bool = True,
        **kwargs: Any,
    ) -> Any:
        """Keep interactive command streams intact and redact parser errors."""
        kwargs.update(
            prog_name=prog_name,
            complete_var=complete_var,
            standalone_mode=standalone_mode,
        )
        raw = list(sys.argv[1:] if args is None else args)
        if "--json" not in raw[: raw.index("--") if "--" in raw else len(raw)]:
            return super().main(args=raw, **kwargs)
        # Disable Click's own exception formatting. Validation errors may
        # contain the literal argument, a secret path or server response.
        kwargs["standalone_mode"] = False
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                outcome = super().main(args=raw, **kwargs)
            if isinstance(outcome, int) and outcome:
                raise SystemExit(outcome)
            return outcome
        except ReportedFailure:
            raise SystemExit(1) from None
        except (Exception, SystemExit) as error:
            if isinstance(error, SystemExit) and not error.code:
                raise
            status = (
                error.code
                if isinstance(error, SystemExit) and type(error.code) is int
                else error.exit_code
                if isinstance(error, click.ClickException)
                else 1
            )
            reason, hint = _diagnostic(error, status)
            diagnostic: dict[str, object] = {
                "ok": False,
                "scope": self.name,
                "error": reason,
                "exit_code": status,
                "hint": hint,
            }
            if isinstance(error, PublicError):
                if error.retry_after_seconds is not None:
                    diagnostic["retry_after_seconds"] = error.retry_after_seconds
                if error.provider:
                    diagnostic["provider"] = error.provider
            click.echo(json.dumps(diagnostic), err=True)
            raise SystemExit(status) from None


def commands(
    group: click.Group, entry: Callable[[list[str]], int], names: Sequence[str]
) -> None:
    """Register individual verbs while loading their option parsers only on use."""

    def register(name: str) -> None:
        @group.command(
            name,
            add_help_option=False,
            context_settings={"ignore_unknown_options": True},
        )
        @click.argument("arguments", nargs=-1, type=click.UNPROCESSED)
        def invoke(arguments: tuple[str, ...]) -> None:
            """Show command options with --help."""
            raise SystemExit(entry([name, *arguments]))

    for name in names:
        register(name)


def mount_cli_plugins(group: click.Group, target: CliTarget) -> list[str]:
    """Mount all installed :class:`heming.plugins.CliPlugin` entries for ``target``.

    Parameters
    ----------
    group
        Root Click group of the manager CLI.
    target
        Manager CLI target name (``"fleet"``, ``"run"``, ``"host"``, ``"support"``).

    Returns
    -------
    list of str
        Names of plugins mounted onto ``group``.
    """
    return get_registry().mount_cli_plugins(target, group)
