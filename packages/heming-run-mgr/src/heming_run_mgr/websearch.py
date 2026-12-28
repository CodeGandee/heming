"""Synchronous web retrieval and private credential commands for ``heming-run-mgr``."""

from __future__ import annotations

import json
import re
import shlex
import sys
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlencode
from uuid import UUID

import click

from heming.commands import PublicError
from heming.mgr.client import HemingMgrError
from heming.mgr.web_policy import PENALTY_WARNING

if TYPE_CHECKING:
    from .cli import _CliContext

type _Object = dict[str, Any]

_VERBOSITY = click.Choice(["minimal", "compact", "detailed", "full"])
_JSON = click.option("--json", "as_json", is_flag=True, help="Output JSON.")
_HINTS = {
    "rate_limited": "The run's requests-per-minute limit has been reached.",
    "provider_rate_limited": "The upstream provider throttled this request.",
    "request_limit_reached": "The run's total search allowance has been spent.",
    "result_unavailable": "This run has no available result for that UUID. URL rule changes invalidate earlier UUIDs.",
    "websearch_blocked": PENALTY_WARNING,
    "websearch_policy_changed": "URL rules changed during the request. The service withheld the result and counted the call.",
    "websearch_policy_unavailable": "The service cannot verify its search rules. Contact the operator.",
    "provider_unavailable": "Refresh the provider list with heming-run-mgr websearch capabilities.",
    "unknown_provider": "Refresh the provider list with heming-run-mgr websearch capabilities.",
    "provider_error": "The request to the selected provider failed.",
    "provider_timeout": "The provider timed out. The operation may have run.",
    "provider_auth_error": "Ask the operator to check the provider key.",
    "proxy_configuration_error": "Ask the operator to check the web search proxy settings.",
    "proxy_auth_error": "Ask the operator to check proxy authentication.",
    "proxy_connection_error": "Ask the operator to check proxy connectivity.",
    "proxy_timeout": "Ask the operator to check the proxy. Connection setup timed out.",
    "invalid_provider_response": "The provider returned an invalid response.",
    "extraction_failed": "The provider could not retrieve the requested document.",
    "item_unavailable": "Check the item index against the retained result count.",
    "invalid_output": "Check the output fields, ranges and verbosity.",
    "query_too_long": "Shorten the query or reduce its filters.",
    "invalid_request": "Check parameters and limits with websearch capabilities.",
    "invalid_response": "The manager returned an incomplete or invalid reply.",
    "transport_error": "Check the manager connection. The operation may have run.",
    "access_denied": "Check the current worker binding and run controls.",
    "inactive_binding": "Check that this worker is attached to the run.",
    "authoring_closed": "Search is paused or the run has ended.",
    "disabled": "Web search is disabled for this run.",
    "websearch_busy": "The run has reached its concurrent web search limit.",
    "overloaded": "The manager is busy.",
}


def _public_provider(
    code: str, reported: str | None, selected: str | None, token: str | None
) -> str | None:
    if not (
        code.startswith(("provider_", "proxy_"))
        or code in {"invalid_provider_response", "extraction_failed"}
    ):
        return None
    if not reported or (selected is not None and selected != reported):
        return None
    if token and token in reported:
        return None
    if not re.fullmatch(r"[\w][\w.+&~-]*", reported):
        return None
    return reported


def _request(
    path: str, *, method: str = "GET", body: _Object | None = None, admin: bool = False
) -> _Object:
    command = click.get_current_context()
    ctx: _CliContext = command.find_root().obj
    token = None
    try:
        client, cfg = ctx.resolve_client(prefer_admin=admin, workspace_default=True)
        token = cfg.token
        _, data = client.request(
            method,
            "/v1/websearch/" + path,
            body=body,
            timeout_s=ctx.timeout_opt or max(cfg.timeout_s, 90),
            retry_transient=False,
            require_object=True,
        )
        return data
    except HemingMgrError as exc:
        code = exc.error_code or ""
        if code not in _HINTS:
            code = {
                400: "invalid_request",
                401: "access_denied",
                403: "access_denied",
            }.get(exc.status_code or 0, "websearch_failed")
        hint = _HINTS.get(code, "Check websearch capabilities and service status.")
        selected = command.params.get("provider")
        provider = _public_provider(code, exc.provider, selected, token)
        if admin and (selected is None or (body and provider in body.values())):
            provider = None
        raise PublicError(
            code,
            hint,
            retry_after_seconds=exc.retry_after_seconds,
            provider=provider,
        ) from None
    except (OSError, ValueError, TypeError, OverflowError):
        raise click.ClickException("Check the run manager client binding.") from None


def _render(data: _Object, as_json: bool) -> None:
    if as_json:
        click.echo(json.dumps(data, ensure_ascii=False))
        return
    if "request_id" not in data:
        click.echo("## Web search capabilities")
        click.echo("```json")
        click.echo(json.dumps(data, indent=2, ensure_ascii=False))
        click.echo("```")
        return
    click.echo("## Web results (external content)")
    if data.get("warning") == PENALTY_WARNING:
        click.echo(f"**Warning** {PENALTY_WARNING}")
    for name, value in data.items():
        if name not in {"results", "data", "warning"}:
            click.echo(f"- {name} = {value}")
    if "data" in data:
        click.echo(json.dumps(data["data"], indent=2, ensure_ascii=False))
    for item in data.get("results", []):
        click.echo(
            f"\n### [{item.get('index', '')}] {_plain_text(item.get('title') or '')}"
        )
        for name, value in item.items():
            if name not in {"index", "title"} and value is not None:
                click.echo(f"- {name} = {_plain_text(str(value))}")


def _plain_text(value: str) -> str:
    return "".join(c for c in value if c.isprintable() or c in "\n\t")


def _presentation[F: Callable[..., None]](function: F) -> F:
    for option in (
        click.option(
            "--max-content-chars",
            type=click.IntRange(1),
            help="Characters of page content per hit.",
        ),
        click.option(
            "--max-chars", type=click.IntRange(1), help="Characters of selected text."
        ),
        click.option(
            "--offset",
            type=click.IntRange(0),
            help="Zero-based item or character offset.",
        ),
        click.option(
            "--field",
            "fields",
            multiple=True,
            help="Select a field. Repeat for several.",
        ),
        click.option(
            "--verbosity", type=_VERBOSITY, help="Choose the level of detail."
        ),
    ):
        function = option(function)
    return function


def _selected(options: _Object) -> _Object:
    return {k: v for k, v in options.items() if v is not None and v != ()}


def _one_provider(
    ctx: click.Context, param: click.Parameter, values: tuple[str, ...]
) -> str | None:
    del ctx, param
    if not values:
        return None
    if len(values) != 1 or not values[0].strip() or not values[0].isprintable():
        raise click.BadParameter("Supply one nonempty provider ID.")
    return values[0]


_SELECT_PROVIDER = click.option(
    "--provider",
    metavar="ID",
    multiple=True,
    callback=_one_provider,
    help="Use one provider ID from the current catalog.",
)


@click.group()
def websearch() -> None:
    """Search the web and read this run's retained results.

    Search and fetch use the run default unless you pass --provider ID.

    A blocked request fails without retrying. A filtered reply includes a
    warning and any permitted results. URL rule changes invalidate earlier
    UUIDs for read and dump.

    \b
    For provider-specific features
      1. Run heming-run-mgr websearch capabilities --json.
      2. Inspect providers[ID].operations or GET /v1/websearch/{provider}/capabilities.
      3. Send JSON to the advertised method and path on the worker socket.
      4. Use the returned request_id with read or dump.

    See heming-run-mgr websearch capabilities --help for authenticated API access.
    """


class _CapabilitiesCommand(click.Command):
    def format_epilog(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        del ctx
        formatter.write_paragraph()
        formatter.write(f"{shlex.quote(sys.executable)} -I - \"$PROVIDER\" <<'PY'\n")
        formatter.write(_NATIVE_EXAMPLE)


_NATIVE_EXAMPLE = """\
import json, os, sys
from pathlib import Path
from urllib.parse import quote
from heming.mgr.client import HemingMgrClient, HemingMgrError
from heming.mgr.config import ClientConfig
from heming.mgr.web_policy import PENALTY_WARNING

post_path = None
base = "/v1/websearch/" + quote(sys.argv[1], safe="") + "/"
try:
    implicit = not (os.getenv("HEMING_MGR_CONFIG") or os.getenv("HEMING_MGR_SOCKET"))
    cfg = ClientConfig.resolve(config_path=Path(".heming/heming-run-mgr.yaml") if implicit else None)
    if not cfg.socket or not cfg.token or not sys.argv[1]:
        raise SystemExit("Set PROVIDER and check your worker binding.")
    api = HemingMgrClient(cfg.socket, token=cfg.token, timeout_s=180, max_retries=0)
    if post_path is None:
        _, info = api.request("GET", base + "capabilities")
        print(json.dumps(info, indent=2))
    elif post_path.startswith(base):
        body = json.loads(Path("request.json").read_text())
        _, result = api.request("POST", post_path, body=body)
        if result.get("warning") == PENALTY_WARNING:
            print(PENALTY_WARNING, file=sys.stderr)
        print(result["request_id"])
    else:
        raise SystemExit("Use the advertised path for the selected provider.")
except (HemingMgrError, OSError, ValueError, KeyError, TypeError) as exc:
    if isinstance(exc, HemingMgrError) and exc.error_code == "websearch_blocked":
        raise SystemExit("websearch_blocked. " + PENALTY_WARNING)
    raise SystemExit("Check the binding, capabilities and request. Do not retry automatically.")
PY
"""


@websearch.command(cls=_CapabilitiesCommand)
@click.option(
    "--generic", is_flag=True, help="Show the current default's generic limits."
)
@_SELECT_PROVIDER
@_JSON
def capabilities(generic: bool, provider: str | None, as_json: bool) -> None:
    """List providers and native operations without an upstream call."""
    path = "generic/capabilities" if generic or provider else "capabilities"
    if provider:
        path += "?" + urlencode({"provider": provider})
    _render(_request(path), as_json)


@websearch.command()
@click.argument("query")
@_SELECT_PROVIDER
@click.option("--count", type=click.IntRange(1), help="Number of results to request.")
@click.option("--include-domain", "include_domains", multiple=True)
@click.option("--exclude-domain", "exclude_domains", multiple=True)
@click.option("--published-after", metavar="YYYY-MM-DD")
@click.option("--published-before", metavar="YYYY-MM-DD")
@click.option(
    "--include-content/--no-include-content",
    default=None,
    help="Request page bodies (default on).",
)
@click.option(
    "--limit", type=click.IntRange(1), help="Number of retained items to preview."
)
@_presentation
@_JSON
def search(query: str, as_json: bool, **options: Any) -> None:
    """Search one provider and preview compact hits by default."""
    payload = _selected(options)
    output = {
        k: payload.pop(k)
        for k in (
            "limit",
            "fields",
            "offset",
            "verbosity",
            "max_chars",
            "max_content_chars",
        )
        if k in payload
    }
    _render(
        _request(
            "generic/search",
            method="POST",
            body={"query": query, **payload, "output": output},
        ),
        as_json,
    )


@websearch.command()
@click.argument("url")
@_SELECT_PROVIDER
@_presentation
@_JSON
def fetch(url: str, provider: str | None, as_json: bool, **options: Any) -> None:
    """Retrieve a public page in Markdown through one provider."""
    payload = _selected(
        {"url": url, "provider": provider, "output": _selected(options)}
    )
    _render(_request("generic/fetch", method="POST", body=payload), as_json)


@websearch.command()
@click.argument("uuid", type=click.UUID)
@click.option("--item", type=click.IntRange(0), help="Zero-based item index.")
@click.option("--limit", type=click.IntRange(1), help="Number of items to show.")
@_presentation
@_JSON
def read(uuid: UUID, item: int | None, as_json: bool, **options: Any) -> None:
    """Read permitted results, items or text slices without a provider call."""
    path = f"generic/results/{uuid}"
    if item is not None:
        path += f"/items/{item}"
    query = _selected(options)
    if fields := query.pop("fields", ()):
        if len(fields) == 1 and item is not None:
            query["field"] = fields[0]
        else:
            query["fields"] = ",".join(fields)
    if query:
        path += "?" + urlencode(query)
    _render(_request(path), as_json)


@websearch.command()
@click.argument("uuid", type=click.UUID)
@click.option(
    "--output", required=True, type=click.Path(path_type=Path, dir_okay=False)
)
@_JSON
def dump(uuid: UUID, output: Path, as_json: bool) -> None:
    """Save the complete permitted native response to a local JSON file."""
    data = _request(f"generic/results/{uuid}/download")
    try:
        with TemporaryDirectory(dir=output.parent) as stage:
            path = Path(stage) / "result.json"
            with path.open("w", encoding="utf-8") as stream:
                json.dump(data, stream, ensure_ascii=False, allow_nan=False)
                stream.write("\n")
            path.replace(output)
    except (OSError, ValueError):
        raise click.ClickException(
            "Cannot save the result. Check the local destination."
        ) from None
    click.echo(
        json.dumps({"ok": True, "request_id": str(uuid)})
        if as_json
        else "Result saved."
    )


@click.group("websearch")
def admin_websearch() -> None:
    """Manage provider credentials and proxy settings privately."""


@admin_websearch.group()
def key() -> None:
    """Set, compare or remove one in-memory provider key."""


class PrivateCommand(click.Command):
    """Prevent accidental command-line secrets from appearing in parser errors."""

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        """Use a constant diagnostic for invalid arguments."""
        try:
            return super().parse_args(ctx, args)
        except click.UsageError:
            raise click.UsageError(
                "Check the command options. Supply private values only via stdin or the hidden prompt."
            ) from None


def _secret(prompt: str, from_stdin: bool) -> str:
    if from_stdin:
        value = sys.stdin.readline().rstrip("\r\n")
    else:
        value = click.prompt(prompt, hide_input=True, err=True)
    if not value.strip():
        raise click.UsageError("A nonempty value is required.")
    return value


def _provider_segment(value: str) -> str:
    if (
        not value.strip()
        or not value.isprintable()
        or value in {".", ".."}
        or any(c in value for c in "/\\?#{}")
    ):
        raise click.BadParameter("Expected a single provider ID.")
    return value


_KEY_PROVIDER = click.argument("provider", type=_provider_segment, metavar="ID")
_PROXY_PROVIDER = click.option(
    "--provider",
    metavar="ID",
    type=_provider_segment,
    multiple=True,
    callback=_one_provider,
    help="Select one provider. Omit to change the run default.",
)


@click.command(cls=PrivateCommand)
@_KEY_PROVIDER
@click.option(
    "--stdin",
    "from_stdin",
    is_flag=True,
    help="Read a single line from stdin instead of prompting.",
)
@_JSON
@click.pass_context
def credential(
    ctx: click.Context, provider: str, from_stdin: bool, as_json: bool
) -> None:
    """Set or verify a key. Verification reports only whether it matches."""
    secret = _secret("Provider API key", from_stdin)
    verify = ctx.info_name == "verify"
    path = f"{quote(provider, safe='')}/key" + ("/verify" if verify else "")
    data = _request(
        path, method="POST" if verify else "PUT", body={"api_key": secret}, admin=True
    )
    if verify:
        matches = data.get("matches")
        if type(matches) is not bool:
            raise PublicError("invalid_response", _HINTS["invalid_response"])
        click.echo(json.dumps({"matches": matches} if as_json else matches))
    else:
        click.echo(json.dumps({"ok": True}) if as_json else "Key set.")


key.add_command(credential, "set")
key.add_command(credential, "verify")


@key.command("clear", cls=PrivateCommand)
@_KEY_PROVIDER
@_JSON
def clear(provider: str, as_json: bool) -> None:
    """Clear a provider key until set again or the service restarts."""
    _request(f"{quote(provider, safe='')}/key", method="DELETE", admin=True)
    click.echo(json.dumps({"ok": True}) if as_json else "Key cleared.")


@admin_websearch.group()
def proxy() -> None:
    """Set or clear an in-memory proxy for the run or one provider."""


def _proxy_change(provider: str | None, value: str | None, as_json: bool) -> None:
    path = f"{quote(provider, safe='')}/proxy" if provider is not None else "proxy"
    data = _request(
        path,
        method="PUT" if value is not None else "DELETE",
        body={"proxy": value} if value is not None else None,
        admin=True,
    )
    if data.get("ok") is not True:
        raise PublicError("invalid_response", _HINTS["invalid_response"])
    message = "Proxy set." if value is not None else "Proxy cleared."
    click.echo(json.dumps({"ok": True}) if as_json else message)


@proxy.command("set", cls=PrivateCommand)
@_PROXY_PROVIDER
@click.option(
    "--stdin", "from_stdin", is_flag=True, help="Read a single line from stdin."
)
@_JSON
def proxy_set(provider: str | None, from_stdin: bool, as_json: bool) -> None:
    """Supply a proxy URL or direct privately for subsequent requests."""
    _proxy_change(provider, _secret("Proxy URL or direct", from_stdin), as_json)


@proxy.command("clear", cls=PrivateCommand)
@_PROXY_PROVIDER
@_JSON
def proxy_clear(provider: str | None, as_json: bool) -> None:
    """Remove the explicit setting at this scope to restore inheritance."""
    _proxy_change(provider, None, as_json)
