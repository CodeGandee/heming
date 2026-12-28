"""Host CLI for explicit resource administration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TextIO

import click

from heming.host_resources import HostProviderFactory, ResourceError, resource_call
from heming.mgr.storage import StorageError


@click.group("resource")
def resource() -> None:
    """Operate persistent resources across run registrations."""


@resource.command()
@click.option("--state-dir", type=click.Path(path_type=Path), required=True)
@click.option("--backend", help="Optional installed host resource provider.")
@click.option(
    "--config",
    "provider_config",
    type=click.File("r"),
    help="Protected JSON provider settings.",
)
def serve(state_dir: Path, backend: str | None, provider_config: TextIO | None) -> None:
    """Start the host provider using a private, persistent state directory."""
    from .resource_server import ResourceServer

    try:
        if bool(backend) != bool(provider_config):
            raise click.UsageError("Specify --backend and --config together")
        provider = None
        if backend and provider_config:
            from heming.plugins import get_registry

            plugin = get_registry().get_resource_backend(backend)
            if not isinstance(plugin, HostProviderFactory):
                raise click.UsageError("Missing host resource provider")
            provider = plugin.host_provider(
                state_dir.absolute(), json.load(provider_config)
            )
        ResourceServer(state_dir.absolute(), provider=provider).serve()
    except (OSError, ValueError, StorageError, RuntimeError):
        raise click.ClickException(
            "Unable to verify or own the host resource ledger"
        ) from None


@resource.command()
@click.option("--socket", "socket_path", type=click.Path(path_type=Path), required=True)
@click.argument(
    "operation",
    type=click.Choice(
        [
            "pool",
            "reserve",
            "register",
            "attach",
            "verify",
            "revoke",
            "cleanup",
            "retire",
            "status",
        ]
    ),
)
@click.option("--input", "source", type=click.File("r"))
def admin(socket_path: Path, operation: str, source: TextIO | None) -> None:
    """Issue one operator request using a JSON object from --input."""
    try:
        params = json.load(source) if source else {}
        result = resource_call(socket_path, operation, **params)
    except (TypeError, ValueError, ResourceError, OSError):
        raise click.ClickException(
            "Resource request rejected or service unavailable"
        ) from None
    click.echo(json.dumps(result, sort_keys=True))
