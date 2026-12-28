"""Standalone Click CLI for ``heming-run-mgr`` with dynamic ``heming.cli.run`` plugins."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import click

from heming.commands import AccessDenied, PublicError, mount_cli_plugins
from heming.mgr.admin_auth import (
    admin_token,
    bound_admin_token,
    valid_token,
    verifier,
)
from heming.mgr.client import (
    AuthError,
    ConflictError,
    HemingMgrClient,
    HemingMgrError,
)
from heming.mgr.config import (
    ClientConfig,
    ConfigError,
    ContentionPolicy,
    ServeConfig,
    load_config_file,
    parse_duration_s,
)
from heming.mgr.models import Quality
from heming.mgr.proc import process_start_ticks, read_boot_id
from heming.mgr.sockets import read_run_manifest
from heming.mgr.supervisor import (
    RunSpec,
    run_supervised_workload,
    visible_resources,
)

from . import access
from .access import RunCommands
from .agent import agent
from .websearch import admin_websearch, websearch


@dataclass
class _CliContext:
    socket_opt: str | None
    config_path: Path | None
    token_opt: str | None
    run_dir: Path | None
    timeout_opt: float | None
    admin_bearer: str | None = field(default=None, repr=False)

    def worker_binding(self) -> tuple[Path, ClientConfig]:
        """Read one provisioned worker binding without mixing ambient credentials."""
        if self.run_dir or self.socket_opt or self.token_opt:
            raise ConfigError("Use the provisioned worker configuration")
        override = os.environ.get("HEMING_MGR_CONFIG")
        path = self.config_path or (
            Path(override) if override else Path(".heming/heming-run-mgr.yaml")
        )
        binding = ClientConfig.resolve(
            config_path=path, timeout_opt=self.timeout_opt, env={}
        )
        if not all((binding.run_id, binding.agent_id, binding.socket, binding.token)):
            raise ConfigError("Incomplete worker binding")
        return path.absolute(), binding

    def worker_client(self) -> tuple[HemingMgrClient, ClientConfig]:
        """Use the installed worker binding, or resolve standalone client settings."""
        if access.access()[0] != "worker":
            return self.resolve_client(workspace_default=True)
        _, cfg = self.worker_binding()
        assert cfg.socket and cfg.run_id and cfg.agent_id
        return HemingMgrClient(
            cfg.socket,
            token=cfg.token,
            timeout_s=cfg.timeout_s,
            expected_worker=(cfg.run_id, cfg.agent_id),
        ), cfg

    def resolve_client(
        self, *, prefer_admin: bool = False, workspace_default: bool = False
    ) -> tuple[HemingMgrClient, ClientConfig]:
        """Resolve client connection settings and return ``(HemingMgrClient, ClientConfig)``."""
        if prefer_admin and access.access()[0] == "worker":
            raise AccessDenied("A worker can only request agent operations")
        if prefer_admin and self.token_opt:
            raise ConfigError(
                "Use the private --run-dir admin binding instead of --token"
            )
        if prefer_admin and self.admin_bearer:
            target = self.socket_opt or "/run/heming/private/admin.sock"
            cfg = ClientConfig.resolve(
                socket_opt=target,
                token_opt=self.admin_bearer,
                timeout_opt=self.timeout_opt,
                env={},
            )
            return HemingMgrClient(target, token=cfg.token, timeout_s=cfg.timeout_s), cfg
        if prefer_admin and access.access()[0] == "service":
            raise ConfigError(
                "Pass the protected run credential via admin --token-stdin"
            )
        if prefer_admin and self.run_dir:
            if self.socket_opt or self.config_path:
                raise ConfigError("Do not override the run administrator route")
            try:
                address = read_run_manifest(self.run_dir)["sockets"]["resource_admin"][
                    "host_path"
                ]
                cfg = ClientConfig.resolve(
                    socket_opt=address,
                    token_opt=bound_admin_token(self.run_dir, Path(address)),
                    timeout_opt=self.timeout_opt,
                    env={},
                )
                return HemingMgrClient(
                    address, token=cfg.token, timeout_s=cfg.timeout_s
                ), cfg
            except (OSError, KeyError, TypeError, ValueError, RuntimeError):
                raise ConfigError(
                    "Verify the protected run administrator binding"
                ) from None
        config = self.config_path
        if workspace_default and not (
            prefer_admin
            or config
            or self.socket_opt
            or self.run_dir
            or os.environ.get("HEMING_MGR_CONFIG")
            or os.environ.get("HEMING_MGR_SOCKET")
        ):
            config = Path(".heming/heming-run-mgr.yaml")
        cfg = ClientConfig.resolve(
            socket_opt=self.socket_opt,
            token_opt=self.token_opt,
            config_path=config,
            timeout_opt=self.timeout_opt,
        )
        sock = cfg.socket
        if sock is None and self.run_dir is not None:
            manifest = read_run_manifest(self.run_dir)
            sockets_map = manifest.get("sockets", {})
            key = "resource_admin" if prefer_admin else "resource_agent"
            binding = sockets_map.get(key) if isinstance(sockets_map, dict) else None
            if isinstance(binding, dict) and binding.get("host_path"):
                sock = str(binding["host_path"])
        if not sock:
            raise click.UsageError(
                "No target socket configured. Pass --socket, set HEMING_MGR_SOCKET, "
                "pass --config /path/agent.yaml, or pass --run-dir <dir>."
            )
        client = HemingMgrClient(sock, token=cfg.token, timeout_s=cfg.timeout_s)
        return client, cfg


def _parse_slot_specs(specs: tuple[str, ...]) -> dict[str, int]:
    slots: dict[str, int] = {}
    for item in specs:
        if "=" not in item:
            raise click.BadParameter(f"Expected NAME=COUNT for --slot, got {item!r}")
        name, raw_count = item.split("=", 1)
        name = name.strip()
        if not name:
            raise click.BadParameter(f"Empty slot name in {item!r}")
        try:
            count = int(raw_count.strip())
        except ValueError as exc:
            raise click.BadParameter(f"Invalid integer slot count in {item!r}") from exc
        if count <= 0:
            raise click.BadParameter(f"Slot count must be positive in {item!r}")
        slots[name] = count
    return slots


def _parse_resource_refs(values: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for raw in values:
        for part in raw.split(","):
            item = part.strip()
            if item:
                out.append(item)
    return out


class _LeaseConflict(PublicError):
    """Report the same lease refusal in interactive and JSON modes."""

    exit_code = 2


def _handle_client_error(exc: Exception) -> None:
    if isinstance(exc, AuthError):
        click.echo(
            f"Authorization error (HTTP {exc.status_code}): {exc.detail}",
            err=True,
        )
        raise SystemExit(3) from exc
    if isinstance(exc, ConflictError):
        hints = {
            "busy": "The immediate attempt found no free capacity. Omit --wait to queue.",
            "acquisition_expired": "The queue wait ended before capacity was granted.",
            "reservation_expired": "The reservation ended. Inspect the queue before requesting another.",
            "authorization_lost": "Refresh your worker controls before requesting more work.",
            "authoring_closed": "Verify the current worker window and hold state.",
            "stale_control": "Read the current worker control epoch before retrying.",
            "recovery_hold": "Ask the operator to verify outstanding ownership.",
        }
        if exc.error_code and exc.error_code in hints:
            raise _LeaseConflict(exc.error_code, hints[exc.error_code]) from exc
        click.echo(f"Conflict ({exc.error_code}): {exc.detail}", err=True)
        raise SystemExit(2) from exc
    if isinstance(exc, (HemingMgrError, ConfigError, OSError, ValueError)):
        click.echo(f"Error: {exc}", err=True)
        raise SystemExit(1) from exc
    raise exc


def _emit_json(data: Any) -> None:
    click.echo(json.dumps(data, indent=2, sort_keys=True))


class _AcquisitionCommand(click.Command):
    """Validate shared lease acquisition options before resolving a client."""

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        options = [arg.partition("=")[0] for arg in args]
        if "--nonblock" in options:
            raise click.UsageError("Use --wait 0 for one immediate attempt")
        if options.count("--wait") > 1:
            raise click.UsageError("Specify --wait only once")
        return super().parse_args(ctx, args)


_WAIT_HELP = (
    "Wait until capacity is granted (standalone default 240s). "
    "Use a shorter duration or 0 for one immediate attempt."
)


class _RunCommand(_AcquisitionCommand):
    """Custom Click command enforcing an explicit ``--`` separator before the child command."""

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        if "--" not in args and ("--help" in args or "-h" in args):
            return super().parse_args(ctx, args)
        if "--" not in args:
            raise click.UsageError(
                "heming-run-mgr run requires '--' before the command to execute"
            )
        sep = args.index("--")
        opt_args = args[:sep]
        cmd_args = args[sep + 1 :]
        if not cmd_args:
            raise click.UsageError("Missing command after '--'")
        ctx.meta["heming_mgr_run_command"] = list(cmd_args)
        return super().parse_args(ctx, opt_args)


@click.group(
    "heming-run-mgr",
    cls=RunCommands,
    context_settings={"help_option_names": ["-h", "--help"]},
)
@click.version_option(package_name="heming-run-mgr", prog_name="heming-run-mgr")
@click.option(
    "--socket", "socket_opt", type=str, default=None, help="Unix socket path."
)
@click.option(
    "--config",
    "config_path",
    type=click.Path(path_type=Path),
    default=None,
    help="YAML or JSON client config file.",
)
@click.option(
    "--token", "token_opt", type=str, default=None, help="Bearer token for agent.sock."
)
@click.option(
    "--run-dir",
    "run_dir",
    type=click.Path(path_type=Path),
    default=None,
    help="Run directory containing run-manifest.json.",
)
@click.option(
    "--timeout",
    "timeout_opt",
    type=float,
    default=None,
    help="HTTP RPC timeout in seconds.",
)
@click.pass_context
def main(
    ctx: click.Context,
    socket_opt: str | None,
    config_path: Path | None,
    token_opt: str | None,
    run_dir: Path | None,
    timeout_opt: float | None,
) -> None:
    """Manage Heming run services, leases, and worker discovery over a local socket."""
    ctx.obj = _CliContext(
        socket_opt=socket_opt,
        config_path=config_path,
        token_opt=token_opt,
        run_dir=run_dir,
        timeout_opt=timeout_opt,
    )


@main.group(cls=RunCommands)
@click.option(
    "--token-stdin",
    is_flag=True,
    help="Read the private run credential from the first line of stdin.",
)
@click.pass_obj
def admin(cli: _CliContext, token_stdin: bool) -> None:
    """Control the logical run through its private manager socket."""
    if token_stdin:
        if cli.config_path or cli.run_dir or cli.token_opt:
            raise click.UsageError(
                "Do not combine --token-stdin with other credentials"
            )
        if access.access()[0] == "service" and cli.socket_opt not in (
            None,
            "/run/heming/private/admin.sock",
        ):
            raise click.UsageError("Use the private socket of the selected deployment")
        stream = sys.stdin
        if stream.isatty():
            raise click.UsageError("Use a private input stream")
        try:
            token = stream.readline(516).removesuffix("\n")
        except (OSError, UnicodeError):
            raise click.UsageError("Unreadable administrator credential") from None
        if not valid_token(token):
            raise click.UsageError("Invalid administrator credential")
        cli.admin_bearer = token


main.add_command(agent)
main.add_command(websearch)
admin.add_command(admin_websearch)


@main.group(cls=RunCommands)
def service() -> None:
    """Start trusted run services."""


@main.command("status")
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def status_cmd(cli_ctx: _CliContext, as_json: bool) -> None:
    """Show run lifecycle state, slots, resources, leases, and queue depth."""
    try:
        client, _ = cli_ctx.worker_client()
        data = client.status()
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)
        return

    if as_json:
        _emit_json(data)
        return

    click.echo(
        f"Run: {data['run_id']}  state={data['state']}  "
        f"effective={data['effective_state']}  queue={data['queue_depth']}"
    )
    for res in data.get("resources", []):
        holder = res.get("holder") or "-"
        fences = ",".join(sorted(res.get("fences", {}).keys())) or "-"
        click.echo(
            f"  Resource {res['index']} {res['resource_id']} ({res['kind']})  "
            f"status={res['status']}  holder={holder}  fences={fences}"
        )
    slots = data.get("slots", {})
    if slots:
        slot_parts = [f"{k}={v['in_use']}/{v['capacity']}" for k, v in slots.items()]
        click.echo("  Slots: " + ", ".join(slot_parts))


@main.command("queue")
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def queue_cmd(cli_ctx: _CliContext, as_json: bool) -> None:
    """Show queued lease requests."""
    try:
        client, _ = cli_ctx.worker_client()
        data = client.queue()
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)
        return

    if as_json:
        _emit_json(data)
        return

    entries = data.get("queue", [])
    if not entries:
        click.echo("Queue is empty.")
        return
    for entry in entries:
        click.echo(
            f"  #{entry['position']} {entry['lease_id']} role={entry['role']} "
            f"holder={entry['holder']} resources={entry['resources_requested']} "
            f"slots={entry['slots_requested']} wait_until={entry.get('queue_expires_at')}"
        )


@main.command("reserve", cls=_AcquisitionCommand)
@click.option(
    "--resources",
    type=int,
    default=0,
    show_default=True,
    help="Number of plugin-managed resources to reserve.",
)
@click.option(
    "--resource-id", "resource_ids", multiple=True, help="Explicit resource identifier."
)
@click.option(
    "--exclude", "excludes", multiple=True, help="Resource identifier to exclude."
)
@click.option(
    "--slot", "slot_specs", multiple=True, help="Slot requirement NAME=COUNT."
)
@click.option(
    "--ttl",
    type=str,
    default="300s",
    show_default=True,
    help="Bounded reservation TTL (e.g. 300s, 10m).",
)
@click.option(
    "--wait", "wait_s", type=parse_duration_s, metavar="DURATION", help=_WAIT_HELP
)
@click.option("--note", type=str, default=None, help="Optional reservation note.")
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def reserve_cmd(
    cli_ctx: _CliContext,
    resources: int,
    resource_ids: tuple[str, ...],
    excludes: tuple[str, ...],
    slot_specs: tuple[str, ...],
    ttl: str,
    wait_s: float | None,
    note: str | None,
    as_json: bool,
) -> None:
    """Acquire a bounded-TTL slot or resource lease."""
    try:
        ttl_s = parse_duration_s(ttl)
        if ttl_s <= 0:
            raise ConfigError("--ttl must be strictly positive for manual reservations")
        slots = _parse_slot_specs(slot_specs) if slot_specs else None
        parsed_ids = _parse_resource_refs(resource_ids) if resource_ids else None
        parsed_excludes = _parse_resource_refs(excludes) if excludes else None

        client, _ = cli_ctx.worker_client()
        grant = client.acquire_lease(
            resources=resources,
            resource_ids=parsed_ids,
            exclude_resource_ids=parsed_excludes,
            slots=slots,
            wait_s=wait_s,
            ttl_s=ttl_s,
            note=note,
            pid=os.getpid(),
            start_ticks=process_start_ticks(os.getpid()),
            boot_id=read_boot_id(),
        )
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)
        return

    if as_json:
        _emit_json(grant)
        return

    visible = visible_resources(grant)
    click.echo(
        f"Reserved {grant['lease_id']}  resources={visible or '-'}  "
        f"slots={grant.get('slots', {})}  expires_at={grant.get('expires_at')}"
    )


@main.command("release")
@click.argument("lease_id", type=str)
@click.option(
    "--quality",
    type=click.Choice(["good", "degraded"]),
    default="good",
    show_default=True,
)
@click.option("--cleanup-uncertain", is_flag=True, default=False)
@click.option("--reason", type=str, default=None)
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def release_cmd(
    cli_ctx: _CliContext,
    lease_id: str,
    quality: str,
    cleanup_uncertain: bool,
    reason: str | None,
    as_json: bool,
) -> None:
    """Release an active manual or supervised lease."""
    try:
        client, _ = cli_ctx.worker_client()
        resp = client.release_lease(
            lease_id,
            quality=cast(Quality, quality),
            cleanup_uncertain=cleanup_uncertain,
            reason=reason,
        )
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)
        return

    if as_json:
        _emit_json(resp)
        return
    click.echo(
        f"Released {resp['lease_id']} status={resp['status']} quality={resp['quality']}"
    )


@main.command("run", cls=_RunCommand)
@click.option(
    "--resources",
    type=int,
    default=0,
    show_default=True,
    help="Number of plugin-managed resources to lease.",
)
@click.option(
    "--resource-id", "resource_ids", multiple=True, help="Explicit resource identifier."
)
@click.option(
    "--eligible",
    "eligible_ids",
    multiple=True,
    help="Restrict to eligible resource identifiers.",
)
@click.option(
    "--exclude", "excludes", multiple=True, help="Resource identifier to exclude."
)
@click.option(
    "--slot", "slot_specs", multiple=True, help="Slot requirement NAME=COUNT."
)
@click.option("--strict", is_flag=True, help="Request strict admission handoff.")
@click.option(
    "--wait", "wait_s", type=parse_duration_s, metavar="DURATION", help=_WAIT_HELP
)
@click.option(
    "--timeout", "timeout_str", type=str, default=None, help="Wall timeout for command."
)
@click.option(
    "--kill-grace", "kill_grace_str", type=str, default="2s", show_default=True
)
@click.option(
    "--heartbeat-interval", "hb_interval_str", type=str, default="2s", show_default=True
)
@click.option(
    "--on-contention",
    type=click.Choice(["ignore", "wait_idle", "wait_and_retry", "find_another"]),
    default=None,
    help="Post-run contention policy (defaults to config or 'ignore').",
)
@click.option(
    "--max-retries", type=int, default=None, help="Maximum retries on contention."
)
@click.option("--wait-idle-timeout", "wait_idle_str", type=str, default=None)
@click.option("--contention-cooldown", "cooldown_str", type=str, default=None)
@click.option(
    "--receipt-path",
    type=click.Path(path_type=Path),
    default=None,
    help="Write atomic JSON receipt with attempt and contention details.",
)
@click.option("--note", type=str, default=None)
@click.pass_context
def run_cmd(
    ctx: click.Context,
    resources: int,
    resource_ids: tuple[str, ...],
    eligible_ids: tuple[str, ...],
    excludes: tuple[str, ...],
    slot_specs: tuple[str, ...],
    strict: bool,
    wait_s: float | None,
    timeout_str: str | None,
    kill_grace_str: str,
    hb_interval_str: str,
    on_contention: str | None,
    max_retries: int | None,
    wait_idle_str: str | None,
    cooldown_str: str | None,
    receipt_path: Path | None,
    note: str | None,
) -> None:
    """Run a workload under a supervised slot/resource lease (requires ``--`` before COMMAND)."""
    cli_ctx: _CliContext = ctx.obj
    command: list[str] = list(ctx.meta.get("heming_mgr_run_command", []))
    if not command:
        raise click.UsageError(
            "heming-run-mgr run requires '--' followed by a command"
        )

    try:
        client, client_cfg = cli_ctx.worker_client()
        policy: ContentionPolicy = cast(
            ContentionPolicy,
            on_contention if on_contention is not None else client_cfg.on_contention,
        )
        retries = client_cfg.max_retries if max_retries is None else max_retries
        wait_idle_s = (
            client_cfg.wait_idle_timeout_s
            if wait_idle_str is None
            else parse_duration_s(wait_idle_str)
        )
        cooldown_s = (
            client_cfg.contention_cooldown_s
            if cooldown_str is None
            else parse_duration_s(cooldown_str)
        )
        spec = RunSpec(
            command=command,
            resources=resources,
            resource_ids=_parse_resource_refs(resource_ids) if resource_ids else None,
            eligible_resource_ids=list(eligible_ids) if eligible_ids else None,
            exclude_resource_ids=_parse_resource_refs(excludes) if excludes else [],
            slots=_parse_slot_specs(slot_specs) if slot_specs else None,
            strict=strict,
            wait_s=wait_s,
            timeout_s=parse_duration_s(timeout_str)
            if timeout_str is not None
            else None,
            kill_grace_s=parse_duration_s(kill_grace_str),
            heartbeat_interval_s=parse_duration_s(hb_interval_str),
            on_contention=policy,
            max_retries=retries,
            wait_idle_timeout_s=wait_idle_s,
            contention_cooldown_s=cooldown_s,
            receipt_path=receipt_path,
            note=note,
        )
        result = run_supervised_workload(client, spec)
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)
        return

    raise SystemExit(result.exit_code)


@service.command("serve")
@click.option(
    "--run-dir",
    "serve_run_dir",
    type=click.Path(path_type=Path),
    required=True,
    help="Per-run directory for run-manifest.json and resource-events.jsonl.",
)
@click.option(
    "--config",
    "serve_config_path",
    type=click.Path(path_type=Path),
    default=None,
    help="YAML or JSON service config file.",
)
@click.option("--run-id", type=str, default=None, help="Override run_id from config.")
@click.option(
    "--socks-dir",
    type=click.Path(path_type=Path),
    default=None,
    help="Override <system-tmp>/socks directory.",
)
@click.option("--agent-socket", type=click.Path(path_type=Path), default=None)
@click.option("--admin-socket", type=click.Path(path_type=Path), default=None)
@click.option(
    "--slot", "slot_specs", multiple=True, help="Countable slot NAME=CAPACITY."
)
@click.option(
    "--resource-backend",
    type=str,
    default=None,
    help="Optional ResourceBackendPlugin kind to attach.",
)
def serve_cmd(
    serve_run_dir: Path,
    serve_config_path: Path | None,
    run_id: str | None,
    socks_dir: Path | None,
    agent_socket: Path | None,
    admin_socket: Path | None,
    slot_specs: tuple[str, ...],
    resource_backend: str | None,
) -> None:
    """Run the persistent per-run ``heming-run-mgr`` HTTP-over-UDS service."""
    from heming.mgr.server import HemingMgrService
    from heming.mgr.storage import StorageError

    try:
        raw: dict[str, Any] = (
            load_config_file(serve_config_path) if serve_config_path is not None else {}
        )
    except (ValueError, SyntaxError):
        raise click.ClickException(
            "Check the host configuration file and its YAML or JSON syntax"
        ) from None
    try:
        role, features = access.access()
        if role == "service" and (
            not raw.get("host_binding")
            or not raw.get("admin_token_sha256")
            or slot_specs
        ):
            raise click.ClickException("Missing or invalid host binding")
        default_id = serve_run_dir.resolve().name or "default-run"
        cfg = ServeConfig.from_mapping(raw, default_run_id=default_id)
        if role == "service":
            from .websearch_handoff import apply_inputs

            if cfg.websearch.enabled != ("websearch" in features):
                raise ValueError("Inconsistent web search configuration")
            apply_inputs(cfg.websearch)
        else:
            if (
                cfg.admin_token_sha256 is not None
                and cfg.admin_token_sha256 != verifier(admin_token(serve_run_dir))
            ):
                raise ConfigError("Conflicting run administrator credential")
            cfg.websearch.isolate_environment()
        del raw
        if run_id is not None:
            cfg.run_id = run_id
        if socks_dir is not None:
            cfg.socks_dir = str(socks_dir)
        if agent_socket is not None:
            cfg.agent_socket_path = str(agent_socket)
        if admin_socket is not None:
            cfg.admin_socket_path = str(admin_socket)
        if slot_specs:
            cfg.slots.update(_parse_slot_specs(slot_specs))
        if resource_backend is not None:
            cfg.resource_backend = resource_backend

        svc = HemingMgrService(serve_run_dir, cfg)
        svc.serve_forever_with_signals()
    except StorageError as exc:
        raise click.ClickException(str(exc)) from None
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)


@admin.command("health")
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def health_cmd(cli_ctx: _CliContext, as_json: bool) -> None:
    """Query ``GET /v1/health`` on the configured admin socket."""
    try:
        client, _ = cli_ctx.resolve_client(prefer_admin=True)
        data = client.health()
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)
        return

    if as_json:
        _emit_json(data)
        return
    click.echo(
        f"{data['service']} {data['version']} run={data['run_id']} "
        f"state={data['state']} effective={data['effective_state']} pid={data['pid']}"
    )


def _lifecycle_subcommand(action: str, cli_ctx: _CliContext, as_json: bool) -> None:
    try:
        client, _ = cli_ctx.resolve_client(prefer_admin=True)
        data = client.lifecycle(action)
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)
        return

    if as_json:
        _emit_json(data)
        return
    click.echo(f"Lifecycle state: {data['state']}")


@admin.command("pause")
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def pause_cmd(cli_ctx: _CliContext, as_json: bool) -> None:
    """Pause lease admission while keeping the run service alive (admin only)."""
    _lifecycle_subcommand("pause", cli_ctx, as_json)


@admin.command("resume")
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def resume_cmd(cli_ctx: _CliContext, as_json: bool) -> None:
    """Resume active lease admission (admin only)."""
    _lifecycle_subcommand("resume", cli_ctx, as_json)


@admin.command("drain")
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def drain_cmd(cli_ctx: _CliContext, as_json: bool) -> None:
    """Enter draining state: reject new worker claims while active leases finish (admin only)."""
    _lifecycle_subcommand("drain", cli_ctx, as_json)


@admin.command("stop")
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def stop_cmd(cli_ctx: _CliContext, as_json: bool) -> None:
    """Gracefully stop the per-run service and unlink sockets (admin only)."""
    _lifecycle_subcommand("stop", cli_ctx, as_json)


@admin.command("set-slot")
@click.argument("name", type=str)
@click.argument("capacity", type=int)
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def set_slot_cmd(
    cli_ctx: _CliContext, name: str, capacity: int, as_json: bool
) -> None:
    """Create or update a countable slot capacity (admin only)."""
    try:
        client, _ = cli_ctx.resolve_client(prefer_admin=True)
        data = client.set_slot(name, capacity)
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)
        return
    if as_json:
        _emit_json(data)
        return
    click.echo(f"Slot {data['name']} capacity={data['capacity']} in_use={data['in_use']}")


@admin.command("fence")
@click.argument("resource_id", type=str)
@click.option(
    "--owner",
    type=str,
    required=True,
    help="Fence owner identity (e.g. operator, monitor).",
)
@click.option("--reason", type=str, default="", help="Human-readable fence reason.")
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def fence_cmd(
    cli_ctx: _CliContext,
    resource_id: str,
    owner: str,
    reason: str,
    as_json: bool,
) -> None:
    """Place a per-owner fence on a managed resource (admin only)."""
    try:
        client, _ = cli_ctx.resolve_client(prefer_admin=True)
        data = client.fence(resource_id, owner, reason=reason)
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)
        return

    if as_json:
        _emit_json(data)
        return
    click.echo(
        f"Fenced {data['resource_id']} owner={data['owner']} "
        f"lease_active={data['lease_active']}"
    )


@admin.command("unfence")
@click.argument("resource_id", type=str)
@click.option(
    "--owner", type=str, required=True, help="Fence owner identity to remove."
)
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def unfence_cmd(
    cli_ctx: _CliContext, resource_id: str, owner: str, as_json: bool
) -> None:
    """Remove a single owner's fence from a managed resource (admin only)."""
    try:
        client, _ = cli_ctx.resolve_client(prefer_admin=True)
        data = client.unfence(resource_id, owner)
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)
        return

    if as_json:
        _emit_json(data)
        return
    click.echo(
        f"Unfenced {data['resource_id']} owner={data['owner']} "
        f"still_fenced={data['fenced']} remaining={data['remaining_owners']}"
    )


@admin.command("audit")
@click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
@click.pass_obj
def audit_cmd(cli_ctx: _CliContext, as_json: bool) -> None:
    """Inspect per-resource lease, fence, and slot audit state (admin only)."""
    try:
        client, _ = cli_ctx.resolve_client(prefer_admin=True)
        data = client.audit()
    except Exception as exc:  # noqa: BLE001
        _handle_client_error(exc)
        return

    if as_json:
        _emit_json(data)
        return
    click.echo(f"Audit run={data['run_id']} state={data['state']}")
    for dev in data.get("resources", []):
        click.echo(
            f"  {dev['resource_id']} ({dev['kind']}) status={dev['status']} "
            f"lease_active={dev['lease_active']} fences={dev['fences']} "
            f"last_holder={dev['last_holder']} last_quality={dev['last_quality']}"
        )


# Mount any installed heming.cli.run plugins dynamically (zero plugins -> no-op).
mount_cli_plugins(main, "run")


if __name__ == "__main__":
    main()
