"""Run manager CLI plugin groups (``gpu`` and ``watchdog``) for ``heming-run-mgr``."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, cast

import click

from heming.commands import PublicError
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

RUN_GPU_ERROR_DIAGNOSTICS: dict[str, str] = {
    "yellow_forbidden": "Request green-only or verify worker yellow-admission permissions.",
    "reserved_capacity": "Reserved-role capacity is managed exclusively by the host authority.",
    "invalid_reserved_claim": "Check the reserved role, slot, and strict handoff requirements.",
    "no_resource_backend": "Ensure heming-resource-gpu is installed and attached to the run manager.",
    "stale_worker": "Refresh your worker session and retry from an active supervised process.",
}

_WAIT_HELP = (
    "Wait until the worker window ends (standalone default 240s). "
    "Use a shorter duration or 0 for one immediate attempt."
)


class _LeaseConflict(PublicError):
    """Report lease refusal consistently across interactive and JSON modes."""

    exit_code = 2


def _emit_json(data: Any) -> None:
    click.echo(json.dumps(data, indent=2, sort_keys=True))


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


def _parse_gpu_refs(values: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for raw in values:
        for part in raw.split(","):
            item = part.strip()
            if item:
                out.append(item)
    return out


def _resolve_client(
    ctx: click.Context, *, prefer_admin: bool = False
) -> tuple[HemingMgrClient, ClientConfig]:
    """Resolve a ``HemingMgrClient`` from parent CLI context or environment."""
    parent_obj = ctx.obj
    if parent_obj is not None:
        if not prefer_admin:
            worker_resolver = getattr(parent_obj, "worker_client", None)
            if callable(worker_resolver):
                return cast(tuple[HemingMgrClient, ClientConfig], worker_resolver())
        resolver = getattr(parent_obj, "resolve_client", None)
        if callable(resolver):
            result = resolver(prefer_admin=prefer_admin)
            return cast(tuple[HemingMgrClient, ClientConfig], result)
        socket_opt = getattr(parent_obj, "socket_opt", None)
        token_opt = getattr(parent_obj, "token_opt", None)
        config_path = getattr(parent_obj, "config_path", None)
        run_dir = getattr(parent_obj, "run_dir", None)
        timeout_opt = getattr(parent_obj, "timeout_opt", None)
    else:
        socket_opt = None
        token_opt = None
        config_path = None
        run_dir = None
        timeout_opt = None

    cfg = ClientConfig.resolve(
        socket_opt=socket_opt,
        token_opt=token_opt,
        config_path=config_path,
        timeout_opt=timeout_opt,
    )
    sock = cfg.socket
    if sock is None and run_dir is not None:
        manifest = read_run_manifest(Path(run_dir))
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
    return HemingMgrClient(sock, token=cfg.token, timeout_s=cfg.timeout_s), cfg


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
            "acquisition_expired": "The queue wait ended before a GPU was granted.",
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


class _RunCommand(click.Command):
    """Click command enforcing an explicit ``--`` separator before the child command."""

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        if "--" not in args and ("--help" in args or "-h" in args):
            return super().parse_args(ctx, args)
        if "--" not in args:
            raise click.UsageError(
                "heming-run-mgr gpu run requires '--' before the command to execute"
            )
        sep = args.index("--")
        opt_args = args[:sep]
        cmd_args = args[sep + 1 :]
        if not cmd_args:
            raise click.UsageError("Missing command after '--'")
        ctx.meta["heming_gpu_run_command"] = list(cmd_args)
        return super().parse_args(ctx, opt_args)


def build_run_gpu_group() -> click.Group:
    """Build the ``gpu`` Click command group for ``heming-run-mgr``."""

    @click.group("gpu")
    def gpu() -> None:
        """Inspect GPU availability and manage supervised GPU workload leases."""

    @gpu.command("status")
    @click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
    @click.pass_context
    def gpu_status(ctx: click.Context, as_json: bool) -> None:
        """Show run lifecycle state, GPUs, slots, leases, and queue depth."""
        try:
            client, _ = _resolve_client(ctx)
            data = client.status()
        except Exception as exc:  # noqa: BLE001
            _handle_client_error(exc)
            return
        if as_json:
            _emit_json(data)
            return
        click.echo(
            f"Run: {data.get('run_id', '-')}  state={data.get('state', '-')}  "
            f"effective={data.get('effective_state', '-')}  "
            f"queue={data.get('queue_depth', 0)}"
        )
        units = data.get("gpus") or data.get("resources") or []
        for unit in units:
            uid = unit.get("uuid") or unit.get("resource_id") or "-"
            holder = unit.get("holder") or "-"
            fences = ",".join(sorted((unit.get("fences") or {}).keys())) or "-"
            click.echo(
                f"  GPU {unit.get('index', '-')} {uid}  status={unit.get('status', '-')}  "
                f"holder={holder}  fences={fences}"
            )

    @gpu.command("queue")
    @click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
    @click.pass_context
    def gpu_queue(ctx: click.Context, as_json: bool) -> None:
        """Show queued GPU lease requests."""
        try:
            client, _ = _resolve_client(ctx)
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
                f"holder={entry['holder']} resources={entry.get('resources_requested', 0)}"
            )

    @gpu.command("reserve")
    @click.option(
        "--gpus",
        type=int,
        default=1,
        show_default=True,
        help="Number of GPUs to lease.",
    )
    @click.option("--gpu-id", "gpu_ids", multiple=True, help="Explicit GPU UUID.")
    @click.option("--exclude", "excludes", multiple=True, help="GPU UUID to exclude.")
    @click.option("--slot", "slot_specs", multiple=True, help="Slot NAME=COUNT.")
    @click.option(
        "--ttl",
        type=str,
        default="300s",
        show_default=True,
        help="Bounded reservation TTL (for example 300s, 10m).",
    )
    @click.option("--wait", "wait_s", type=parse_duration_s, help=_WAIT_HELP)
    @click.option("--note", type=str, default=None, help="Optional reservation note.")
    @click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
    @click.pass_context
    def gpu_reserve(
        ctx: click.Context,
        gpus: int,
        gpu_ids: tuple[str, ...],
        excludes: tuple[str, ...],
        slot_specs: tuple[str, ...],
        ttl: str,
        wait_s: float | None,
        note: str | None,
        as_json: bool,
    ) -> None:
        """Acquire a bounded-TTL manual GPU/slot lease."""
        try:
            ttl_s = parse_duration_s(ttl)
            if ttl_s <= 0:
                raise ConfigError("--ttl must be strictly positive")
            client, _ = _resolve_client(ctx)
            grant = client.acquire_lease(
                resources=gpus,
                resource_ids=_parse_gpu_refs(gpu_ids) if gpu_ids else None,
                exclude_resource_ids=_parse_gpu_refs(excludes) if excludes else None,
                strict=True,
                idle_profile="strict",
                slots=_parse_slot_specs(slot_specs) if slot_specs else None,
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
            f"Reserved {grant['lease_id']}  CUDA_VISIBLE_DEVICES={visible}  "
            f"expires_at={grant.get('expires_at')}"
        )

    @gpu.command("release")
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
    @click.pass_context
    def gpu_release(
        ctx: click.Context,
        lease_id: str,
        quality: str,
        cleanup_uncertain: bool,
        reason: str | None,
        as_json: bool,
    ) -> None:
        """Release an active GPU lease."""
        try:
            client, _ = _resolve_client(ctx)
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

    @gpu.command("cancel")
    @click.argument("lease_id", type=str)
    @click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
    @click.pass_context
    def gpu_cancel(ctx: click.Context, lease_id: str, as_json: bool) -> None:
        """Cancel a queued or active GPU lease."""
        try:
            client, _ = _resolve_client(ctx)
            resp = client.cancel_lease(lease_id)
        except Exception as exc:  # noqa: BLE001
            _handle_client_error(exc)
            return
        if as_json:
            _emit_json(resp)
            return
        click.echo(f"Cancelled {resp.get('lease_id', lease_id)}")

    @gpu.command("fence")
    @click.argument("gpu_id", type=str)
    @click.option("--owner", required=True, help="Fence owner identifier.")
    @click.option("--reason", default="", help="Human-readable fence reason.")
    @click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
    @click.pass_context
    def gpu_fence(
        ctx: click.Context, gpu_id: str, owner: str, reason: str, as_json: bool
    ) -> None:
        """Apply an owner-scoped fence on a GPU (admin socket only)."""
        try:
            client, _ = _resolve_client(ctx, prefer_admin=True)
            _, resp = client.request(
                "POST",
                f"/v1/gpus/{gpu_id}/fences/{owner}",
                body={"reason": reason},
            )
        except Exception as exc:  # noqa: BLE001
            _handle_client_error(exc)
            return
        if as_json:
            _emit_json(resp)
            return
        click.echo(f"Fenced {gpu_id} (owner={owner})")

    @gpu.command("unfence")
    @click.argument("gpu_id", type=str)
    @click.option("--owner", required=True, help="Fence owner identifier.")
    @click.option("--json", "as_json", is_flag=True, help="Output raw JSON.")
    @click.pass_context
    def gpu_unfence(ctx: click.Context, gpu_id: str, owner: str, as_json: bool) -> None:
        """Remove an owner-scoped fence on a GPU (admin socket only)."""
        try:
            client, _ = _resolve_client(ctx, prefer_admin=True)
            _, resp = client.request("DELETE", f"/v1/gpus/{gpu_id}/fences/{owner}")
        except Exception as exc:  # noqa: BLE001
            _handle_client_error(exc)
            return
        if as_json:
            _emit_json(resp)
            return
        click.echo(f"Unfenced {gpu_id} (owner={owner})")

    @gpu.command("run", cls=_RunCommand)
    @click.option(
        "--profile",
        is_flag=True,
        help="Request strict GPU handoff for profiling at normal worker priority.",
    )
    @click.option(
        "--gpus",
        type=int,
        default=1,
        show_default=True,
        help="Number of GPUs to lease.",
    )
    @click.option("--gpu-id", "gpu_ids", multiple=True, help="Explicit GPU UUID.")
    @click.option(
        "--eligible", "eligible_uuids", multiple=True, help="Eligible GPU UUID subset."
    )
    @click.option("--exclude", "excludes", multiple=True, help="Excluded GPU UUID.")
    @click.option("--slot", "slot_specs", multiple=True, help="Slot NAME=COUNT.")
    @click.option("--wait", "wait_s", type=parse_duration_s, help=_WAIT_HELP)
    @click.option(
        "--timeout", "timeout_str", type=str, default=None, help="Wall timeout."
    )
    @click.option(
        "--kill-grace", "kill_grace_str", type=str, default="2s", show_default=True
    )
    @click.option(
        "--heartbeat-interval",
        "hb_interval_str",
        type=str,
        default="2s",
        show_default=True,
    )
    @click.option(
        "--on-contention",
        type=click.Choice(["ignore", "wait_idle", "wait_and_retry", "find_another"]),
        default=None,
    )
    @click.option("--max-retries", type=int, default=None)
    @click.option("--wait-idle-timeout", "wait_idle_str", type=str, default=None)
    @click.option("--contention-cooldown", "cooldown_str", type=str, default=None)
    @click.option("--receipt-path", type=click.Path(path_type=Path), default=None)
    @click.option("--note", type=str, default=None)
    @click.pass_context
    def gpu_run(
        ctx: click.Context,
        profile: bool,
        gpus: int,
        gpu_ids: tuple[str, ...],
        eligible_uuids: tuple[str, ...],
        excludes: tuple[str, ...],
        slot_specs: tuple[str, ...],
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
        """Run a workload under a supervised GPU lease (requires ``--`` before COMMAND)."""
        command: list[str] = list(ctx.meta.get("heming_gpu_run_command", []))
        if not command:
            raise click.UsageError(
                "heming-run-mgr gpu run requires '--' followed by a command"
            )
        try:
            client, client_cfg = _resolve_client(ctx)
            policy: ContentionPolicy = cast(
                ContentionPolicy,
                on_contention
                if on_contention is not None
                else client_cfg.on_contention,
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
                command=[
                    sys.executable,
                    "-I",
                    "-m",
                    "heming_resource_gpu._mapped_command",
                    *command,
                ],
                resources=gpus,
                resource_ids=_parse_gpu_refs(gpu_ids) if gpu_ids else None,
                eligible_resource_ids=list(eligible_uuids) if eligible_uuids else None,
                exclude_resource_ids=_parse_gpu_refs(excludes) if excludes else [],
                slots=_parse_slot_specs(slot_specs) if slot_specs else None,
                strict=profile,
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

    return gpu


def build_run_watchdog_group() -> click.Group:
    """Build the ``watchdog`` inspection subgroup for ``heming-run-mgr``."""

    @click.group("watchdog")
    def watchdog() -> None:
        """Inspect local GPU watchdog health and maintenance status."""

    @watchdog.command("status")
    @click.option(
        "--socket",
        type=click.Path(path_type=Path),
        default=lambda: Path(
            os.getenv("HEMING_WATCHDOG_SOCKET", "/run/heming-host-mgr/watchdog.sock")
        ),
        help="Host watchdog Unix socket.",
    )
    def wd_status(socket: Path) -> None:
        """Query the local watchdog handshake and protocol status."""
        from .watchdog.client import ClientError, request

        try:
            _emit_json(request(socket, "hello"))
        except (ClientError, OSError) as exc:
            raise click.ClickException(str(exc)) from None

    @watchdog.command("inspect")
    @click.option(
        "--socket",
        type=click.Path(path_type=Path),
        default=lambda: Path(
            os.getenv("HEMING_WATCHDOG_SOCKET", "/run/heming-host-mgr/watchdog.sock")
        ),
        help="Host watchdog Unix socket.",
    )
    @click.option("--gpu-uuid", default=None, help="Filter by physical GPU UUID.")
    def wd_inspect(socket: Path, gpu_uuid: str | None) -> None:
        """Inspect GPU maintenance incidents reported by the watchdog."""
        from .watchdog.client import ClientError, request

        params: dict[str, object] = {"gpu_uuid": gpu_uuid} if gpu_uuid else {}
        try:
            _emit_json(request(socket, "maintenance.inspect", params))
        except (ClientError, OSError) as exc:
            raise click.ClickException(str(exc)) from None

    return watchdog


def register_run_cli(group: click.Group) -> None:
    """Attach the ``gpu`` and ``watchdog`` groups onto a ``heming-run-mgr`` root."""
    group.add_command(build_run_gpu_group())
    group.add_command(build_run_watchdog_group())
