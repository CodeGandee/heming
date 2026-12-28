"""Host manager CLI plugin groups (``gpu`` and ``watchdog``) for ``heming-host-mgr``."""

from __future__ import annotations

import json
import math
import os
import re
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO
from uuid import uuid4

import click

from heming.commands import PublicError

from .gpu_selection import ActorPools, GpuSelectionError, resolve_gpus
from .models import RESERVED_ROLE, PinSpec
from .scheduling import resolve_schedule
from .telemetry import FakeGPUProvider, NvidiaSmiProvider, TelemetryError

if TYPE_CHECKING:
    from .host.contracts import PoolOperation

_DEFAULT_WATCHDOG_SOCKET = "/run/heming-host-mgr/watchdog.sock"
_DEFAULT_WATCHDOG_DB = Path("/var/lib/heming-host-mgr/ledger.sqlite3")

HOST_GPU_ERROR_DIAGNOSTICS: dict[str, str] = {
    "retired_gpu_command": (
        "See gpu --help. Use gpu pool for physical ownership and gpu schedule "
        "or select for run placement."
    ),
    "invalid_workaround_policy": "Check the host workaround policy YAML fields.",
    "workaround_revision_conflict": "Preview against the latest host revision.",
    "workaround_rejected": "Check the revision and requested workaround operation.",
    "signal_unverified": "Wait for standby GPU signals to settle and retry.",
    "transfer_pending": "Retry after the active physical GPU handoff finishes.",
    "reservation_unverified": "Confirm host pool membership before dispatching work.",
    "gpu_unavailable": "Inspect physical GPU health and active fences.",
}


def _host_socket_options[F: Callable[..., Any]](fn: F) -> F:
    fn = click.option(
        "--socket",
        type=click.Path(path_type=Path),
        required=True,
        help="Private host admin socket.",
    )(fn)
    return click.option(
        "--json",
        "as_json",
        is_flag=True,
        default=True,
        expose_value=False,
        help="Print the JSON receipt (default).",
    )(fn)


def _watchdog_socket_option[F: Callable[..., Any]](fn: F) -> F:
    return click.option(
        "--socket",
        type=click.Path(path_type=Path),
        default=lambda: Path(
            os.getenv("HEMING_WATCHDOG_SOCKET", _DEFAULT_WATCHDOG_SOCKET)
        ),
        show_default="HEMING_WATCHDOG_SOCKET or /run/heming-host-mgr/watchdog.sock",
        help="Host watchdog Unix socket.",
    )(fn)


def _validate_uid(value: int) -> int:
    if not 0 <= value < 2**32 - 1:
        raise click.BadParameter("UID outside the Linux credential range")
    return value


def _validate_budget(value: float) -> float:
    if not math.isfinite(value) or value <= 0:
        raise click.BadParameter("expected a positive finite duration in seconds")
    return value


def _emit_json(data: Any) -> None:
    click.echo(json.dumps(data, indent=2, sort_keys=True, allow_nan=False))


def _pool_request(
    socket_path: Path,
    operation: PoolOperation,
    source: TextIO | None = None,
    request_id: str | None = None,
    force: bool = False,
) -> None:
    from .host.client import HostError, PoolClient
    from .host.contracts import read_object

    try:
        data = read_object(source.read()) if source else {}
        if "force" in data:
            raise click.UsageError(
                "Supply --force explicitly on gpu pool release only."
            )
        if operation == "release":
            data["force"] = force
        result = PoolClient(socket_path).call(operation, request_id=request_id, **data)
    except HostError as exc:
        raise click.ClickException(exc.code) from None
    except (ValueError, TypeError, OSError):
        raise click.ClickException(
            "Invalid pool request or unavailable endpoint"
        ) from None
    click.echo(json.dumps(result, sort_keys=True))


def _workaround_rpc(
    socket_path: Path,
    action: str,
    source: Path | None = None,
    **fields: str | None,
) -> None:
    from .host.client import HostClient, HostError
    from .host.workaround_policy import WorkaroundPolicyError, load_workarounds

    try:
        payload: dict[str, Any] = {k: v for k, v in fields.items() if v is not None}
        if source is not None:
            payload["policy"] = load_workarounds(source)
        result = HostClient(socket_path, "host", 0).call(
            "workaround." + action, **payload
        )
    except WorkaroundPolicyError as exc:
        raise PublicError("invalid_workaround_policy", f"Check {exc}.") from None
    except HostError as exc:
        if exc.code == "workaround_revision_conflict":
            raise PublicError(
                exc.code, "Preview against the latest host revision."
            ) from None
        if re.fullmatch(r"invalid_workarounds(?:\.[a-zA-Z0-9_]{1,96})*", exc.code):
            raise PublicError(
                "invalid_workaround_policy",
                f"Check {exc.code.removeprefix('invalid_')}.",
            ) from None
        if exc.code == "access_denied":
            raise PublicError(
                exc.code, "Use the host operator's private administration socket."
            ) from None
        raise PublicError(
            "workaround_rejected", "Check the revision and requested operation."
        ) from None
    except (OSError, ValueError, TypeError):
        raise click.ClickException(
            "Invalid workaround request or unavailable host"
        ) from None
    click.echo(json.dumps(result, sort_keys=True))


def _watchdog_request(
    socket_path: Path,
    operation: str,
    params: dict[str, object] | None = None,
    *,
    fds: tuple[int, ...] = (),
) -> dict[str, Any]:
    from .watchdog.client import ClientError, request

    try:
        return request(socket_path, operation, params, fds=fds)
    except ClientError as exc:
        raise click.ClickException(f"{exc.code}: {exc}") from None


class _GpuGroup(click.Group):
    """Host GPU command group with diagnostics for retired commands."""

    def get_command(self, ctx: click.Context, cmd_name: str) -> click.Command | None:
        """Explain retired commands without dispatching them."""
        if cmd_name in {"allocate", "release"}:
            raise PublicError(
                "retired_gpu_command",
                HOST_GPU_ERROR_DIAGNOSTICS["retired_gpu_command"],
            )
        return super().get_command(ctx, cmd_name)


def build_host_gpu_group() -> click.Group:
    """Build the ``gpu`` Click command group for ``heming-host-mgr``."""

    @click.group("gpu", cls=_GpuGroup)
    def gpu() -> None:
        """Manage physical GPU pool membership, placement, and host authority."""

    @gpu.command("serve")
    @click.option("--state-dir", type=click.Path(path_type=Path), required=True)
    @click.option("--reservation-helper", type=click.Path(path_type=Path))
    @click.option(
        "--exclusive-host",
        is_flag=True,
        help="Confirm there is no other external GPU allocation authority.",
    )
    @click.option("--helper-image", help="Pinned sha256 CUDA repair helper image.")
    @click.option(
        "--gpu-policy",
        type=click.Path(path_type=Path, dir_okay=False),
        help="Host GPU reservation signals and busyness thresholds (YAML).",
    )
    @click.option(
        "--workarounds",
        type=click.Path(path_type=Path, dir_okay=False),
        help="Initial host workaround policy YAML.",
    )
    @click.option("--simulate-gpus", type=click.IntRange(0), hidden=True)
    def gpu_serve(
        state_dir: Path,
        reservation_helper: Path | None,
        exclusive_host: bool,
        helper_image: str | None,
        gpu_policy: Path | None,
        workarounds: Path | None,
        simulate_gpus: int | None,
    ) -> None:
        """Run the persistent host physical GPU resource authority."""
        from .host.authority import Authority
        from .host.authority import reservation_helper as external
        from .host.gpu_policy import GpuPolicyError, load_gpu_policy
        from .host.server import HostServer
        from .host.workaround_policy import WorkaroundPolicyError

        if bool(reservation_helper) == exclusive_host:
            raise click.UsageError("Select exactly one allocation authority")
        try:
            settings = load_gpu_policy(gpu_policy)
            authority = Authority(
                state_dir,
                gpu_policy=settings,
                provider=FakeGPUProvider(simulate_gpus)
                if simulate_gpus is not None
                else None,
                reservation=external(reservation_helper)
                if reservation_helper
                else None,
                reservation_id=str(reservation_helper or "exclusive")
                if simulate_gpus is None
                else f"simulation-{simulate_gpus}",
                helper_image=helper_image,
                workarounds=workarounds,
            )
            HostServer(authority).serve()
        except (GpuPolicyError, WorkaroundPolicyError) as exc:
            raise click.ClickException(f"Invalid host policy field {exc}") from None
        except (OSError, ValueError, RuntimeError):
            raise click.ClickException(
                "Cannot verify host store, reservation authority, or service ownership"
            ) from None

    @gpu.command("discover")
    @click.option(
        "--simulate-gpus",
        type=click.IntRange(0),
        default=None,
        help="Simulate N deterministic GPUs instead of querying nvidia-smi.",
    )
    @click.option("--json", "as_json", is_flag=True, help="Output JSON.")
    def gpu_discover(simulate_gpus: int | None, as_json: bool) -> None:
        """Discover physical GPUs visible on this host."""
        provider = (
            FakeGPUProvider(simulate_gpus)
            if simulate_gpus is not None
            else NvidiaSmiProvider()
        )
        try:
            rows = provider.discover_gpus()
        except (OSError, TelemetryError) as exc:
            raise click.ClickException(str(exc)) from None
        payload = [{"index": idx, "uuid": uuid} for idx, uuid in rows]
        if as_json:
            _emit_json({"gpus": payload})
            return
        for row in payload:
            click.echo(f"GPU {row['index']}: {row['uuid']}")

    @gpu.command("select")
    @click.option(
        "--worker-gpu",
        "worker_gpus",
        multiple=True,
        help="Worker-eligible GPU index or canonical UUID.",
    )
    @click.option(
        "--reserved-gpu",
        "reserved_gpus",
        multiple=True,
        help="Reserved-role GPU index or canonical UUID.",
    )
    @click.option(
        "--exclude-gpu",
        "excluded_gpus",
        multiple=True,
        help="Excluded GPU index or canonical UUID.",
    )
    @click.option(
        "--reserved-role",
        default=RESERVED_ROLE,
        show_default=True,
        help="Configured high-priority reserved role identifier.",
    )
    @click.option(
        "--simulate-gpus",
        type=click.IntRange(0),
        default=None,
        help="Resolve numeric indices against N simulated GPUs.",
    )
    def gpu_select(
        worker_gpus: tuple[str, ...],
        reserved_gpus: tuple[str, ...],
        excluded_gpus: tuple[str, ...],
        reserved_role: str,
        simulate_gpus: int | None,
    ) -> None:
        """Resolve operator GPU selectors and role pins into canonical UUIDs."""
        if not worker_gpus and not reserved_gpus:
            raise click.UsageError(
                "Specify at least one --worker-gpu or --reserved-gpu"
            )
        pools = ActorPools(
            workers=list(worker_gpus),
            reserved=list(reserved_gpus),
        )
        provider = FakeGPUProvider(simulate_gpus) if simulate_gpus is not None else None
        try:
            selection = resolve_gpus(
                pools,
                list(excluded_gpus),
                {},
                provider=provider,
                reserved_role=reserved_role,
            )
        except GpuSelectionError as exc:
            raise click.ClickException(str(exc)) from None
        _emit_json(
            {
                "devices": list(selection.devices),
                "exclusions": list(selection.exclusions),
                "pins": {
                    u: {"role": p.role, "owner": p.owner}
                    for u, p in selection.pins.items()
                },
                "order": selection.order.model_dump() if selection.order else None,
                "indices": selection.indices,
            }
        )

    @gpu.command("schedule")
    @click.option("--run-id", required=True, help="Logical run identifier.")
    @click.option(
        "--member",
        "members",
        multiple=True,
        required=True,
        help="Authorized participant identifier (repeat per member).",
    )
    @click.option(
        "--device",
        "devices",
        multiple=True,
        required=True,
        help="Canonical GPU UUID included in the pool.",
    )
    @click.option("--exclude", "excluded", multiple=True, help="Excluded GPU UUID.")
    @click.option(
        "--reserved-role",
        default=RESERVED_ROLE,
        show_default=True,
        help="Configured high-priority reserved role identifier.",
    )
    @click.option(
        "--no-reserved",
        is_flag=True,
        help="Disable high-priority reserved scheduling slots.",
    )
    def gpu_schedule(
        run_id: str,
        members: tuple[str, ...],
        devices: tuple[str, ...],
        excluded: tuple[str, ...],
        reserved_role: str,
        no_reserved: bool,
    ) -> None:
        """Preview deterministic GPU placement and scheduling offsets."""
        try:
            report = resolve_schedule(
                run_id,
                list(members),
                list(devices),
                list(excluded),
                {},
                {},
                reserved_enabled=not no_reserved,
                reserved_role=reserved_role,
            )
        except ValueError as exc:
            raise click.ClickException(str(exc)) from None
        _emit_json(report)

    @gpu.group("pool")
    def pool() -> None:
        """Manage physical GPU membership independently of registered runs."""

    @pool.command("status")
    @_host_socket_options
    def pool_status(socket: Path) -> None:
        """Inspect UUIDs, generations, bindings, claims, holds, and eligibility."""
        _pool_request(socket, "status")

    @pool.command("add")
    @_host_socket_options
    @click.option("--request-id", required=True, help="Stable ID for exact replay.")
    @click.option(
        "--input",
        "source",
        type=click.File("r"),
        required=True,
        help="JSON object with a nonempty uuids list of full GPU UUIDs.",
    )
    def pool_add(socket: Path, request_id: str, source: TextIO) -> None:
        """Take ownership of an exact UUID set without waiting for physical idle."""
        _pool_request(socket, "add", source, request_id)

    @pool.command("release")
    @_host_socket_options
    @click.option("--request-id", required=True, help="Stable ID for exact replay.")
    @click.option(
        "--input",
        "source",
        type=click.File("r"),
        required=True,
        help="JSON object with member_generations mapping UUIDs to generations.",
    )
    @click.option(
        "--force",
        is_flag=True,
        help="Skip only physical idle checks; ownership and cleanup remain verified.",
    )
    def pool_release(
        socket: Path, request_id: str, source: TextIO, force: bool
    ) -> None:
        """Relinquish unbound physical members after verifying cleanup and idle."""
        if (
            force
            and click.get_current_context().get_parameter_source("force")
            != click.core.ParameterSource.COMMANDLINE
        ):
            raise click.UsageError("Pass --force explicitly.")
        _pool_request(socket, "release", source, request_id, force)

    return gpu


def build_host_watchdog_group() -> click.Group:
    """Build the ``watchdog`` Click command group for ``heming-host-mgr``."""

    @click.group("watchdog")
    def watchdog() -> None:
        """Audit or repair physical GPU devices and configure watchdog supervision."""

    @watchdog.command("serve")
    @_watchdog_socket_option
    @click.option(
        "--config",
        type=click.Path(path_type=Path),
        default=None,
        help="Primary watchdog policy YAML.",
    )
    @click.option(
        "--mgr-admin-socket",
        type=click.Path(path_type=Path),
        default=None,
        help="Per-run heming-run-mgr admin Unix socket (HTTP/1.1-over-UDS mode).",
    )
    @click.option("--run-id", default=None, help="Per-run identifier.")
    @click.option("--state-dir", type=click.Path(path_type=Path), default=None)
    @click.option("--run-manifest", type=click.Path(path_type=Path), default=None)
    @click.option("--host-name", default=None)
    @click.option("--docker-socket", type=click.Path(path_type=Path), default=None)
    @click.option("--helper-image", default=None)
    @click.option("--database", type=click.Path(path_type=Path), default=None)
    @click.option("--executor-uid", "executor_uids", type=int, multiple=True)
    @click.option("--participant-uid", "participant_uids", type=int, multiple=True)
    @click.option("--socket-gid", type=int, default=None)
    @click.argument("overrides", nargs=-1)
    def wd_serve(
        socket: Path,
        config: Path | None,
        mgr_admin_socket: Path | None,
        run_id: str | None,
        state_dir: Path | None,
        run_manifest: Path | None,
        host_name: str | None,
        docker_socket: Path | None,
        helper_image: str | None,
        database: Path | None,
        executor_uids: tuple[int, ...],
        participant_uids: tuple[int, ...],
        socket_gid: int | None,
        overrides: tuple[str, ...],
    ) -> None:
        """Run the host CUDA watchdog service."""
        from .watchdog.ledger import WatchdogError
        from .watchdog.policy import PolicyError, compose_policy

        for uid in (*executor_uids, *participant_uids):
            _validate_uid(uid)
        if socket_gid is not None:
            _validate_uid(socket_gid)
        try:
            if mgr_admin_socket is not None:
                from .watchdog.http_service import serve_http

                composed = (
                    compose_policy(config, overrides) if config is not None else None
                )
                serve_http(
                    socket_path=socket,
                    mgr_admin_socket=mgr_admin_socket,
                    run_id=run_id,
                    state_dir=state_dir,
                    database=database,
                    composed=composed,
                    host_name=host_name,
                    docker_socket=docker_socket,
                    helper_image=helper_image,
                    run_manifest=run_manifest,
                )
                return
            if config is None:
                raise click.ClickException(
                    "serve requires --mgr-admin-socket (HTTP/UDS mode) or --config"
                )
            from .watchdog.service import serve

            composed = compose_policy(config, overrides)
            serve(
                socket_path=socket,
                database=database or _DEFAULT_WATCHDOG_DB,
                composed=composed,
                executor_uids=set(executor_uids),
                participant_uids=set(participant_uids),
                socket_gid=socket_gid,
            )
        except (PolicyError, ValueError, WatchdogError) as exc:
            raise click.ClickException(str(exc)) from None

    @watchdog.group("config")
    def wd_config() -> None:
        """Inspect and activate watchdog policies."""

    @wd_config.command("render")
    @click.option("--config", type=click.Path(path_type=Path), required=True)
    @click.argument("overrides", nargs=-1)
    def wd_config_render(config: Path, overrides: tuple[str, ...]) -> None:
        """Compose and validate a watchdog policy without contacting a daemon."""
        from .watchdog.policy import PolicyError, compose_policy

        try:
            policy = compose_policy(config, overrides)
        except PolicyError as exc:
            raise click.ClickException(str(exc)) from None
        _emit_json(policy.settings)

    @wd_config.command("active")
    @_watchdog_socket_option
    def wd_config_active(socket: Path) -> None:
        """Read the active policy revision from the watchdog daemon."""
        _emit_json(_watchdog_request(socket, "config_active"))

    @wd_config.command("diff")
    @_watchdog_socket_option
    @click.option("--config", type=click.Path(path_type=Path), required=True)
    @click.argument("overrides", nargs=-1)
    def wd_config_diff(socket: Path, config: Path, overrides: tuple[str, ...]) -> None:
        """Compare a candidate policy with the active revision."""
        from .watchdog.policy import PolicyError, compose_policy

        try:
            policy = compose_policy(config, overrides)
        except PolicyError as exc:
            raise click.ClickException(str(exc)) from None
        _emit_json(
            _watchdog_request(
                socket,
                "config_diff",
                {
                    "settings": policy.settings,
                    "source": policy.source,
                    "overrides": list(policy.overrides),
                },
            )
        )

    @wd_config.command("apply")
    @_watchdog_socket_option
    @click.option("--config", type=click.Path(path_type=Path), required=True)
    @click.option("--expected-revision", default=None)
    @click.argument("overrides", nargs=-1)
    def wd_config_apply(
        socket: Path,
        config: Path,
        expected_revision: str | None,
        overrides: tuple[str, ...],
    ) -> None:
        """Activate a composed watchdog policy."""
        from .watchdog.policy import PolicyError, compose_policy

        try:
            policy = compose_policy(config, overrides)
        except PolicyError as exc:
            raise click.ClickException(str(exc)) from None
        params: dict[str, object] = {
            "settings": policy.settings,
            "source": policy.source,
            "overrides": list(policy.overrides),
        }
        if expected_revision is not None:
            params["expected_revision"] = expected_revision
        _emit_json(_watchdog_request(socket, "config_apply", params))

    @watchdog.command("hello")
    @_watchdog_socket_option
    def wd_hello(socket: Path) -> None:
        """Check the local watchdog protocol version."""
        _emit_json(_watchdog_request(socket, "hello"))

    @watchdog.command("run")
    @click.option("--job-id", required=True)
    @click.option("--generation", default="1", show_default=True)
    @click.option("--policy", default="command", show_default=True)
    @_watchdog_socket_option
    @click.argument("argv", nargs=-1, type=click.UNPROCESSED)
    def wd_run(
        job_id: str,
        generation: str,
        policy: str,
        socket: Path,
        argv: tuple[str, ...],
    ) -> None:
        """Run a supervised local command through the watchdog."""
        cmd = list(argv[1:] if argv[:1] == ("--",) else argv)
        if not cmd:
            raise click.UsageError("run requires a command after --")
        params: dict[str, object] = {"job_id": job_id, "generation": generation}
        receipt = _watchdog_request(
            socket,
            "run",
            {
                **params,
                "policy": policy,
                "argv": cmd,
                "cwd": os.getcwd(),
                "env": dict(os.environ),
            },
            fds=(0, 1, 2),
        )
        while receipt.get("verdict") is None or receipt.get("cleanup") == "pending":
            try:
                time.sleep(0.05)
                receipt = _watchdog_request(socket, "receipt", params)
            except KeyboardInterrupt:
                receipt = _watchdog_request(socket, "cancel", params)
        verdict = receipt.get("verdict")
        if verdict in {"success", "failure"}:
            code = receipt.get("exit_code")
            if type(code) is int:
                raise SystemExit(128 - code if code < 0 else code)
        if verdict == "time_limit_exceeded":
            raise SystemExit(124)
        if verdict == "cancelled":
            raise SystemExit(130)
        raise SystemExit(125)

    @watchdog.command("status")
    @click.option("--job-id", required=True)
    @click.option("--generation", default="1", show_default=True)
    @_watchdog_socket_option
    def wd_status(job_id: str, generation: str, socket: Path) -> None:
        """Show a registered watchdog job generation."""
        _emit_json(
            _watchdog_request(
                socket, "status", {"job_id": job_id, "generation": generation}
            )
        )

    @watchdog.command("receipt")
    @click.option("--job-id", required=True)
    @click.option("--generation", default="1", show_default=True)
    @_watchdog_socket_option
    def wd_receipt(job_id: str, generation: str, socket: Path) -> None:
        """Read a watchdog job receipt."""
        _emit_json(
            _watchdog_request(
                socket, "receipt", {"job_id": job_id, "generation": generation}
            )
        )

    @watchdog.command("cancel")
    @click.option("--job-id", required=True)
    @click.option("--generation", default="1", show_default=True)
    @_watchdog_socket_option
    def wd_cancel(job_id: str, generation: str, socket: Path) -> None:
        """Cancel a registered watchdog job."""
        _emit_json(
            _watchdog_request(
                socket, "cancel", {"job_id": job_id, "generation": generation}
            )
        )

    @watchdog.command("amend")
    @click.option("--job-id", required=True)
    @click.option("--generation", default="1", show_default=True)
    @click.option("--budget-s", type=float, required=True)
    @click.option("--reason", required=True)
    @click.option("--operation-id", default=None)
    @_watchdog_socket_option
    def wd_amend(
        job_id: str,
        generation: str,
        budget_s: float,
        reason: str,
        operation_id: str | None,
        socket: Path,
    ) -> None:
        """Amend an eligible exploratory watchdog job budget."""
        _validate_budget(budget_s)
        _emit_json(
            _watchdog_request(
                socket,
                "amend",
                {
                    "job_id": job_id,
                    "generation": generation,
                    "budget_s": budget_s,
                    "reason": reason,
                    "operation_id": operation_id or uuid4().hex,
                },
            )
        )

    @watchdog.group("maintenance")
    def wd_maintenance() -> None:
        """Inspect and reconcile GPU maintenance incidents."""

    @wd_maintenance.command("inspect")
    @_watchdog_socket_option
    @click.option("--gpu-uuid", default=None)
    def wd_maint_inspect(socket: Path, gpu_uuid: str | None) -> None:
        """Inspect active or historic GPU maintenance incidents."""
        params: dict[str, object] = {"gpu_uuid": gpu_uuid} if gpu_uuid else {}
        _emit_json(_watchdog_request(socket, "maintenance.inspect", params))

    @wd_maintenance.command("reconcile")
    @_watchdog_socket_option
    @click.option("--gpu-uuid", required=True)
    @click.option("--incident-id", required=True)
    def wd_maint_reconcile(socket: Path, gpu_uuid: str, incident_id: str) -> None:
        """Reconcile a GPU maintenance incident."""
        _emit_json(
            _watchdog_request(
                socket,
                "maintenance.reconcile",
                {"gpu_uuid": gpu_uuid, "incident_id": incident_id},
            )
        )

    @watchdog.group("resources")
    def wd_resources() -> None:
        """Inspect run resource dispositions."""

    @wd_resources.command("audit")
    @_watchdog_socket_option
    @click.option("--run-id", "--campaign", "run_id", required=True)
    def wd_res_audit(socket: Path, run_id: str) -> None:
        """Audit resource dispositions for one run."""
        _emit_json(_watchdog_request(socket, "resources.audit", {"campaign": run_id}))

    @watchdog.group("workarounds")
    def wd_workarounds() -> None:
        """Configure registered fleet workarounds via the private host admin socket."""

    @wd_workarounds.command("active")
    @_host_socket_options
    def wa_active(socket: Path) -> None:
        """Show current workaround settings, revision, and registered handlers."""
        _workaround_rpc(socket, "active")

    @wd_workarounds.command("preview")
    @_host_socket_options
    @click.argument("file", type=click.Path(path_type=Path, dir_okay=False))
    def wa_preview(socket: Path, file: Path) -> None:
        """Validate workaround YAML settings and preview changes without applying."""
        _workaround_rpc(socket, "preview", file)

    @wd_workarounds.command("apply")
    @_host_socket_options
    @click.argument("file", type=click.Path(path_type=Path, dir_okay=False))
    @click.option(
        "--expected-revision",
        required=True,
        help="The active_revision returned by preview.",
    )
    def wa_apply(socket: Path, file: Path, expected_revision: str) -> None:
        """Apply previewed workaround YAML against its current predecessor."""
        _workaround_rpc(socket, "apply", file, expected_revision=expected_revision)

    @wd_workarounds.command("inspect")
    @_host_socket_options
    @click.option("--uuid", default=None, help="Full physical GPU UUID.")
    @click.option("--handler", default=None, help="Registered workaround name.")
    @click.option("--incident-id", default=None, help="Exact incident identity.")
    def wa_inspect(
        socket: Path,
        uuid: str | None,
        handler: str | None,
        incident_id: str | None,
    ) -> None:
        """Read workaround incident history, decisions, and retry timing."""
        _workaround_rpc(
            socket, "inspect", uuid=uuid, handler=handler, incident_id=incident_id
        )

    return watchdog


def register_host_cli(group: click.Group) -> None:
    """Attach the ``gpu`` and ``watchdog`` groups onto a ``heming-host-mgr`` root."""
    group.add_command(build_host_gpu_group())
    group.add_command(build_host_watchdog_group())


def _parse_pin_args(raw: Sequence[str]) -> dict[str, PinSpec]:
    pins: dict[str, PinSpec] = {}
    for entry in raw:
        gpu_ref, sep, spec = entry.partition("=")
        if not sep or not gpu_ref.strip():
            raise click.BadParameter(f"Expected GPU=ROLE[:OWNER], got {entry!r}")
        role_part, _, owner_part = spec.partition(":")
        pins[gpu_ref.strip()] = PinSpec(
            role=role_part.strip() or None,
            owner=owner_part.strip() or None,
        )
    return pins
