"""Command-line interface for ``heming-host-mgr run`` per-run orchestration and preflight."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from importlib.metadata import version
from pathlib import Path
from typing import Any, Literal, cast

from heming.campaign.canary import (
    CanaryError,
    CanarySpec,
    run_canary_preflight,
)
from heming.campaign.manifest import (
    ExternalEndpoints,
    ManifestError,
    ModelTransportConfig,
    ModelTransportMode,
    PinSpec,
    RunConfig,
    build_run_manifest,
    load_run_manifest,
)
from heming.campaign.release_gate import (
    ReleaseGateError,
    effective_check_registry,
    validate_release_assessment_dir,
)
from heming.campaign.supervisor import (
    CampaignSupervisor,
    SupervisorError,
)
from heming.mgr.admin_auth import provision_admin
from heming.mgr.config import ConfigError, StateStoreConfig, load_config_file
from heming.plugins import get_registry


def _package_version() -> str:
    return version("heming-host-mgr")


def _emit_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _manager_store(args: argparse.Namespace) -> StateStoreConfig:
    """Use the prepared selection for the canary unless starting from scratch."""
    path: Path | None = args.manager_state_config
    chosen: StateStoreConfig | None = None
    if path is not None:
        try:
            info = path.stat()
            if (
                path.resolve() != path.absolute()
                or not path.is_file()
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
            ):
                raise ConfigError("Invalid file")
            raw = load_config_file(path)
            if raw.keys() != {"state_store"}:
                raise ConfigError("Missing state_store")
            chosen = StateStoreConfig.from_mapping(raw["state_store"])
        except (OSError, RuntimeError, ValueError):
            raise ManifestError(
                "Check --manager-state-config and its private state_store settings"
            ) from None
    if args.command == "canary":
        run = args.run_dir.resolve()
        if (run / "run-manifest.json").exists():
            manifest = load_run_manifest(run)
            if (manifest.run_id, manifest.run_dir) != (args.run_id, run):
                raise ManifestError("Canary production run does not match")
            prepared = manifest.manager_config().state_store
            if chosen is not None and chosen != prepared:
                raise ManifestError("Canary manager storage selection does not match")
            return prepared
        if (run / "heming-run-mgr-serve.yaml").exists() or (
            run / "manager-state"
        ).exists():
            raise ManifestError("Missing production manifest for existing manager")
    return chosen or StateStoreConfig()


def _parse_int_pairs(
    options: Sequence[str], *, flag: str, min_val: int | None = None
) -> dict[str, int]:
    result: dict[str, int] = {}
    for item in options:
        name, sep, raw = item.partition("=")
        if not sep or not name.strip() or name in result:
            raise ManifestError(f"{flag} requires distinct NAME=INT entries")
        try:
            value = int(raw)
        except ValueError:
            raise ManifestError(
                f"{flag} value for {name!r} must be an integer"
            ) from None
        if min_val is not None and value < min_val:
            raise ManifestError(f"{flag} value for {name!r} must be >= {min_val}")
        result[name.strip()] = value
    return result


def _parse_pins(options: Sequence[str]) -> dict[str, PinSpec]:
    pins: dict[str, PinSpec] = {}
    for item in options:
        resource_id, sep, spec = item.partition("=")
        if not sep or not resource_id.strip() or resource_id in pins:
            raise ManifestError("--pin requires distinct RESOURCE=ROLE[:OWNER] entries")
        role_raw, colon, owner_raw = spec.partition(":")
        role = role_raw.strip() or None
        owner = owner_raw.strip() if colon and owner_raw.strip() else None
        if role is None and owner is None:
            raise ManifestError(f"--pin for {resource_id!r} requires a role or owner")
        pins[resource_id.strip()] = PinSpec(role=role, owner=owner)
    return pins


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="heming-host-mgr run",
        description="Per-run campaign manifest, UDS service supervisor, release gate, and canary CLI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {_package_version()}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    init_cmd = sub.add_parser(
        "init-manifest",
        help="generate <run-dir>/run-manifest.json and per-agent heming-run-mgr.yaml configs",
    )
    init_cmd.add_argument("--run-id", required=True)
    init_cmd.add_argument("--run-dir", type=Path, required=True)
    init_cmd.add_argument("--model-url", required=True)
    init_cmd.add_argument("--model", required=True)
    init_cmd.add_argument(
        "--transport-mode",
        choices=("direct_ip", "cloud_api", "ssh_tunnel"),
        default="direct_ip",
    )
    init_cmd.add_argument("--ssh-persistent", action="store_true", default=False)
    init_cmd.add_argument("--systemd-socket-accept", action="store_true", default=False)
    init_cmd.add_argument(
        "--slot",
        action="append",
        default=[],
        metavar="NAME=CAPACITY",
        help="Declare a countable concurrency slot (repeatable).",
    )
    init_cmd.add_argument(
        "--role-priority",
        action="append",
        default=[],
        metavar="ROLE=PRIORITY",
        help="Declare or override a lease role priority (repeatable).",
    )
    init_cmd.add_argument(
        "--pin",
        action="append",
        default=[],
        metavar="RESOURCE=ROLE[:OWNER]",
        help="Pin a resource to a role and optional owner (repeatable).",
    )
    init_cmd.add_argument(
        "--resource-backend",
        default=None,
        help="Optional installed ResourceBackendPlugin name.",
    )
    init_cmd.add_argument(
        "--resource-config-json",
        default=None,
        help="Optional JSON object forwarded to the resource backend plugin.",
    )
    init_cmd.add_argument("--agent-id", action="append", default=[])
    init_cmd.add_argument("--socks-dir", type=Path, default=None)
    init_cmd.add_argument("--git-url", default=None)
    init_cmd.add_argument("--mail-jmap-url", default=None)
    init_cmd.add_argument("--chat-url", default=None)
    init_cmd.add_argument("--database-host", default=None)
    init_cmd.add_argument(
        "--admin-token-file",
        type=Path,
        help="Protected run administrator credential input.",
    )

    for name, help_text in (
        ("start", "launch per-run HTTP/UDS services and wait for /v1/health"),
        ("health", "poll GET /v1/health across all per-run services"),
        ("status", "fetch manager status and service health"),
        ("pause", "pause new lease admission on the run manager"),
        ("resume", "resume active lease admission on the run manager"),
        ("audit", "collect manager audit snapshot and run registered audit hooks"),
    ):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("--run-dir", type=Path, required=True)
        if name == "start":
            cmd.add_argument("--timeout-s", type=float, default=20.0)

    drain_cmd = sub.add_parser(
        "drain",
        help="enter DRAINING state and wait for active leases and slots to finish",
    )
    drain_cmd.add_argument("--run-dir", type=Path, required=True)
    drain_cmd.add_argument("--timeout-s", type=float, default=60.0)
    drain_cmd.add_argument("--no-wait", action="store_true", default=False)

    stop_cmd = sub.add_parser(
        "stop",
        help="stop all supervised per-run services and remove temporary sockets",
    )
    stop_cmd.add_argument("--run-dir", type=Path, required=True)
    stop_cmd.add_argument("--grace-s", type=float, default=10.0)

    gate_cmd = sub.add_parser(
        "release-gate",
        help="validate release.json and checklist.json using stable CHECK_REGISTRY IDs",
    )
    gate_cmd.add_argument(
        "--plan", type=Path, help="Protected v2 role plan for the managed run."
    )
    gate_cmd.add_argument("--assessment", type=Path, required=True)
    gate_cmd.add_argument("--run-id", required=True)
    gate_cmd.add_argument("--container-id", required=True)
    gate_cmd.add_argument("--container-started-at", required=True)
    gate_cmd.add_argument("--roster", required=True, help="comma-separated agent IDs")
    gate_cmd.add_argument("--guides-dir", type=Path, default=None)

    sub.add_parser(
        "registry",
        help="print the effective stable release-gate CHECK_REGISTRY as JSON",
    )

    canary_cmd = sub.add_parser(
        "canary",
        help="run the isolated 1-worker throwaway canary preflight",
    )
    canary_cmd.add_argument("--run-id", required=True)
    canary_cmd.add_argument(
        "--fleet",
        type=Path,
        help="Optional private fleet plan specification for registered qualification.",
    )
    canary_cmd.add_argument("--attempt-id", help="Qualification attempt identifier.")
    canary_cmd.add_argument("--revision", help="Support request digest.")
    canary_cmd.add_argument("--run-dir", type=Path, required=True)
    canary_cmd.add_argument("--task-id", default="canary-task")
    canary_cmd.add_argument("--model-url", required=True)
    canary_cmd.add_argument("--model", required=True)
    canary_cmd.add_argument(
        "--model-key-file", type=Path, help="Host-only HTTPS model bearer file."
    )
    canary_cmd.add_argument(
        "--run-model-burst",
        action="store_true",
        default=False,
        help="Run a concurrent HTTP burst against the model endpoint.",
    )
    canary_cmd.add_argument(
        "--tmp-parent", type=Path, help="Parent directory for isolated canary state."
    )
    canary_cmd.add_argument(
        "--transport-mode",
        choices=("direct_ip", "cloud_api", "ssh_tunnel"),
        default="direct_ip",
    )
    canary_cmd.add_argument("--ssh-persistent", action="store_true", default=False)
    canary_cmd.add_argument("--burst-concurrency", type=int, default=8)
    canary_cmd.add_argument("--keep-artifacts", action="store_true", default=False)

    for command in (canary_cmd, init_cmd):
        command.add_argument(
            "--manager-state-config",
            type=Path,
            help="Private host YAML with state_store mapping. Canary inherits the prepared selection.",
        )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Execute the ``heming-host-mgr run`` CLI and return a process exit code.

    Parameters
    ----------
    argv : Sequence of str or None, optional
        Command-line arguments (defaults to ``sys.argv[1:]``).

    Returns
    -------
    int
        Zero on success, non-zero on validation or runtime failure.
    """
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "registry":
            registry_map = effective_check_registry(get_registry())
            _emit_json({"checks": [spec.to_dict() for spec in registry_map.values()]})
            return 0

        if args.command == "init-manifest":
            transport_mode = cast(ModelTransportMode, args.transport_mode)
            slots = _parse_int_pairs(args.slot, flag="--slot", min_val=0)
            role_priorities = _parse_int_pairs(
                args.role_priority, flag="--role-priority"
            )
            pins = _parse_pins(args.pin)
            resource_config: dict[str, Any] = {}
            if args.resource_config_json is not None:
                parsed = json.loads(args.resource_config_json)
                if not isinstance(parsed, dict):
                    raise ManifestError("--resource-config-json must be a JSON object")
                resource_config = parsed
            cfg = RunConfig(
                run_id=args.run_id,
                run_dir=args.run_dir,
                state_store=_manager_store(args),
                socks_root=args.socks_dir,
                slots=slots,
                role_priorities=role_priorities,
                pins=pins,
                resource_backend=args.resource_backend,
                resource_config=resource_config,
                agent_on_contention="ignore",
                agent_ids=tuple(args.agent_id),
                endpoints=ExternalEndpoints(
                    model_transport=ModelTransportConfig(
                        mode=transport_mode,
                        endpoint_url=args.model_url,
                        model=args.model,
                        ssh_persistent=True if args.ssh_persistent else None,
                        systemd_socket_accept=bool(args.systemd_socket_accept),
                    ),
                    git_url=args.git_url,
                    mail_jmap_url=args.mail_jmap_url,
                    chat_url=args.chat_url,
                    database_host=args.database_host,
                ),
            )
            if args.admin_token_file is not None:
                provision_admin(args.run_dir, source=args.admin_token_file)
            manifest = build_run_manifest(cfg, write_files=True)
            _emit_json(manifest.to_dict())
            return 0

        if (
            args.command
            in {
                "start",
                "health",
                "status",
                "audit",
                "pause",
                "resume",
                "drain",
                "stop",
            }
            and (args.run_dir / "support/deployment.json").is_file()
        ):
            from .runtime_plan import control

            try:
                outcome = control(
                    args.run_dir.absolute(),
                    args.command,
                    timeout=getattr(args, "timeout_s", 10.0),
                    wait=not getattr(args, "no_wait", False),
                )
            except (
                ValueError,
                OSError,
                RuntimeError,
                TypeError,
                KeyError,
                subprocess.SubprocessError,
            ):
                raise SupervisorError(
                    "Check the registered container, controller, and generation"
                ) from None
            _emit_json(outcome)
            return 0

        if args.command == "start":
            sup = CampaignSupervisor(args.run_dir, startup_timeout_s=args.timeout_s)
            _emit_json(sup.start(timeout_s=args.timeout_s))
            return 0

        if args.command == "health":
            _emit_json(CampaignSupervisor(args.run_dir).health())
            return 0

        if args.command == "status":
            _emit_json(CampaignSupervisor(args.run_dir).status())
            return 0

        if args.command == "pause":
            _emit_json(CampaignSupervisor(args.run_dir).pause())
            return 0

        if args.command == "resume":
            _emit_json(CampaignSupervisor(args.run_dir).resume())
            return 0

        if args.command == "drain":
            _emit_json(
                CampaignSupervisor(args.run_dir).drain(
                    timeout_s=args.timeout_s,
                    wait_for_idle=not args.no_wait,
                )
            )
            return 0

        if args.command == "audit":
            _emit_json(CampaignSupervisor(args.run_dir).audit())
            return 0

        if args.command == "stop":
            _emit_json(CampaignSupervisor(args.run_dir).stop(grace_s=args.grace_s))
            return 0

        if args.command == "release-gate":
            roster = [item.strip() for item in args.roster.split(",") if item.strip()]
            from heming.plugins.selection import selected

            from .containers import Registration, parse_contract

            registry = selected({})
            if args.plan:
                reg = parse_contract(
                    Registration, json.loads(args.plan.read_bytes())["config"]
                )
                if reg.run_id != args.run_id:
                    raise ValueError("foreign release gate plan")
                registry = selected(reg.task_runtime.model_dump(mode="json"))
            report = validate_release_assessment_dir(
                args.assessment,
                expected_run_id=args.run_id,
                expected_container_id=args.container_id,
                expected_container_started_at=args.container_started_at,
                expected_roster=roster,
                guides_dir=args.guides_dir,
                registry=registry,
            )
            _emit_json(report.to_dict())
            return 0 if report.passed else 1

        if args.command == "canary":
            t_mode = cast(
                Literal["direct_ip", "cloud_api", "ssh_tunnel"], args.transport_mode
            )
            prod_cfg = RunConfig(
                run_id=args.run_id,
                run_dir=args.run_dir,
                state_store=_manager_store(args),
                endpoints=ExternalEndpoints(
                    model_transport=ModelTransportConfig(
                        mode=t_mode,
                        endpoint_url=args.model_url,
                        model=args.model,
                        ssh_persistent=True if args.ssh_persistent else None,
                    )
                ),
            )
            canary_spec = CanarySpec(
                production_config=prod_cfg,
                task_id=args.task_id,
                run_model_burst=args.run_model_burst,
                model_key_file=args.model_key_file,
                tmp_parent=args.tmp_parent,
                burst_concurrency=args.burst_concurrency,
                keep_artifacts=args.keep_artifacts,
            )
            if args.fleet:
                from .canary import run_fleet_canary

                evidence = run_fleet_canary(
                    canary_spec, args.fleet, args.attempt_id, args.revision
                )
                _emit_json(evidence)
                return 0 if evidence["passed"] else 1
            canary_report = run_canary_preflight(canary_spec)
            _emit_json(
                {
                    **canary_report.to_dict(),
                    "run_id": args.run_id,
                    "attempt_id": args.attempt_id,
                    "revision": args.revision,
                }
            )
            return 0 if canary_report.passed else 1

    except (
        TypeError,
        ValueError,
        ConfigError,
        ManifestError,
        SupervisorError,
        ReleaseGateError,
        CanaryError,
        TimeoutError,
        OSError,
    ) as exc:
        print(f"heming-host-mgr run error: {exc}", file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
