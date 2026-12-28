"""Compile service records from a single effective Heming deployment."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote, urlsplit

from heming.campaign.manifest import (
    ExternalEndpoints,
    ModelTransportConfig,
    PinSpec,
    RunConfig,
    RunManifest,
    build_run_manifest,
)
from heming.fleet.deployment import FleetDeployment
from heming.mgr.admin_auth import provision_admin
from heming.mgr.config import StateStoreConfig, load_config_file
from heming.plugins import DEFAULT_ROLE_PRIORITIES, get_registry

from .endpoint_inputs import _lookup
from .host_target import HostTarget
from .support_inputs import (
    Object,
    Selection,
    checked_path,
    require,
)


def schedule_for(fleet: FleetDeployment, target: HostTarget) -> Object:
    """Derive generic resource-slot capacity, role priorities, and pins.

    Parameters
    ----------
    fleet : FleetDeployment
        Verified fleet deployment handoff.
    target : HostTarget
        Private host placement target.

    Returns
    -------
    dict of str to Any
        Canonical schedule metadata covering slots, priorities, pins, and
        optional resource backend plugin selection.
    """
    roster = set(fleet.docs["agents"])
    pins: dict[str, dict[str, str | None]] = {}
    for resource_id, pin in target.pins.items():
        require(
            pin.owner is None or pin.owner in roster,
            "unknown resource pin owner",
        )
        pins[resource_id] = {"role": pin.role, "owner": pin.owner}

    role_priorities = dict(DEFAULT_ROLE_PRIORITIES)

    backend_name = target.resource_backend
    if backend_name is not None:
        plugin = get_registry().get_resource_backend(backend_name)
        require(plugin is not None, f"unknown resource backend {backend_name}")
        assert plugin is not None
        role_priorities.update(plugin.role_priorities())
    role_priorities.update(target.role_priorities)

    slots = dict(target.slots)
    return {
        "slots": slots,
        "role_priorities": role_priorities,
        "pins": pins,
        "resource_backend": backend_name,
        "resource_config": dict(target.resource_config),
        "workers": sorted(roster),
    }


def campaign(selection: Selection, run: Path, *, publish: bool) -> RunManifest:
    """Resolve services, generating protected manager files only during publication.

    Parameters
    ----------
    selection : Selection
        Bound target selection.
    run : Path
        Effective run directory.
    publish : bool
        When ``True``, materialize ``run-manifest.json`` and per-agent configs.

    Returns
    -------
    RunManifest
        Constructed or materialized run manifest.
    """
    fleet = selection.fleet
    assert fleet
    runtime = selection.runtime
    cfg = fleet.docs["config"]
    resources = fleet.docs["resources"]
    state = cfg["state_store"]
    storage = StateStoreConfig()
    if state["backend"] == "postgresql":
        path = _lookup(selection.settings, state["credential_ref"])
        if publish:
            storage = StateStoreConfig("postgresql", path)
            require(
                unquote(urlsplit(storage.read_dsn()).path.lstrip("/"))
                == state["database"],
                "wrong manager database",
            )
    else:
        require(
            checked_path(state["path"]) == run / "run-service/state/run.sqlite",
            "invalid SQLite state path",
        )
    transports: dict[str, ModelTransportConfig] = {}
    for name, agent in fleet.docs["agents"].items():
        profile = resources["execution_profiles"][agent["execution"]]
        model = resources["models"][profile["model"]]
        provider = resources["model_providers"][model["provider"]]
        mode = runtime["model_transport"]
        transports[name] = ModelTransportConfig(
            mode=mode,
            endpoint_url=provider["base_url"],
            model=model["model_id"],
            ssh_persistent=True if mode == "ssh_tunnel" else None,
        )
    lead = fleet.docs["launch"]["launch_order"][0]
    services = selection.request.services
    git = cfg["git"].get("url")
    endpoints = ExternalEndpoints(
        model_transport=transports[lead],
        git_url=git if git and git.startswith(("http://", "https://")) else None,
        mail_jmap_url=cfg.get("email", {}).get("jmap_url"),
        chat_url=services["cccc"].endpoint if "cccc" in services else None,
    )
    schedule = selection.schedule
    config = RunConfig(
        run_id=selection.request.run_id,
        run_dir=run,
        state_store=storage,
        endpoints=endpoints,
        slots=dict(schedule.get("slots", {})),
        role_priorities=dict(schedule.get("role_priorities", {})),
        pins={k: PinSpec(**p) for k, p in schedule.get("pins", {}).items()},
        resource_backend=schedule.get("resource_backend"),
        resource_config=dict(schedule.get("resource_config", {})),
        agent_ids=tuple(sorted(transports)),
        socks_root=checked_path(runtime["socks_dir"])
        if runtime.get("socks_dir")
        else None,
        agent_on_contention="ignore",
    )
    search = dict(cfg.get("websearch", {"enabled": False}))
    if "websearch_state_dir" in runtime:
        require(search.get("enabled"), "websearch disabled")
    if startup := runtime.get("websearch_startup"):
        require(search.get("enabled"), "websearch disabled")
        search["startup_file"] = str(checked_path(startup))
    if publish and runtime.get("admin_token_file"):
        provision_admin(run, source=checked_path(runtime["admin_token_file"]))
    manifest = build_run_manifest(
        config,
        write_files=publish,
    )
    if publish:
        path = manifest.mgr_config_path
        payload = load_config_file(path)
        payload["websearch"] = search
        path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    return manifest
