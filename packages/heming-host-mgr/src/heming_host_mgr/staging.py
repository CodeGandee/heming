"""Stage immutable support release inputs and separately deployed worker wheels."""

from __future__ import annotations

import fcntl
import os
import re
import shutil
import socket
import ssl
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

from heming.campaign import ManifestError, RunManifest
from heming.mgr.admin_auth import admin_token, read_token_file, verifier
from heming.mgr.config import StateStoreConfig
from heming.plugins import EP_CLI_SUPPORT, EP_PROVIDERS
from heming.support import revision_for
from heming.support_installation import (
    ENV_PREFIX,
    SERVICES,
    allocate,
    claim_installation,
)

from .deployment import (
    Deployment,
    _campaign_digest,
    _manager_config,
    manager_input_digest,
    manager_inputs,
    save,
)
from .python_projects import (
    project_mounts,
    project_summary,
    receipt_path,
    snapshot,
)
from .stage_plan import campaign
from .support_access import SERVICE_UID, WORKER_UID, stage_workers
from .support_inputs import (
    Blocked,
    Object,
    Selection,
    checked_path,
    digest,
    document,
    require,
    resolve,
)
from .support_release import copy_release, reject_checkout, verify_release
from .websearch_state import (
    WebsearchBinding,
    inspect_state,
    state_directory,
    verify_state,
)


def _copy(source: Path, target: Path, mode: int = 0o600) -> None:
    require(not target.exists() and not target.is_symlink(), "foreign input target")
    expected = digest(source)
    shutil.copyfile(source, target)
    target.chmod(mode)
    require(digest(target) == expected, "staged input changed")


def _worker_files(selection: Selection) -> Object:
    """Verify the supplied host projects before creating a registration."""
    bindings = selection.python_bindings
    if not bindings:
        return {}
    for project in bindings.projects.values():
        require(reject_checkout(project.root), "worker Pixi checkout exposure")
    return snapshot(bindings, initial=True)


def _check_storage_paths(
    selection: Selection, manifest: RunManifest, logs: Path, evidence: Object
) -> None:
    """Reject shared inputs and projected mounts before staging any file."""
    support = manifest.run_dir / "support"
    sources = [
        logs / "support",
        *selection.credentials.values(),
        *selection.sources.values(),
        *(Path(a.worker_dir) for a in selection.request.agents),
        *(a.config_path for a in manifest.agents.values()),
    ]
    if selection.settings.get("mail_root"):
        sources.append(checked_path(selection.settings["mail_root"]))
    if selection.seed:
        sources.append(selection.seed)
    if selection.python_bindings:
        protected = {
            *sources,
            manifest.run_dir,
            support,
            *(
                checked_path(item["installation"])
                for item in selection.settings["installations"].values()
            ),
            manifest.mgr_config_path,
        }
        for key in ("host_admin_socket", "container_receipt"):
            if selection.runtime.get(key):
                protected.add(checked_path(selection.runtime[key]))
        protected.update(
            receipt_path(p.root) for p in selection.python_bindings.projects.values()
        )
        for path, _ in project_mounts(selection.python_bindings, evidence):
            require(
                all(
                    not path.is_relative_to(other) and not other.is_relative_to(path)
                    for other in protected
                ),
                "private or worker path overlaps Pixi project",
            )
            sources.append(path)
    _, startup_file = manager_inputs(manifest.mgr_config_path)
    if startup_file:
        require(
            all(
                not startup_file.is_relative_to(source)
                for source in [*sources, support]
            ),
            "private websearch input overlaps staged inputs or mounts",
        )
    try:
        manifest.check_manager_isolation(sources)
        dsn_file = manifest.manager_config().state_store.dsn_file
        require(
            dsn_file is None or not dsn_file.is_relative_to(support),
            "private database configuration overlaps support",
        )
    except ManifestError:
        raise Blocked(
            "private manager state overlaps staged inputs or mounts"
        ) from None


def _allocation_owner(selection: Selection, run: Path) -> Object:
    return {
        "run_dir": str(run),
        "registration": selection.request.registration_id,
        "revision": selection.request.revision,
        "release": selection.settings["release_sha256"],
    }


def _verify_installation(selection: Selection, shared: Path, run: Path) -> None:
    """Check the immutable release and the original storage identities."""
    verify_release(selection.settings, shared)
    if checked_path(shared / "config/allocation.json").is_file():
        allocate(checked_path(shared / "support.env"), verify_only=True)
    else:
        marker = checked_path(shared / ".allocating.json")
        require(
            marker.is_file()
            and marker.stat().st_uid == os.geteuid()
            and not marker.stat().st_mode & 0o077
            and document(marker) == _allocation_owner(selection, run),
            "incomplete shared installation",
        )


def _support_extensions(selection: Selection, *, cli: bool) -> list[Object]:
    """Project only the provider kinds consumed by this private executor."""
    kinds = {
        selection.request.services[key].kind for key in selection.settings["_services"]
    }
    refs = selection.runtime.get("task_runtime", {}).get("extensions", [])
    return [
        ref
        for ref in refs
        if not ref.get("members")
        and (
            (ref["group"] == EP_PROVIDERS and ref["name"] in kinds)
            or (cli and ref["group"] == EP_CLI_SUPPORT)
        )
    ]


def _shared(
    selection: Selection, base: Path, env: dict[str, str], run: Path, generation: int
) -> list[Path]:
    """Seal one installation and create only this run's private registration."""
    claim_installation(base, env)
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(
        base.stat().st_uid == os.geteuid() and base.stat().st_mode & 0o077 == 0,
        "installation ownership",
    )
    descriptor = os.open(base, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        shared = base / "support"
        env_file = shared / "support.env"
        rendered = "".join(f"{k}={v}\n" for k, v in env.items())
        if shared.exists():
            require(
                shared.resolve() == shared
                and env_file.read_text(encoding="utf-8") == rendered,
                "shared installation differs",
            )
            _verify_installation(selection, shared, run)
        else:
            interim = base / (".new-" + uuid4().hex)
            interim.mkdir(mode=0o700)
            for name in ("config", "wheels", "registrations"):
                (interim / name).mkdir(mode=0o700)
            enabled = {
                name
                for name in SERVICES
                if env[f"{ENV_PREFIX}ENABLE_{name.upper()}"] == "1"
            }
            save(
                interim / "config/installation.json",
                {
                    "schema_version": 1,
                    "installation_id": env[f"{ENV_PREFIX}INSTALLATION_ID"],
                    "services": {
                        name: {"mode": "provision"} for name in sorted(enabled)
                    },
                },
            )
            copy_release(selection.settings, interim, "observer" in enabled)
            (interim / "support.env").write_text(rendered, encoding="utf-8")
            (interim / "support.env").chmod(0o600)
            save(interim / ".allocating.json", _allocation_owner(selection, run))
            interim.rename(shared)
        allocate(env_file)
        (shared / ".allocating.json").unlink(missing_ok=True)
        reg = shared / "registrations" / selection.request.registration_id
        metadata = {
            "schema_version": 1,
            "registration_id": reg.name,
            "services": selection.settings["_services"],
            "extensions": _support_extensions(selection, cli=True),
            "generation": generation,
            "run_dir": str(run),
            "fleet_id": selection.request.fleet_id,
            "run_id": selection.request.run_id,
            "installation_id": env[f"{ENV_PREFIX}INSTALLATION_ID"],
            "revision": selection.request.revision,
            "credentials": {k: digest(p) for k, p in selection.credentials.items()},
        }
        checked_path(reg)
        if reg.exists():
            require(
                document(reg / "registration.json") == metadata
                and document(reg / "config/support-request.json") == selection.raw
                and all(
                    digest(reg / "secrets" / k) == v
                    for k, v in metadata["credentials"].items()
                )
                and (
                    not selection.seed
                    or digest(reg / "config/seed.bundle") == digest(selection.seed)
                ),
                "foreign existing registration",
            )
        else:
            pending = reg.parent / (".new-" + uuid4().hex)
            pending.mkdir(mode=0o700)
            for name in ("config", "exports", "secrets", "env-mgr"):
                (pending / name).mkdir(mode=0o700)
            save(pending / "config/support-request.json", selection.raw)
            for key, path in selection.credentials.items():
                _copy(path, pending / "secrets" / key)
            if selection.seed:
                _copy(selection.seed, pending / "config/seed.bundle")
            save(pending / "registration.json", metadata)
            pending.rename(reg)
        files = [shared / "compose.yaml", env_file, reg / "registration.json"]
        for folder in (
            shared / "config",
            shared / "source",
            shared / "wheels",
            reg / "config",
            reg / "secrets",
        ):
            files.extend(p for p in folder.rglob("*") if p.is_file())
        return files
    finally:
        os.close(descriptor)


def _trust_files(selection: Selection, run: Path, inputs: list[Path]) -> bool:
    """Materialize only public trust anchors, separately from credential inputs."""
    services = selection.request.services
    selected = {
        s.trust_ref
        for s in services.values()
        if s.trust_ref and s.trust_ref != "cccc-ca.pem"
    }
    if not selected:
        return False
    require("worker-ca.pem" not in selected, "reserved trust name")
    public = run / "run-service/config/trust"
    checked_path(public).mkdir(parents=True, mode=0o755, exist_ok=True)
    public.chmod(0o755)
    bundle = []
    for ref in sorted(selected):
        source = selection.credentials[ref]
        raw = source.read_bytes()
        ssh = any(
            s.trust_ref == ref and s.endpoint.startswith("ssh:")
            for s in services.values()
        )
        if ssh:
            require(
                all(
                    len(x.split()) >= 3
                    and x.split()[1].startswith((b"ssh-", b"ecdsa-"))
                    for x in raw.splitlines()
                ),
                "known hosts",
            )
        else:
            certs = re.findall(
                rb"-----BEGIN CERTIFICATE-----[a-zA-Z0-9+/=\s]+-----END CERTIFICATE-----",
                raw,
            )
            require(
                bool(certs)
                and b"".join(b"".join(certs).split()) == b"".join(raw.split()),
                "invalid trust file",
            )
            ssl.create_default_context(cafile=str(source))
        if any(k != "postgres" and s.trust_ref == ref for k, s in services.items()):
            _copy(source, public / ref, 0o444)
            inputs.append(public / ref)
        if not ssh and any(
            k in {"cccc", "observer", "stalwart"} and s.trust_ref == ref
            for k, s in services.items()
        ):
            bundle.append(raw)
    if bundle:
        target = public / "worker-ca.pem"
        with target.open("xb") as stream:
            stream.write(b"\n".join(bundle))
        target.chmod(0o444)
        inputs.append(target)
    return bool(bundle)


def _partitions(
    selection: Selection, run: Path, logs: Path
) -> list[tuple[Selection, Object]]:
    """Validate all selected roots before writing to any of them."""
    by_installation: dict[str, list[str]] = {}
    for name, service in selection.request.services.items():
        owner = service.installation_id or ""
        by_installation.setdefault(owner, []).append(name)
    if not by_installation:
        by_installation[""] = []
    groups: list[tuple[Selection, Object]] = []
    roots: list[Path] = []
    for owner, names in sorted(by_installation.items()):
        config: Object = {"_services": sorted(names)}
        configured: Object = {}
        if owner:
            configured = selection.settings["installations"][owner]
            config.update(configured)
            require(
                config.get("installation_id", owner) == owner
                and config.get("installation"),
                "installation reference",
            )
            config["installation_id"] = owner
            config["_local_services"] = sorted(names)
        require(
            all(not k.startswith("_") for k in configured),
            "reserved installation fields",
        )
        providers = [selection.request.services[n] for n in names]
        secrets = {Path(p.credential_ref).name for p in providers if p.credential_ref}
        secrets.update(
            Path(p.gateway_admin_ref).name for p in providers if p.gateway_admin_ref
        )
        secrets.update(
            p.trust_ref
            for p in providers
            if p.trust_ref and p.trust_ref != "cccc-ca.pem"
        )
        for refs in selection.request.extensions.get("task_providers", {}).values():
            secrets.update(ref["ref"] for ref in refs.values() if ref["route"] in names)
        subset = replace(
            selection,
            settings=config,
            credentials={k: selection.credentials[k] for k in secrets},
            seed=selection.seed if {"forgejo", "git"}.intersection(names) else None,
        )
        env = subset.environment(run, logs) if owner else {}
        if owner:
            base = subset.installation(run)
            require(
                all(
                    not base.is_relative_to(other) and not other.is_relative_to(base)
                    for other in [
                        *roots,
                        run,
                        *(Path(a.worker_dir) for a in selection.request.agents),
                    ]
                ),
                "overlapping provider installation",
            )
            roots.append(base)
        else:
            base = run / "support" / "provider"
        groups.append(
            (
                subset,
                {
                    "installation": str(base),
                    "environment": env,
                    "executor_services": sorted(names),
                },
            )
        )
    return groups


def _remote(selection: Selection, base: Path, run: Path, generation: int) -> list[Path]:
    """Keep URL-only journals and protected inputs in the host run directory."""
    base.mkdir(mode=0o700)
    for name in ("config", "exports", "secrets", "env-mgr"):
        (base / name).mkdir(mode=0o700)
    save(base / "config/support-request.json", selection.raw)
    for name, path in selection.credentials.items():
        _copy(path, base / "secrets" / name)
    if selection.seed:
        _copy(selection.seed, base / "config/seed.bundle")
    request = selection.request
    save(
        base / "registration.json",
        {
            "schema_version": 1,
            "registration_id": request.registration_id,
            "installation_id": None,
            "revision": request.revision,
            "run_id": request.run_id,
            "fleet_id": request.fleet_id,
            "run_dir": str(run),
            "generation": generation,
            "services": selection.settings["_services"],
            "extensions": _support_extensions(selection, cli=False),
            "credentials": {
                k: digest(base / "secrets" / k) for k in selection.credentials
            },
        },
    )
    return [p for p in base.rglob("*") if p.is_file()]


def _publish(
    selection: Selection,
    run: Path,
    logs: Path,
    staging_key: str,
    websearch: WebsearchBinding | None,
) -> Deployment:
    """Materialize a fresh allocation without starting any provider."""
    root = checked_path(run) / "support"
    require(
        not root.is_symlink()
        and (
            not root.exists()
            or (
                selection.fleet is not None
                and list(root.iterdir()) == [root / "private"]
            )
        ),
        "foreign or existing support allocation",
    )
    manifest = campaign(selection, run, publish=True) if selection.fleet else None
    request = selection.request
    if request.agents or selection.host_services:
        require(manifest, "missing campaign manifest")
    manager_backend = None
    if selection.settings.get("require_websearch"):
        require(
            request.agents and "manager" in selection.host_services,
            "websearch qualification requires managed workers",
        )
    if manifest:
        require(
            manifest.run_id == request.run_id
            and manifest.run_dir == run
            and not manifest.support,
            "foreign or initialized run manifest",
        )
        require(
            set(manifest.agents) == {a.agent_id for a in request.agents},
            "manifest roster",
        )
        require(
            selection.host_services.keys() <= {s.name for s in manifest.services},
            "host service set",
        )
        if "manager" in selection.host_services:
            manager = _manager_config(manifest)
            require(
                manager.websearch.enabled
                or not selection.settings.get("require_websearch"),
                "websearch qualification requires enabled policy",
            )
            manager_backend = manager.state_store.backend
    if request.agents:
        require(
            "manager" in selection.host_services, "missing resource manager declaration"
        )
        from .support_guidance import stage_instructions
    parts = _partitions(selection, run, logs)
    env = selection.environment(run, logs)
    installation = run
    generation = selection.settings.get("generation", 1)
    require(type(generation) is int and generation > 0, "registration generation")
    host_admin = selection.runtime.get("host_admin_socket")
    container_receipt = checked_path(
        selection.runtime.get("container_receipt", run / "container.json")
    )
    if host_admin:
        socket_path = checked_path(host_admin)
        require(
            socket_path.name == "admin.sock"
            and socket_path != container_receipt
            and all(
                not path.is_relative_to(worker.worker_dir)
                for path in (socket_path, container_receipt)
                for worker in request.agents
            ),
            "private host controls",
        )
    model_relays = selection.runtime.get("model_relay_refs", [])
    require(
        isinstance(model_relays, list)
        and all(isinstance(ref, str) and ref.strip() for ref in model_relays)
        and len(set(model_relays)) == len(model_relays),
        "invalid model relay credential references",
    )
    evidence = _worker_files(selection)
    if manifest and "manager" in selection.host_services:
        _check_storage_paths(selection, manifest, logs, evidence)
    if manifest and manifest.manager_config().websearch.enabled:
        checked_path(run / "run-service").mkdir(mode=0o700, exist_ok=True)
        data = state_directory(run, selection.runtime)
        if websearch is None:
            websearch = inspect_state(data, create=True)
            require(websearch, "missing websearch data")
        else:
            verify_state(data, websearch)
    uid = selection.runtime.get("worker_uid", WORKER_UID)
    gid = selection.runtime.get("worker_gid", WORKER_UID)
    require(
        type(uid) is int
        and 0 < uid < 0xFFFFFFFF
        and uid not in (os.geteuid(), SERVICE_UID)
        and type(gid) is int
        and 0 < gid < 0xFFFFFFFF,
        "worker account",
    )
    root.mkdir(mode=0o700, parents=True, exist_ok=manifest is not None)
    for name in ("config", "receipts"):
        (root / name).mkdir(mode=0o700)
    save(root / "config/support-request.json", selection.raw)
    save(root / "config/target.json", selection.runtime)
    inputs: list[Path] = [
        root / "config/support-request.json",
        root / "config/target.json",
    ]
    for name, value in selection.generated.items():
        path = root / "config" / (name + ".json")
        save(path, value)
        inputs.append(path)
    if manifest:
        inputs.extend(spec.config_path for spec in manifest.agents.values())
        inputs.append(manifest.mgr_config_path)
    bindings = selection.python_bindings
    if bindings:
        for key, project in bindings.projects.items():
            inputs.append(receipt_path(project.root))
            inputs.extend(
                project.root / "wheels" / name for name in evidence[key]["wheels"]
            )
        for agent in request.agents:
            path = Path(agent.worker_dir)
            require(reject_checkout(path), "worker repository exposure")
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if parts:
        for part, info in parts:
            base = Path(info["installation"])
            if info["environment"]:
                inputs.extend(_shared(part, base, info["environment"], run, generation))
            else:
                inputs.extend(_remote(part, base, run, generation))
        primary = parts[0][1]
        env = primary["environment"]
        installation = Path(primary["installation"])
        (root / "env-mgr").mkdir(mode=0o700)
    instructions = stage_instructions(selection, root) if request.agents else None
    record = {
        "schema_version": 3,
        "plan_version": "v2",
        "staging_key": staging_key,
        "schedule": selection.schedule,
        "hostname": socket.gethostname(),
        "host": selection.runtime["host"],
        "run_dir": str(run),
        "logs": str(logs),
        "revision": request.revision,
        "environment": env,
        **({"executors": [item for _, item in parts]} if parts else {}),
        "registration_id": request.registration_id,
        "generation": generation,
        "host_admin_socket": host_admin,
        "container_receipt": str(container_receipt),
        "worker_accounts": selection.runtime["worker_accounts"],
        "task_extensions": selection.runtime.get("task_runtime", {}).get(
            "extensions", []
        ),
        "worker_uid": uid,
        "worker_gid": gid,
        "service_uid": SERVICE_UID,
        "service_gid": SERVICE_UID,
        "installation": str(installation),
        "manifest": manifest is not None,
        "worker_trust": _trust_files(selection, run, inputs),
        "campaign_sha256": _campaign_digest(manifest) if manifest else None,
        "host_services": selection.host_services,
        "manager_backend": manager_backend,
        **({"websearch_binding": websearch.model_dump()} if websearch else {}),
        "python_bindings": bindings.model_dump(mode="json") if bindings else None,
        "python_evidence": evidence,
        "instructions": instructions,
        "preparation": {
            "version": 1,
            "members": [a.agent_id for a in request.agents],
            "model_relay_refs": model_relays,
            "pending": ["providers", "workspaces", "native profiles"]
            if request.agents
            else ["providers"],
        },
        "target": str(root / "config/target.json"),
        "offline_root": selection.settings.get("mail_root")
        if request.offline_namespace
        else None,
        "files": {
            str(path): (
                manager_input_digest(path)
                if manifest and path == manifest.mgr_config_path
                else digest(path)
            )
            for path in inputs
        },
        "authoring_files": {
            str(path): digest(path) for path in selection.sources.values()
        },
    }
    dep = Deployment(run, record, request, manifest)
    save(root / "deployment.json", record)
    dep.publish("staged", {"pending": ["service bindings"]})
    return dep


def _outputs(run: Path) -> list[Path]:
    return [
        checked_path(run / name)
        for name in (
            "support",
            "agent-configs",
            "run-manifest.json",
            "heming-run-mgr-serve.yaml",
            "run-service/config/trust",
        )
    ]


def _key(selection: Selection, logs: Path) -> str:
    from .support_guidance import instruction_sources

    return revision_for(
        {
            "logs": str(logs),
            "revision_id": selection.request.revision,
            "source_pins": {k: digest(p) for k, p in selection.sources.items()},
            "generated": selection.generated,
            "schedule": selection.schedule,
            "instructions": instruction_sources(selection) if selection.fleet else None,
        }
    )


def _preview(
    selection: Selection, run: Path, logs: Path
) -> tuple[Object, WebsearchBinding | None]:
    from .support_guidance import instruction_sources

    req = selection.request
    fleet = selection.fleet
    placements = []
    for part, entry in _partitions(selection, run, logs):
        if entry["environment"]:
            shared = checked_path(Path(entry["installation"]) / "support")
            if not shared.exists():
                verify_release(part.settings)
            else:
                _verify_installation(part, shared, run)
                rendered = "".join(
                    f"{k}={v}\n" for k, v in entry["environment"].items()
                )
                require(
                    checked_path(shared / "support.env").read_text(encoding="utf-8")
                    == rendered,
                    "shared installation differs",
                )
                reg = checked_path(shared / "registrations" / req.registration_id)
                if reg.exists():
                    info = document(checked_path(reg / "registration.json"))
                    require(
                        info["revision"] == req.revision
                        and info["run_dir"] == str(run)
                        and info["generation"] == selection.settings["generation"]
                        and info["services"] == entry["executor_services"],
                        "foreign existing registration",
                    )
        placements.append(
            {
                "installation": part.settings.get("installation_id"),
                "services": entry["executor_services"],
            }
        )
    members = []
    python_evidence: Object = {}
    assignment = None
    state = None
    observed = None
    if fleet:
        manifest = campaign(selection, run, publish=False)
        cfg = fleet.docs["config"]
        state = cfg["state_store"]["backend"]
        instructions = instruction_sources(selection)
        assignment = instructions["assignment_revision"]
        published = checked_path(run / "support/published.json").exists()

        public_paths = (run / "instantiation", run / "inputs")
        fleet_files = {
            "fleet_spec",
            "resources.yaml",
            "launch.yaml",
            "run-service/config.yaml",
            "run-service/teams.yaml",
            "run-service/agents.yaml",
        }
        private = [
            checked_path(run / "guidance"),
            *selection.credentials.values(),
            *(
                source
                for name, source in selection.sources.items()
                if name not in fleet_files
            ),
            logs / "support",
            *(
                checked_path(place[k])
                for place in selection.settings["installations"].values()
                for k in ("release", "installation")
            ),
        ]
        if host_admin := selection.runtime.get("host_admin_socket"):
            private.append(checked_path(host_admin))
        if selection.runtime.get("admin_token_file") is not None:
            token_source = checked_path(selection.runtime["admin_token_file"])
            service_roots = [
                run / "run-service",
                run / "support",
                manifest.socks_root,
                *(
                    checked_path(provider.socket_dir)
                    for provider in req.services.values()
                    if provider.socket_dir
                ),
            ]
            require(
                all(not token_source.is_relative_to(root) for root in service_roots),
                "administrator credential overlaps a service mount",
            )
            try:
                supplied = read_token_file(token_source)
                if (
                    run / "support/private/admin.token"
                ).exists() and supplied != admin_token(run):
                    raise ValueError
            except (OSError, ValueError):
                raise Blocked("unsafe or conflicting admin_token_file") from None
            require(
                all(
                    not token_source.is_relative_to(item)
                    and not item.is_relative_to(token_source)
                    for item in private
                )
                and str(token_source) != selection.runtime.get("websearch_startup"),
                "administrator credential overlaps another service input",
            )
            private.append(token_source)
        if startup := selection.runtime.get("websearch_startup"):
            path = checked_path(startup)
            require(
                path.is_file()
                and path.stat().st_uid == os.geteuid()
                and not path.stat().st_mode & 0o077
                and path.stat().st_nlink == 1,
                "unsafe websearch_startup",
            )
            private.append(path)
        placement = StateStoreConfig()
        if state == "postgresql":
            dsn = checked_path(
                selection.settings["credentials"][cfg["state_store"]["credential_ref"]]
            )
            placement = StateStoreConfig("postgresql", dsn)
        secrets = [*private, *([placement.dsn_file] if placement.dsn_file else [])]
        require(
            all(
                not path.is_relative_to(folder) and not folder.is_relative_to(path)
                for folder in public_paths
                for path in secrets
            ),
            "private input under fleet materials",
        )
        bindings = selection.python_bindings
        assert bindings
        python_evidence = _worker_files(selection)
        if published:
            record = checked_path(run / "support/deployment.json")
            require(
                digest(record)
                == document(run / "support/published.json")["deployment_sha256"],
                "incomplete deployment",
            )
            original = document(record)["python_evidence"]
            require(
                original.keys() == python_evidence.keys()
                and all(
                    original[key]["receipt_sha256"] == row["receipt_sha256"]
                    for key, row in python_evidence.items()
                ),
                "changed input, worker project receipt",
            )
        mounts = [path for path, _ in project_mounts(bindings, python_evidence)]
        for worker in req.agents:
            home = checked_path(worker.worker_dir)
            require(reject_checkout(home), "worker repository exposure")
            mounts.append(home)
            aid = worker.agent_id
            a = fleet.docs["agents"][aid]
            material = instructions["workers"][aid]
            guide = checked_path(home / "AGENTS.md")
            if published or guide.exists():
                require(
                    guide.is_file() and digest(guide) == material["guide"],
                    "worker guide drift, restore the original or restage a fresh run",
                )
            members.append(
                {
                    "agent_id": aid,
                    "guide_sha256": material["guide"],
                    "initial_guidance_sha256": material["initial_guidance"],
                    **{
                        key: a[key]
                        for key in (
                            "team",
                            "role",
                            "class",
                            "execution",
                            "houmao_profile",
                        )
                    },
                    "persona_name": worker.persona_name,
                    "persona_summary": worker.persona_summary,
                    "skills": list(worker.skills),
                    "communication_norms": list(worker.communication_norms),
                    "python": bindings.selection(aid).model_dump(mode="json"),
                    "model": fleet.docs["resources"]["execution_profiles"][
                        a["execution"]
                    ]["model"],
                    "branch": worker.branch,
                    "git_account": worker.git_account,
                    "chat_group": worker.chat_group,
                    "mail": worker.mail,
                    "observer": worker.observer,
                    "peers": req.peers_for(worker),
                }
            )
        require(
            all(
                not p.is_relative_to(q) and not q.is_relative_to(p)
                for p in [run, *secrets]
                for q in mounts
            ),
            "private input overlaps worker mount",
        )
        if cfg.get("websearch", {}).get("enabled"):
            data = state_directory(run, selection.runtime)
            forbidden = [
                *mounts,
                *secrets,
                manifest.socks_root,
                *(
                    checked_path(p.socket_dir)
                    for p in req.services.values()
                    if p.socket_dir
                ),
            ]
            if mail := selection.settings.get("mail_root"):
                forbidden.append(checked_path(mail))
            require(
                all(
                    not data.is_relative_to(p) and not p.is_relative_to(data)
                    for p in forbidden
                ),
                "websearch data overlaps staged input or mount",
            )
            observed = inspect_state(data)
            stage_file = run / "support/deployment.json"
            if stage_file.exists() or (run / "support/published.json").exists():
                require(
                    observed
                    and observed.model_dump()
                    == document(checked_path(stage_file)).get("websearch_binding"),
                    "changed websearch binding",
                )
            elif "websearch_state_dir" not in selection.runtime:
                require(
                    observed is None or (run / ".stage-pending.json").exists(),
                    "unexpected previous websearch data",
                )
        manifest.check_manager_isolation([*mounts, *private], planned_store=placement)
    return {
        "fleet_id": req.fleet_id,
        "run_id": req.run_id,
        "registration_id": req.registration_id,
        "resource_revision": req.revision,
        **(
            {
                "plan_version": selection.runtime["plan_version"],
                "roles": [
                    "agent",
                    *[s["role"] for s in selection.runtime["task_runtime"]["services"]],
                ],
                "task_revision": selection.runtime["task_revision"],
                "resource_roles": sorted(selection.runtime["resource_bindings"]),
            }
            if fleet
            else {}
        ),
        "worker_accounts": selection.runtime["worker_accounts"],
        "task_extensions": selection.runtime.get("task_runtime", {}).get(
            "extensions", []
        ),
        "assignment_revision": assignment,
        "launch_order": fleet.docs["launch"]["launch_order"] if fleet else [],
        "members": members,
        "python_projects": project_summary(python_evidence),
        "state_store": state,
        "placements": placements,
        "services": {
            k: {
                "owner": s.owner,
                "provisioning": s.provisioning,
                "installation": s.installation_id,
            }
            for k, s in req.services.items()
        },
        "schedule": selection.schedule,
        "pending": ["provider verification"]
        + (["worker access", "model routes", "native profiles"] if fleet else []),
    }, observed


def _check_grants(dep: Deployment, selection: Selection) -> None:
    for part in dep.partitions():
        metadata = document(checked_path(part.registration / "registration.json"))
        for ref, pin in metadata["credentials"].items():
            require(
                ref in selection.credentials
                and digest(selection.credentials[ref]) == pin,
                "selected provider credential changed",
            )


def _commit(selection: Selection, run: Path, logs: Path, *, dry_run: bool) -> Object:
    key = _key(selection, logs)
    outputs = _outputs(run)
    stamp = checked_path(run / "support/published.json")
    pending = checked_path(run / ".stage-pending.json")
    expected = {
        "staging_key": key,
        "run_dir": str(run),
        "registration_id": selection.request.registration_id,
    }
    checked_path(run / "run-manifest.lock")
    progress = checked_path(run / ".stage-workers.json")
    if not stamp.exists():
        for name in (
            "manager-state",
            "operator-notices.json",
            "resource-events.jsonl",
            "run-service/registration.json",
            "run-service/plan.json",
            "container.json",
        ):
            require(not checked_path(run / name).exists(), "occupied run state")
    if stamp.exists():
        require(
            document(stamp)["staging_key"] == key,
            "conflicting staged inputs, restage a fresh run and registration",
        )
    elif pending.exists():
        require(
            pending.stat().st_uid == os.geteuid()
            and not pending.stat().st_mode & 0o077
            and document(pending) == expected,
            "conflicting pending stage",
        )
        manager_config = run / "heming-run-mgr-serve.yaml"
        if selection.fleet and (
            manager_config.exists() or (run / "support/private").exists()
        ):
            try:
                original = admin_token(run)
                if manager_config.exists():
                    raw, _ = manager_inputs(manager_config)
                    require(
                        raw.get("admin_token_sha256") == verifier(original),
                        "changed administrator credential",
                    )
            except (OSError, ValueError):
                raise Blocked("invalid staged administrator credential") from None
    else:
        require(
            not any(p.exists() for p in [*outputs, progress]),
            "foreign or obsolete deployment, use a fresh run",
        )
    plan, websearch = _preview(selection, run, logs)
    require(_key(selection, logs) == key, "inputs changed during staging")
    if dry_run:
        return plan
    from .role_plan import check_provider_grants

    check_provider_grants(selection)
    if stamp.exists():
        dep = Deployment.load(run)
        _check_grants(dep, selection)
        require(
            dep.record["staging_key"] == key
            and dep.request.revision == selection.request.revision,
            "changed deployment",
        )
        return plan
    if progress.exists():
        require(
            progress.stat().st_uid == os.geteuid()
            and not progress.stat().st_mode & 0o077,
            "worker staging owner",
        )
        pin = document(progress)
        require(pin["staging_key"] == key, "changed worker inputs")
        dep = Deployment._read_pinned(run, pin)
        _check_grants(dep, selection)
        stage_workers(dep)
        progress.rename(stamp)
        pending.unlink()
        return plan
    if pending.exists():
        prior = run / (".stage-interrupted-" + uuid4().hex)
        prior.mkdir(mode=0o700)
        for path in outputs:
            if (
                selection.fleet
                and path == run / "support"
                and (path / "private").exists()
            ):
                archived = prior / "support"
                archived.mkdir(mode=0o700)
                for child in path.iterdir():
                    if child.name != "private":
                        child.rename(archived / child.name)
            elif path.exists():
                path.rename(prior / path.name)
    else:
        temporary = run / (".stage-" + uuid4().hex)
        save(temporary, expected)
        temporary.rename(pending)
    dep = _publish(selection, run, logs, key, websearch)
    require(_key(selection, logs) == key, "changed staging inputs")
    temporary = dep.root / ".published"
    save(
        temporary,
        {"staging_key": key, "deployment_sha256": digest(dep.root / "deployment.json")},
    )
    temporary.rename(progress)
    dep = Deployment._read_pinned(run, document(progress))
    _check_grants(dep, selection)
    stage_workers(dep)
    progress.rename(stamp)
    pending.unlink()
    return plan


def stage(selection: Selection, run: Path, logs: Path) -> Deployment:
    """Publish a verified selection and return its sealed deployment.

    Parameters
    ----------
    selection : Selection
        Target-host selection.
    run, logs : Path
        Absolute run and log directories.

    Returns
    -------
    Deployment
        Sealed host deployment instance.
    """
    with _locked(run):
        _commit(selection, run, checked_path(logs), dry_run=False)
        return Deployment.load(run)


@contextmanager
def _locked(run: Path) -> Iterator[None]:
    fd = os.open(checked_path(run), os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def deploy(run: Path, host_config: Path, *, dry_run: bool) -> Object:
    """Resolve or publish one installed, target-bound Heming deployment.

    Parameters
    ----------
    run, host_config : Path
        Bound run root and private host settings.
    dry_run : bool
        Return the plan without writing records. Validate any supplied admin credential.

    Returns
    -------
    dict of str to Any
        Operator-safe summary of the effective choices and deferred checks.
    """
    with _locked(run):
        selection = resolve(run, host_config)
        plan = _commit(selection, run, run / "logs", dry_run=dry_run)
        return {"status": "preview" if dry_run else "staged", **plan}
