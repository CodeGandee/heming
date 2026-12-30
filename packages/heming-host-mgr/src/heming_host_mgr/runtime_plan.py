"""Materialize private run settings separately from the worker mount inventory."""

from __future__ import annotations

import os
import time
from pathlib import Path

from heming.accounts import worker_uids
from heming.campaign.supervisor import uds_request, verify_manager_status
from heming.fleet.binding import native_revision, validate_bindings
from heming.mgr import __version__
from heming.mgr.admin_auth import admin_token
from heming.mgr.sockets import operator_acl
from heming.mgr.web_policy import PROVIDERS
from heming.mgr.web_proxy import PROXY_ENV
from heming.plugins.selection import selected
from heming.python_env import PythonBindings

from .containers import Registration, fingerprint, parse_contract
from .deployment import (
    WORKER_SOCKET,
    Deployment,
    attachment_generation,
    manager_inputs,
    save,
)
from .python_projects import validate_project_mounts
from .support_access import SERVICE_UID, WORKER_UID
from .support_inputs import (
    Object,
    checked_path,
    digest,
    document,
    require,
)
from .websearch_state import (
    WEBSEARCH_TARGET,
    WebsearchBinding,
    state_directory,
    verify_state,
)

WORKER = WORKER_UID
RUN_MANAGER = "/usr/local/bin/heming-run-mgr"


def _save(path: Path, data: Object, create: bool, *, public: bool = False) -> None:
    checked_path(path)
    if create and not path.exists():
        save(path, data)
        if public:
            path.chmod(0o644)
    require(
        document(path) == data
        and path.stat().st_uid == os.geteuid()
        and not path.stat().st_mode & (0o022 if public else 0o077),
        "changed run input",
    )


def _directory(path: Path, grants: dict[int, int], create: bool) -> None:
    checked_path(path)
    if create and not path.exists():
        path.mkdir(mode=0o700, parents=True)
        os.setxattr(path, "system.posix_acl_access", operator_acl(7, grants))
    require(
        path.is_dir()
        and path.stat().st_uid == os.geteuid()
        and os.getxattr(path, "system.posix_acl_access") == operator_acl(7, grants),
        "foreign bind directory",
    )


def prepare(
    dep: Deployment, runtime: Object, workers: Object, *, create: bool
) -> Object:
    """Pin one registration and write its private plan for an isolated run container.

    Parameters
    ----------
    dep : Deployment
        Staged host deployment.
    runtime : dict
        Verified operator runtime settings.
    workers : dict
        Exact worker-visible paths, image, network, and registry selection.
    create : bool
        Allow first publication. Inspection never creates launch inputs.

    Returns
    -------
    dict of str to Any
        Paths and digests of the generated service, registration, and plan files.
    """
    manifest = dep.manifest
    assert manifest
    projects: dict[str, str] = {}
    if dep.record.get("python_bindings"):
        bindings = PythonBindings.model_validate(dep.record["python_bindings"])
        require(bindings.fleet_id == dep.request.fleet_id, "foreign Pixi fleet")
        bindings.check_run(dep.request.run_id, workspace=None, deployment=dep.run)
        validate_project_mounts(
            bindings, dep.record["python_evidence"], workers["mounts"]
        )
        projects = {str(p.root): p.scope for p in bindings.projects.values()}
    root = dep.run / "run-service"
    config = root / "config"
    secret = config / "private"
    if create:
        checked_path(root).mkdir(mode=0o700, exist_ok=True)
        checked_path(config).mkdir(mode=0o755, exist_ok=True)
        config.chmod(0o755)
        checked_path(secret).mkdir(mode=0o700, exist_ok=True)
    require(
        (dep.record["worker_uid"], dep.record["worker_gid"], dep.record["service_uid"])
        == (WORKER, WORKER, SERVICE_UID),
        "image principal mismatch",
    )
    name = dep.request.registration_id
    generation = dep.record["generation"]
    raw, startup_file = manager_inputs(manifest.mgr_config_path)
    manager = manifest.manager_config()
    require(
        not raw.keys() & {"websearch_state_dir", "websearch_instance_id"},
        "unexpected websearch override",
    )
    data: Path | None = None
    binding: WebsearchBinding | None = None
    if manager.websearch.enabled:
        data = state_directory(dep.run, runtime)
        require("websearch_binding" in dep.record, "missing websearch binding")
        binding = verify_state(
            data, WebsearchBinding.model_validate(dep.record["websearch_binding"])
        )
        raw["websearch_state_dir"] = WEBSEARCH_TARGET
        raw["websearch_instance_id"] = binding.instance_id
    else:
        require("websearch_state_dir" not in runtime, "websearch disabled")
        startup_file = None
    require(
        not PROXY_ENV.intersection(workers["worker_environment"])
        and all(
            f"{p.upper()}_API_KEY" not in workers["worker_environment"]
            for p in PROVIDERS
        ),
        "private websearch inputs forbidden in worker environment",
    )
    require(not raw.get("host_binding"), "unexpected manager override")
    raw.update(
        socks_dir="/run/heming/socks",
        admin_socket_path="/run/heming/private/admin.sock",
        agent_socket_path=str(WORKER_SOCKET),
        host_binding={
            "registration": name,
            "generation": generation,
            "supervision_file": "/run/heming/supervision.json",
            "operator_uid": os.geteuid(),
            "control_root": str(dep.run),
            "worker_accounts": dep.record["worker_accounts"],
            "worker_gid": WORKER,
            "worker_uid": WORKER,
        },
    )
    require(runtime["plan_version"] == "v2", "unsupported role plan")
    raw["host_binding"].update(
        **(
            {
                "service_client": "/etc/heming/tasks/participant.json",
                "service_registration": runtime["participation"]["registration"],
                "service_participation": runtime["participation"]["id"],
            }
            if runtime.get("participation")
            else {}
        ),
        task_runtime=runtime["task_runtime"],
        task_revision=runtime["task_revision"],
        task_clients={
            s["role"]: f"/etc/heming/tasks/{s['role']}.json"
            for s in runtime["task_runtime"]["services"]
        },
    )
    if "agent" in runtime["resource_bindings"]:
        raw["host_binding"]["resource_attachment"] = {
            "role": "agent",
            "registration": name,
            "generation": generation,
            "socket": "/run/heming/resources/host.sock",
        }
        scope = runtime["resource_bindings"]["agent"]
        if scope.get("placement", {}).get("device_ids"):
            require(len(scope["limits"]) == 1, "ambiguous worker provider")
            raw["host_binding"]["resource_attachment"].update(
                placement=scope["placement"], purpose=scope["limits"][0]["purpose"]
            )
    if data is not None and binding is not None:
        raw["host_binding"]["websearch_directory"] = [binding.device, binding.inode]
    raw_dsn = manager.state_store.dsn_file
    if raw_dsn:
        target = secret / "manager.dsn"
        if create and not target.exists():
            with target.open("xb") as out:
                os.fchmod(out.fileno(), 0o600)
                out.write(raw_dsn.read_bytes())
        require(
            checked_path(target).read_bytes() == raw_dsn.read_bytes()
            and not target.stat().st_mode & 0o077,
            "private state reference drift",
        )
        raw["state_store"]["dsn_file"] = "/run/heming/manager.dsn"
    _save(secret / "manager.json", raw, create)
    state = root / "state"
    exchange = root / "exchange"
    agent = dep.manager_socket("agent").parent
    admin = dep.manager_socket("admin").parent
    for folder in (state, exchange, admin):
        _directory(folder, {SERVICE_UID: 7}, create)
    _directory(
        agent, {SERVICE_UID: 7, **dict.fromkeys(worker_uids(dep.record), 5)}, create
    )
    if create:
        os.setxattr(
            exchange,
            "system.posix_acl_default",
            operator_acl(7, {os.geteuid(): 7, SERVICE_UID: 7}),
        )
    services = {
        "manager": [
            RUN_MANAGER,
            "service",
            "serve",
            "--run-dir",
            "/run/heming/manager",
            "--config",
            "/run/heming/manager.json",
        ],
        "watchdog": [RUN_MANAGER, "service", "watchdog"],
    }
    env: dict[str, str] = {}
    features: list[str] = []
    if projects:
        features.append("agent")
        if "cccc" in dep.request.services:
            features.append("chat")
        if {"git", "forgejo"} & dep.request.services.keys():
            features.append("git")
    if manager.websearch.enabled:
        features.append("websearch")
    if manifest.resource_backend:
        features.append(manifest.resource_backend)
    mounts: dict[str, list[object]] = {
        m["target"]: [m["source"], m["read_only"]] for m in workers["mounts"]
    }
    require(len(mounts) == len(workers["mounts"]), "overlapping worker destinations")
    from .account_files import account_mounts

    mounts.update(account_mounts(dep, workers["image"], create=create))
    private: dict[str, tuple[Path, bool]] = {
        "/run/heming": (state, False),
        str(WORKER_SOCKET.parent): (agent, False),
        "/run/heming/private": (admin, False),
        "/run/heming/exchange": (exchange, False),
        "/opt/heming/config": (config, True),
    }
    if data is not None:
        private[WEBSEARCH_TARGET] = (data, False)
    for destination, (folder, read_only) in private.items():
        require(
            checked_path(folder).is_dir()
            and destination not in mounts
            and all(
                not folder.is_relative_to(m["source"])
                and not Path(m["source"]).is_relative_to(folder)
                for m in workers["mounts"]
            ),
            "unsafe service mount",
        )
        mounts[destination] = [str(folder), read_only]
    if startup_file:
        key_target = "/opt/heming/config/private/websearch.yaml"
        require(
            key_target not in mounts
            and all(
                not startup_file.is_relative_to(str(source))
                for source, _ in mounts.values()
            )
            and all(
                not Path(key_target).is_relative_to(m["target"])
                and not Path(m["target"]).is_relative_to(key_target)
                for m in workers["mounts"]
            ),
            "unsafe websearch input mount",
        )
        placeholder = checked_path(secret / "websearch.yaml")
        if create and not placeholder.exists():
            placeholder.touch(mode=0o600, exist_ok=False)
        info = placeholder.stat()
        require(
            placeholder.is_file()
            and info.st_size == 0
            and info.st_nlink == 1
            and info.st_uid == os.geteuid()
            and not info.st_mode & 0o077,
            "unexpected websearch mountpoint",
        )
        mounts[key_target] = [str(startup_file), True]
    routes = {
        "manager": "/run/heming/private/admin.sock",
        "watchdog": "/run/heming/watchdog.sock",
    }
    registered = {
        "version": 1,
        "registration": name,
        "provider_revision": dep.request.revision,
        "image": workers["image"],
        "backend": manager.state_store.backend,
        "worker_registry": workers["worker_environment"]["HOUMAO_GLOBAL_REGISTRY_DIR"],
        "agent_socket": str(dep.manager_socket("agent")),
        "admin_socket": str(dep.manager_socket("admin")),
        "attachment_file": str(config / "attachment.json"),
        "services": [
            {
                "role": role,
                "version": __version__,
                "generation": generation,
                "endpoint": routes[role],
                "argv": argv,
            }
            for role, argv in services.items()
        ],
    }
    _save(root / "services.json", registered, create)
    chat_workers = workers.get("chat_workers")
    _save(
        config / "init.json",
        {
            "version": 1,
            "registration": name,
            "generation": generation,
            "services": services,
            "service_environment": env,
            "websearch_startup": startup_file is not None,
            "websearch_proxy_handoff": manager.websearch.enabled,
            "worker_environment": workers["worker_environment"],
            "worker_accounts": dep.record["worker_accounts"],
            **(
                {
                    "chat_workers": chat_workers,
                    "chat_endpoint": dep.request.services["cccc"].endpoint,
                }
                if chat_workers
                else {}
            ),
            **(
                {"chat_relay": workers["chat_relay"]}
                if workers.get("chat_relay")
                else {}
            ),
        },
        create,
        public=True,
    )
    _save(
        config / "policy.json",
        runtime.get(
            "worker_policy", {"version": 1, "action": "terminate", "grace_s": 2}
        ),
        create,
        public=True,
    )
    native = None
    if projects:
        prepared = checked_path(runtime["instantiation"])
        verified = validate_bindings(prepared)
        require(
            verified["config"]["task_revision"] == runtime["task_revision"],
            "changed public task binding",
        )
        native = native_revision(prepared)
    _save(
        config / "capabilities.json",
        {
            "version": 1,
            "worker_uid": WORKER,
            "service_uid": SERVICE_UID,
            "capabilities": features,
            "native_revision": native,
            "member_capabilities": {
                a.agent_id: [
                    feature
                    for feature in features
                    if feature != "chat" or dep.request.chat_enabled(a)
                ]
                for a in dep.request.agents
            },
            "extensions": runtime["task_runtime"].get("extensions", []),
            "worker_accounts": dep.record["worker_accounts"],
        },
        create,
        public=True,
    )
    peers = workers.get("support_peers", [])
    from .role_plan import project_roles

    accounts = dep.record.get("worker_accounts", {"mode": "shared", "members": {}})
    reg: Object = {
        "version": "v2",
        **(
            {"participation": runtime["participation"]}
            if runtime.get("participation")
            else {}
        ),
        "task_runtime": runtime["task_runtime"],
        "task_revision": runtime["task_revision"],
        "worker_accounts": accounts,
        "roles": project_roles(
            root, runtime, mounts, accounts, SERVICE_UID, create=create
        ),
        "fleet_id": dep.request.fleet_id,
        "run_id": dep.request.run_id,
        "worker_uid": WORKER,
        "service_uid": SERVICE_UID,
        "network": workers["network"],
        "support_digest": fingerprint(peers),
        "exchange": str(exchange),
        **(
            {"websearch_binding": binding.model_dump()}
            if data is not None and binding is not None
            else {}
        ),
        **({"python_projects": projects} if projects else {}),
    }
    registration = parse_contract(Registration, reg)
    from .role_plan import project_provider_grants

    project_provider_grants(dep, registration.roles, create=create)
    _save(root / "registration.json", reg, create)
    plan_path = root / "plan.json"
    plan = {
        "registration": name,
        "version": "v2",
        "config": reg,
        "receipt": dep.record["container_receipt"],
        "closeout": str(root / "closeout.json"),
        "support_peers": peers,
    }
    if not create or plan_path.exists():
        require(
            document(checked_path(plan_path)) == plan,
            "stale plan",
        )
    else:
        _save(plan_path, plan, True)
    return {
        "registration": name,
        "bindings": str(root / "services.json"),
        "registration_file": str(root / "registration.json"),
        "plan": str(plan_path),
        "contract_digest": fingerprint(reg),
    }


def manager_idle(status: Object) -> bool:
    """Check live work after verifying the admin response's run and storage.

    Parameters
    ----------
    status : dict
        Current administrative status from the authenticated manager socket.
        Only snapshot responses are expected to include a stale marker.
    """
    slots = status.get("slots")
    resources = status.get("resources")
    return (
        status.get("stale", False) is False
        and status.get("effective_state") == status["state"]
        and status.get("leases") == []
        and all(
            type(status.get(key)) is int and status[key] == 0
            for key in ("queue_depth", "unresolved_operations")
        )
        and isinstance(slots, dict)
        and all(
            isinstance(slot, dict)
            and type(slot.get("in_use")) is int
            and slot["in_use"] == 0
            and slot.get("holders") == []
            for slot in slots.values()
        )
        and isinstance(resources, list)
        and all(
            isinstance(resource, dict)
            and resource.get("lease_id", "") is None
            and resource.get("holder", "") is None
            for resource in resources
        )
    )


def control(run: Path, action: str, *, timeout: float, wait: bool) -> Object:
    """Reconnect to a run without acquiring a PID or starting host processes.

    Parameters
    ----------
    run : Path
        Staged run directory.
    action : str
        Selected campaign operation (``start``, ``health``, ``status``,
        ``audit``, ``pause``, ``resume``, ``drain``, or ``stop``).
    timeout : float
        Operation deadline in seconds.
    wait : bool
        When ``True`` and ``action == "drain"``, block until drained.

    Returns
    -------
    dict of str to Any
        Status, audit, lifecycle transition, or logical stop receipt.
    """
    from .support_workers import _worker, worker_plan

    dep = Deployment.load(run)
    deadline = time.monotonic() + timeout
    if action == "stop":
        if not dep.manifest or not dep.manifest.support:
            raise ValueError("missing retirement reference")
        state = document(
            checked_path(dep.root / ("down-" + dep.manifest.support.sha256 + ".json"))
        )
        receipt = state["result"]
        closeout = checked_path(receipt["closeout"])
        require(
            digest(closeout) == receipt["sha256"]
            and document(closeout)["logical_stop"] == state["logical_stop"],
            "unverified logical stop",
        )
        return dict(state["logical_stop"])
    plan = worker_plan(dep, deadline, create=False)
    obj = _worker(dep, deadline, plan)
    path = dep.manager_socket("admin")

    def status() -> Object:
        state = uds_request(
            path,
            "GET",
            "/v1/status",
            token=admin_token(dep.run),
            timeout_s=max(0.1, min(5.0, deadline - time.monotonic())),
        ).body
        verify_manager_status(state, dep.request.run_id, dep.record["manager_backend"])
        supervision = state.get("supervision") or {}
        if supervision:
            require(
                supervision.get("generation") == attachment_generation(dep.record)
                or not supervision.get("healthy"),
                "conflicting local generation",
            )
        return state

    before = status()
    if action in ("start", "health", "status", "audit"):
        result: Object = {
            "run_id": dep.request.run_id,
            "container_id": obj["Id"],
            "generation": attachment_generation(dep.record),
            "manager": before,
        }
        if action in ("start", "health"):
            supervision = before.get("supervision") or {}
            require(
                not before.get("stale") and supervision.get("healthy", True),
                "run unhealthy",
            )
        if action == "audit":
            findings = selected(
                {"extensions": dep.record.get("task_extensions", [])}
            ).run_audit_hooks(
                "qualification",
                {
                    "run_id": dep.request.run_id,
                    "registration_id": dep.request.registration_id,
                    "generation": attachment_generation(dep.record),
                    "manager_status": before,
                },
            )
            if findings:
                result["audit_findings"] = [f.to_dict() for f in findings]
        return result
    require(action in {"pause", "resume", "drain"}, "unexpected controller operation")
    if action == "resume":
        supervision = before.get("supervision") or {}
        require(
            not before.get("stale")
            and supervision.get("healthy", True)
            and supervision.get("authoring", True),
            "admission is closed",
        )
    transition = uds_request(
        path,
        "POST",
        "/v1/lifecycle/" + action,
        {},
        token=admin_token(dep.run),
        timeout_s=timeout,
    ).body
    if action != "drain" or not wait:
        return transition
    while time.monotonic() < deadline:
        state = status()
        if (
            state["state"] == "draining"
            and manager_idle(state)
            and time.monotonic() < deadline
        ):
            return {"lifecycle": transition, "drained": True, "final_status": state}
        time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
    raise TimeoutError("registered drain incomplete")
