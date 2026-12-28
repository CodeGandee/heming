"""Derive scoped worker mounts from verified exports and inspect native worker state."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
from pathlib import Path
from urllib.parse import urlsplit

from heming.python_env import PythonBindings
from heming.support import OPERATOR, Agent
from heming.support_installation import ENV_PREFIX, worker_routes
from heming.worker_guidance import channel_bindings

from .containers import (
    Registration,
    docker,
    fingerprint,
    parse_contract,
    validate_container,
)
from .deployment import Deployment, attachment_generation, manager_inputs, save
from .python_projects import project_mounts, snapshot, verify_account_projects
from .support_access import WorkerCommand, as_member, native_path, worker_uid
from .support_access import grant as grant_access
from .support_inputs import (
    Blocked,
    Object,
    checked_path,
    digest,
    document,
    require,
    require_coverage,
)
from .support_peers import RunNetwork, peer_from_receipt
from .support_services import (
    _checked,
    _invoke,
    _verify_manager,
    container,
)

_INSPECTION_CONCURRENCY = 8


def _check_roster[T, R](
    members: Sequence[T], check: Callable[[T], R], *, startup: bool = False
) -> list[R]:
    """Run independent reads under their shared deadline, retaining roster order."""
    if len(members) < 2:
        return [check(member) for member in members]
    limit = (
        min(24, max(2, (os.cpu_count() or 2) // 2))
        if startup
        else _INSPECTION_CONCURRENCY
    )
    with ThreadPoolExecutor(max_workers=limit) as pool:
        return list(pool.map(check, members))


def _bound(dep: Deployment, deadline: float, *, startup: bool = False) -> Object:
    require(not dep.teardown_only, "teardown-only deployment")
    if not dep.manifest or not dep.manifest.support:
        raise Blocked("no support handoff")
    receipt = dep.manifest.support.read(dep.request.run_id)
    require(receipt["stage"] == "bound", "unprovisioned worker inputs")
    _verify_manager(dep, deadline)
    live = container(dep, deadline)
    require(
        all(receipt.get(k) == v for k, v in live.items()),
        "support replaced, reconcile before continuing",
    )
    if startup:
        require(
            receipt["activation_generation"] == attachment_generation(dep.record)
            and receipt["preparation_sha256"] == digest(dep.root / "preparation.json"),
            "stale activation receipt",
        )
    elif dep.record.get("executors"):
        from .support_services import reverify

        reverify(dep, deadline, receipt)
    return receipt


def _isolate(path: Path, private: set[Path]) -> None:
    require(
        all(not (path.is_relative_to(p) or p.is_relative_to(path)) for p in private),
        "forbidden worker mount",
    )


def verify_project_access(run: Callable[..., bytes], plan: Object) -> None:
    """Probe project paths and current file identities as the in-container worker.

    Parameters
    ----------
    run : callable
        Checked worker command dispatcher.
    plan : dict
        Verified host plan with the original project receipts.
    """
    bindings = PythonBindings.model_validate(plan["python_bindings"])
    if isinstance(run, WorkerCommand):
        bindings = bindings.for_member(run.aid)
    for key, project in bindings.projects.items():
        paths = [project.manifest, project.root / "pixi.lock", project.root / ".pixi"]
        if plan["python_evidence"][key]["layout"] == "dedicated":
            paths.append(project.root)
        else:
            run("test", "!", "-w", str(project.root))
        wheels = project.root / "wheels"
        actual = run(
            "sh",
            "-ec",
            'test -r "$1" && test -x "$1" && ! test -w "$1" || exit 1; '
            'stat --format=%d:%i "$@"; shift; '
            + (
                'for file do test -r "$file" && ! test -w "$file" || exit 1; done'
                if project.read_only
                else 'for file do test -r "$file" && test -w "$file" || exit 1; done'
            ),
            "verify-pixi-access",
            str(wheels),
            *map(str, paths),
        )
        expected = []
        for path in [wheels, *paths]:
            info = checked_path(path).stat()
            expected.append(f"{info.st_dev}:{info.st_ino}")
        require(actual.decode().splitlines() == expected, f"stale Pixi mount for {key}")


def worker_plan(dep: Deployment, deadline: float, *, create: bool = True) -> Object:
    """Render the exact single-container mount contract for a verified roster.

    Parameters
    ----------
    dep : Deployment
        Selected host deployment.
    deadline : float
        Monotonic deadline in seconds.
    create : bool, optional
        Permit creation of the run-owned registry, control, and worker state paths.

    Returns
    -------
    dict of str to Any
        Bind sources, options, support peers, and worker network for container launch.
    """
    require(not dep.teardown_only, "teardown-only deployment")
    live = container(dep, deadline)
    manifest = dep.manifest
    if not manifest or not dep.request.agents:
        raise Blocked("worker deployment requires campaign and roster")
    require(manifest.support, "missing support")
    assert manifest.support
    receipt = manifest.support.read(dep.request.run_id)
    require(
        receipt["stage"] in ("ready-to-provision", "bound")
        and all(receipt.get(k) == v for k, v in live.items()),
        "stale support instance",
    )
    uid = dep.record["worker_uid"]
    runtime = document(checked_path(dep.record["target"]))
    bindings = PythonBindings.model_validate(dep.record["python_bindings"])
    evidence = dep.record["python_evidence"]
    verify_account_projects(bindings, dep.record["worker_accounts"])
    current = snapshot(bindings)
    require(
        all(
            current[key]["receipt_sha256"] == evidence[key]["receipt_sha256"]
            for key in bindings.projects
        ),
        "changed Pixi receipt",
    )
    workspace = bindings.projects[bindings.default.project].root
    projects = project_mounts(bindings, evidence)
    state = dep.run / "worker-runtime"
    registry = dep.run / "houmao-registry"
    controls = dep.run / "worker-control"
    binds: list[Object] = []

    private = {
        dep.run / "guidance",
        dep.run / "run-service",
        dep.root,
        dep.run / "watchdog-state",
        dep.run / "audits",
        dep.run / "jobs",
        dep.run / "bundles",
        dep.run / "logs",
        dep.run / "launch-receipts",
        dep.run / "run-manifest.json",
        dep.run / "manager-state",
        manifest.mgr_config_path,
        checked_path(dep.record["target"]),
        *(checked_path(p) for p in runtime["support"].get("credentials", {}).values()),
    }
    _, startup_file = manager_inputs(manifest.mgr_config_path)
    if startup_file:
        private.add(startup_file)
    if "websearch_state_dir" in runtime:
        private.add(checked_path(runtime["websearch_state_dir"]))
    dsn_file = manifest.manager_config().state_store.dsn_file
    if dsn_file is not None:
        private.add(dsn_file)

    def bind(path: Path, *, ro: bool = False, target: str | None = None) -> None:
        source = checked_path(path)
        _isolate(source, private)
        require(source.exists(), "missing worker mount")
        binds.append(
            {"source": str(source), "target": target or str(source), "read_only": ro}
        )

    for path, ro in projects:
        bind(path, ro=ro)
    project_paths = {path for path, _ in projects}
    for path in (
        state,
        registry,
        controls,
        *(Path(a.worker_dir) for a in dep.request.agents),
    ):
        _isolate(checked_path(path), private | project_paths)
    isolated = dep.record["worker_accounts"]["mode"] == "per-agent"
    if isolated:
        from .account_files import member_paths

        member_paths(dep, create=create)
    elif create:
        for path in (state, registry, controls):
            checked_path(path).mkdir(mode=0o700, exist_ok=True)
            grant_access(path, uid, 5 if path == controls else 7, sticky=path == state)
    if dep.request.offline_namespace:
        from .support_offline import registration

        registration(dep, deadline, create=create)
    bind(state)
    if not isolated:
        bind(registry)
    bind(controls, ro=True)
    if "instantiation" in runtime:
        prepared = checked_path(runtime["instantiation"])
        inputs = checked_path(dep.run / "inputs")
        require(
            prepared == dep.run / "instantiation"
            and prepared.is_dir()
            and inputs.is_dir(),
            "missing or foreign fleet preparation directories",
        )
        if not isolated:
            bind(inputs, ro=True)
            bind(prepared)
    for agent in dep.request.agents:
        workdir = Path(agent.worker_dir)
        bind(workdir)
        control = controls / f"{agent.agent_id}.json"
        if create:
            require(
                not (workdir / ".heming").is_symlink(),
                "foreign worker input directory",
            )
            (workdir / ".heming").mkdir(mode=0o700, exist_ok=True)
            if not control.exists():
                save(
                    control,
                    {
                        "run_id": dep.request.run_id,
                        "agent_id": agent.agent_id,
                        "epoch": 0,
                        "desired": "prepared",
                        "deadline_utc": None,
                    },
                )
        require(
            document(checked_path(control))["run_id"] == dep.request.run_id,
            "stale control view",
        )
        uid = worker_uid(dep, agent.agent_id)
        if create:
            grant_access(control, uid, 4)
        if isolated:
            from heming.mgr.sockets import operator_acl

            require(
                control.stat().st_uid == os.geteuid()
                and control.stat().st_nlink == 1
                and os.getxattr(control, "system.posix_acl_access")
                == operator_acl(6, {uid: 4, 20001: 4}),
                "worker control permission drift",
            )
        require(
            digest(checked_path(workdir / ".heming/heming-run-mgr.yaml"))
            == digest(manifest.agents[agent.agent_id].config_path),
            "manager publication drift",
        )
    if any(a.mail == "filesystem" for a in dep.request.agents):
        mail = checked_path(dep.record["offline_root"])
        require(
            mail.name not in {"fleets", "workspaces", "agents"}
            and all(
                not p.root.is_relative_to(mail) for p in bindings.projects.values()
            ),
            "overbroad mail root",
        )
        bind(mail)
    manifest.check_manager_isolation([Path(b["source"]) for b in binds])
    env = {"HOME": str(state), "HOUMAO_GLOBAL_REGISTRY_DIR": str(registry)}
    chat_workers = {
        a.agent_id: a.worker_dir
        for a in dep.request.agents
        if dep.request.chat_enabled(a)
    }
    if dep.record.get("worker_trust"):
        env["SSL_CERT_FILE"] = "/opt/heming/config/trust/worker-ca.pem"
        env["REQUESTS_CA_BUNDLE"] = env["SSL_CERT_FILE"]
    if (
        (git_route := dep.request.services.get("git"))
        and git_route.trust_ref
        and not git_route.endpoint.startswith("ssh:")
    ):
        env["GIT_SSL_CAINFO"] = "/opt/heming/config/trust/" + git_route.trust_ref
    relay = dep.request.services["cccc"].chat_relay() if chat_workers else None
    peers = []
    installations = live.get("installations", [live])
    for p in dep.partitions():
        if not p.env:
            continue
        matched = [
            row
            for row in installations
            if row.get("installation_id") == p.env[f"{ENV_PREFIX}INSTALLATION_ID"]
        ]
        require(len(matched) == 1, "unverified local provider")
        peers.append(
            peer_from_receipt(
                matched[0],
                p.installation.parent,
                sorted(
                    worker_routes(
                        (
                            name
                            for name in p.service_names
                            if p.request.services[name].mode == "provision"
                            or p.request.services[name].installation_id is not None
                        ),
                        registry=p.providers,
                    )
                ),
            )
        )
    plan: Object = {
        "network": "heming-" + dep.request.registration_id,
        "mounts": binds,
        "image": runtime["worker_image"],
        "worker_environment": env,
        "support_peers": peers,
        **({"chat_relay": relay} if relay else {}),
        **({"chat_workers": chat_workers} if chat_workers else {}),
        "environment": bindings.default.environment,
        "python_bindings": dep.record["python_bindings"],
        "python_evidence": evidence,
        "python_observation": current,
        "workspace": str(workspace),
        "registry": str(registry),
        "support": live["container_id"],
    }
    from .runtime_plan import prepare

    plan.update(prepare(dep, runtime, plan, create=create))
    return plan


def publish_chat(dep: Deployment, files: list[Object]) -> None:
    """Publish the scoped worker gateway material after confirmed activation.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    files : list of dict
        Verified export descriptors from provider activation.
    """
    from heming.providers.chat_keys import import_worker
    from heming.providers.session import Blocked as EnrollmentError

    from .support_gateway import prepare_chat

    for agent in dep.request.agents:
        if not dep.request.chat_enabled(agent):
            continue
        target = agent.worker_dir + "/.heming/chat.json"
        source = checked_path(next(m["source"] for m in files if m["target"] == target))
        directory = checked_path(dep.run / "worker-runtime" / "cccc")
        directory.mkdir(mode=0o700, exist_ok=True)
        if dep.record["worker_accounts"]["mode"] == "shared":
            grant_access(directory, worker_uid(dep, agent.agent_id), 5)
        require(
            not checked_path(target).exists()
            and any(
                entry["target"] == target and digest(source) == entry["sha256"]
                for entry in files
            ),
            "CCCC export drift",
        )
        selection = document(source)
        prepare_chat(dep, agent, selection)
        private = checked_path(dep.run / "run-service/config/cccc")
        private.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(
            private.stat().st_uid == os.geteuid()
            and not private.stat().st_mode & 0o077,
            "unsafe CCCC handoff",
        )
        try:
            import_worker(
                dep.request,
                dep.run,
                selection,
                checked_path(private / f"{agent.agent_id}.json"),
            )
        except EnrollmentError as exc:
            raise Blocked(exc.code) from None
        receipt = checked_path(dep.root / f"cccc-{agent.agent_id}.json")
        if not receipt.exists():
            save(receipt, selection)
        require(document(receipt) == selection, "changed CCCC enrollment")


def _worker_snapshot(dep: Deployment, plan: Object) -> tuple[Object, Object]:
    record = document(checked_path(dep.record["container_receipt"]))
    name = dep.request.registration_id
    generation = attachment_generation(dep.record)
    selected = document(checked_path(plan["plan"]))
    require(
        record["version"] == selected["version"] == "v2"
        and record["roles"].keys() == selected["config"]["roles"].keys()
        and record["registration"] == name
        and record["generation"] == generation
        and record.get("support") == plan.get("support")
        and record.get("support_peers", [])
        == selected.get("support_peers", [])
        == plan.get("support_peers", [])
        and record["plan_digest"] == fingerprint(selected)
        and not record.get("removed"),
        "stale deployment receipt",
    )
    return record, selected


def _worker(dep: Deployment, deadline: float, plan: Object) -> Object:
    record, selected = _worker_snapshot(dep, plan)
    name = dep.request.registration_id
    generation = attachment_generation(dep.record)
    ids = _invoke(
        [
            "docker",
            "ps",
            "--filter",
            "label=heming.registration=" + name,
            "--quiet",
            "--no-trunc",
        ],
        deadline,
    )
    require(
        ids.returncode == 0
        and set(ids.stdout.decode().split())
        == {
            v["container_id"]
            for v in record["roles"].values()
            if v.get("started_at") and not v.get("removed") and not v.get("stopped")
        },
        "unexpected registration inventory",
    )
    obj = _checked(
        _invoke(["docker", "inspect", record["container_id"]], deadline),
        "worker inspection",
    )[0]
    require(
        obj["Id"] == record["container_id"]
        and obj["State"]["Running"]
        and obj["State"]["StartedAt"] == record["started_at"]
        and obj["Config"].get("User", "") in ("", "root", "0", "0:0"),
        "wrong init identity",
    )
    try:
        if "support_peers" in selected:
            RunNetwork(docker, record).verify(obj)
        validate_container(
            obj,
            parse_contract(Registration, selected["config"]),
            name,
            generation,
        )
    except (ValueError, OSError, KeyError) as exc:
        raise Blocked("changed run container") from exc
    return dict(obj)


def _native_binding(home: Object, state: Object, native_id: str) -> tuple[str, str]:
    """Match a single live generation across Houmao's public home and state."""
    identity = home["identity"]
    current = state["identity"]
    control = state["control"]
    web = (state.get("web") or {}).get("identity") or {}
    generation = identity.get("generation")
    session = identity.get("native_session_id")
    incarnation = identity.get("service_incarnation")
    if (
        current.get("mode") == "headless"
        and control.get("source") == "headless_artifacts"
    ):
        runtime_id = identity.get("runtime_session_id")
        require(
            native_id
            and home.get("agent_id")
            == identity.get("agent_id")
            == current.get("agent_id")
            == native_id
            and isinstance(generation, str)
            and generation
            and current.get("generation") in (None, generation)
            and isinstance(runtime_id, str)
            and runtime_id
            and runtime_id == current.get("runtime_session_id")
            and isinstance(identity.get("tmux_session_name"), str)
            and identity["tmux_session_name"]
            and identity["tmux_session_name"] == current.get("tmux_session_name")
            and home.get("backend") == current.get("backend")
            and str(current.get("backend")).endswith("_headless")
            and not web
            and incarnation == control.get("service_incarnation")
            and all(
                v in (None, control.get("native_session_id"))
                for v in (session, current.get("native_session_id"))
            ),
            "inconsistent native headless identity",
        )
        return generation, runtime_id
    if current.get("mode") == "web":
        same_incarnation = all(
            isinstance(identity.get(field), str)
            and identity[field]
            and identity[field] == web.get(field)
            for field in (
                "agent_id",
                "generation",
                "native_session_id",
                "runtime_session_id",
                "agent_incarnation",
                "host_incarnation",
            )
        ) and incarnation == control.get("service_incarnation")
    else:
        same_incarnation = (
            isinstance(incarnation, str)
            and bool(incarnation)
            and incarnation == control.get("service_incarnation")
        )
    require(
        native_id
        and home.get("agent_id")
        == identity.get("agent_id")
        == current.get("agent_id")
        == native_id
        and isinstance(generation, str)
        and generation
        and current.get("generation") in (None, generation)
        and web.get("generation") in (None, generation)
        and web.get("agent_id") in (None, native_id)
        and isinstance(session, str)
        and session == control.get("native_session_id")
        and current.get("native_session_id") in (None, session)
        and web.get("native_session_id") in (None, session)
        and session
        and identity.get("runtime_session_id")
        and identity["runtime_session_id"] == current.get("runtime_session_id")
        and same_incarnation,
        "inconsistent native home and state",
    )
    return generation, session


def _launched_binding(row: Object, home: Object, state: Object) -> tuple[str, str]:
    """Tie both public identity views to the accepted owner before probing a gateway."""
    generation, session = _native_binding(home, state, row["native_id"])
    identity = state["identity"]
    context = identity.get("execution_context") or {}
    require(
        identity.get("agent_name") == row["agent_id"] == row["native_id"]
        and row.get("context_id")
        and row["context_id"] == context.get("context_id")
        and row.get("runtime_session_id")
        and row["runtime_session_id"] == identity.get("runtime_session_id"),
        "native worker identity",
    )
    require(
        generation == row["generation"] and session == row["native_session_id"],
        "native generation",
    )
    require(home["home_dir"] == row["home"], "native home")
    if identity.get("mode") == "web" or "tmux_socket" in row or "tmux_session" in row:
        require(
            row.get("tmux_socket")
            and row["tmux_socket"] == context.get("tmux_socket")
            and row.get("tmux_session")
            and row["tmux_session"]
            == identity.get("tmux_session_name")
            == home["identity"].get("tmux_session_name"),
            "changed worker tmux binding",
        )
    return generation, session


_ATTACH_MAIL = """
import os,stat,subprocess,sys,tempfile
from pathlib import Path
path = Path(sys.argv[1])
with tempfile.TemporaryDirectory(prefix="heming-mail-") as directory:
    private = Path(directory) / "credential.json"
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source, private.open("xb") as out:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            stat.S_IMODE(info.st_mode) != 0o640 or path.resolve() != path):
            raise SystemExit(1)
        os.fchmod(out.fileno(), 0o600)
        out.write(source.read())
    raise SystemExit(subprocess.call([*sys.argv[2:], "--credential-source", str(private)]))
"""


def _mail(
    dep: Deployment,
    agent: Agent,
    row: Object,
    slots: Object,
    run: Callable[..., bytes],
    native: list[str],
    attach: bool,
    *,
    reattach: bool = False,
) -> Object:
    online = agent.mail == "stalwart"
    selected = "online" if online else "offline"
    for slot in ("online", "offline"):
        if slot != selected or agent.mail == "disabled":
            require(not slots[slot]["binding"], "unexpected native mail slot")
    if agent.mail == "disabled":
        return {}
    aid = agent.agent_id
    path = checked_path(dep.run / "peer-receipts" / f"{aid}.json")
    known = document(path) if path.exists() else {}
    current = slots[selected]["binding"]
    cfg: Object = {}
    endpoint = ""
    if online:
        cfg = json.loads(run("cat", agent.worker_dir + "/.heming/mail.json"))
        address = cfg["address"]
        service = dep.request.services["stalwart"]
        endpoint = urlsplit(service.endpoint)._replace(path="").geturl()
        discovery = service.client_url("jmap")
        require(
            address == agent.mail_address
            and cfg["discovery_url"] == discovery
            and cfg["credential_file"]
            == agent.worker_dir + "/.heming/mail-credential.json"
            and {"inbox", "sent", "archive"} <= set(cfg["roles"]),
            "mail credentials or JMAP route",
        )
    else:
        address = agent.offline_address or f"{aid}@{dep.request.mail_domain}"
    command = [*native, "mailbox", selected]
    if not current:
        require(
            attach and not known and not row.get("mail_binding_id"),
            "missing native mailbox",
        )
        if online:
            run(
                "python3",
                "-IBc",
                _ATTACH_MAIL,
                cfg["credential_file"],
                *command,
                "attach",
                "--provider",
                "stalwart",
                "--address",
                address,
                "--login-identity",
                address,
                "--account-id",
                cfg["account_id"],
                "--jmap-url",
                cfg["discovery_url"],
                "--trust-jmap-origin",
                endpoint,
                "--expected-revision",
                slots[selected]["revision"],
            )
        else:
            run(
                *command,
                "join",
                "--mailbox-root",
                str(checked_path(dep.record["offline_root"])),
                "--address",
                address,
            )
        current = json.loads(run(*native, "state"))["mailboxes"][selected]["binding"]
    status = json.loads(run(*command, "status"))
    if online:
        require(
            status["available"]
            and status["account_id"] == cfg["account_id"]
            and status["api_origin"] == status["discovery_origin"] == endpoint,
            "Stalwart origin or account",
        )
        observed = status
    else:
        require(
            status["registered"] and status["activation_state"] == "active",
            "filesystem mail",
        )
        observed = status["binding"]
    require(
        current
        and current["agent_id"] == row["native_id"]
        and current["transport"] == agent.mail
        and current["address"] == observed["address"] == address
        and current["binding_id"]
        == observed["binding_id"]
        == row.get("mail_binding_id", current["binding_id"]),
        "native mailbox binding",
    )
    receipt = {
        "channel": selected,
        "address": address,
        "binding_id": current["binding_id"],
        "revision": dep.request.revision,
        "agent_id": aid,
        "generation": row["generation"],
    }
    if known and attach and reattach and known["generation"] != row["generation"]:
        from .support_control import _replace

        require(
            {**known, "generation": row["generation"]} == receipt,
            "changed mailbox during recovery",
        )
        save(path.with_name(f"{aid}.retired-mail-{time.time_ns()}.json"), known)
        _replace(path, receipt)
    elif known:
        require(known == receipt, "mail generation or identity changed")
    elif attach:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        save(path, receipt)
    else:
        require(row.get("mail_binding_id"), "missing peer receipt")
    return receipt


def _manager_probe(dep: Deployment, run: Callable[..., bytes]) -> Object:
    """Verify immutable tooling and worker-visible commands independently of Pixi."""
    receipt = json.loads(
        run(
            "/opt/uv-tools/heming-run-mgr/bin/python",
            "-IB",
            "/opt/heming/inventory.py",
            "worker-manager",
        )
    )
    require(
        isinstance(receipt, dict)
        and receipt.get("run_manager_version")
        and receipt.get("library_version")
        and receipt.get("wheels")
        and receipt.get("entrypoint_sha256"),
        "missing worker manager installation evidence",
    )
    release = version("heming-host-mgr")
    require(
        receipt["run_manager_version"]
        == receipt["library_version"]
        == version("heming")
        == release,
        "host and run manager release mismatch",
    )
    try:
        catalog = json.loads(
            subprocess.check_output(
                ["heming-fleet-mgr", "--json", "system-skills", "list"], timeout=20
            )
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise Blocked("host fleet catalog unavailable") from exc
    require(
        isinstance(catalog, dict)
        and catalog.get("release") == release
        and catalog.get("skills")
        and receipt.get("system_skills") == catalog,
        "host and run fleet catalog mismatch",
    )
    features = {"agent": {"task", "how", "reminders", "python-env", "operator"}}
    if {"git", "forgejo"} & dep.request.services.keys():
        features["git"] = {"credential", "ssh"}
    if "cccc" in dep.request.services:
        features["chat"] = {"read", "send"}
    for group, expected in features.items():
        help_text = run("heming-run-mgr", group, "--help").decode()
        commands = {
            line.strip().split()[0]
            for line in help_text.splitlines()
            if line.startswith("  ") and line.strip()
        }
        require(
            expected <= commands,
            f"incompatible worker manager command group {group}",
        )
    return dict(receipt)


def _git_helper(run: Callable[..., bytes], home: Path, url: str) -> None:
    """Require the protected Git transport before attempting a remote call."""
    ssh = urlsplit(url).scheme == "ssh"
    expected = shlex.join(
        [
            "/usr/local/bin/heming-run-mgr",
            "git",
            "ssh" if ssh else "credential",
            str(home / ".heming/git-credential.json"),
        ]
    )
    field = "core.sshcommand" if ssh else "credential.helper"
    values = (
        run(
            "git",
            "-C",
            str(home / "project"),
            "config",
            "--local",
            "--null",
            "--get-regexp",
            r"^(credential(\..*)?\.helper|core\.sshcommand)$",
        )
        .decode()
        .split("\0")
    )
    entries = [item for item in values if item]
    if entries[:1] == ["credential.helper\n"]:
        entries.pop(0)
    require(
        entries == [field + "\n" + ("" if ssh else "!") + expected],
        "stale or unverified worker Git helper",
    )


def inspect_workers(
    dep: Deployment,
    deadline: float,
    *,
    attach: bool = False,
    launched: dict[str, tuple[Object, Object]] | None = None,
    recovery: Object | None = None,
) -> Object:
    """Verify live worker placement and public native state without sending a prompt.

    Parameters
    ----------
    dep : Deployment
        Current host deployment.
    deadline : float
        Monotonic deadline in seconds.
    attach : bool, optional
        Permit missing selected mail slots to attach once after identity verification.
    launched : dict or None, optional
        Fresh home and state observations from this startup.
    recovery : dict or None, optional
        Held wave with independently verified authority for reattachment.

    Returns
    -------
    dict of str to Any
        Worker runtime and native generation bindings.
    """
    require_coverage(dep.request)
    from .containers import operate

    deployment = operate(
        "inspect",
        checked_path(dep.record["container_receipt"]),
        attachment_generation(dep.record),
    )
    require(
        deployment["roles"]["agent"]["ready"] and not deployment.get("drained"),
        "required consumer unavailable",
    )
    plan = worker_plan(dep, deadline, create=False)
    obj = _worker(dep, deadline, plan)
    watch = _checked(
        _invoke(
            [
                "docker",
                "exec",
                "--user",
                "heming-service",
                obj["Id"],
                "heming-run-mgr",
                "watchdog",
                "status",
            ],
            deadline,
        ),
        "local worker supervision",
    )
    require(
        watch["registration"] == dep.request.registration_id
        and watch["generation"] == attachment_generation(dep.record)
        and watch["healthy"]
        and (watch["preflight"] or watch["authoring"]),
        "unverified worker cohort",
    )
    deadline = min(deadline, time.monotonic() + (watch["cutoff"] - time.time()))
    require(deadline > time.monotonic(), "worker cutoff elapsed")

    first = dep.request.agents[0].agent_id
    dispatch = WorkerCommand(obj["Id"], first, deadline, watch["preflight"])
    run = dispatch
    run(
        "sh",
        "-ec",
        'getent passwd "$(id -u)"; for cli in houmao-mgr uv pixi heming-run-mgr; do command -v "$cli"; done; ! command -v heming-support-mgr',
    )
    require(
        run("id", "-u").strip() == str(worker_uid(dep, first)).encode()
        and run("printenv", "HOUMAO_GLOBAL_REGISTRY_DIR").decode().strip()
        == native_path(dep, first, "registry"),
        "worker principal or registry",
    )
    run(
        "sh",
        "-ec",
        'for path do test ! -e "$path" || exit 1; done',
        "verify-private-paths",
        str(dep.root),
        str(dep.run / "manager-state"),
        "/var/run/docker.sock",
        "/var/lib/heming/env-mgr",
    )
    houmao_version = run("houmao-mgr", "--print-json", "--version").decode().strip()
    for service_name, provider in dep.request.services.items():
        if service_name == "postgres":
            continue
        origin = urlsplit(provider.endpoint)
        run(
            "python3",
            "-IBc",
            "import socket,sys;socket.create_connection((sys.argv[1],int(sys.argv[2])),3).close()",
            str(origin.hostname),
            str(origin.port or {"https": 443, "http": 80, "ssh": 22}[origin.scheme]),
        )
    for actor in dep.request.agents:
        member_run = as_member(run, actor.agent_id)
        verify_project_access(member_run, plan)
        if dep.record["worker_accounts"]["mode"] == "per-agent":
            from .account_files import check_member_access

            check_member_access(dep, actor.agent_id, member_run)
    versions = _manager_probe(dep, run)
    for mount in plan["mounts"]:
        if mount["read_only"] and Path(mount["source"]).is_file():
            require(
                run("sha256sum", mount["target"]).decode().split()[0]
                == digest(Path(mount["source"])),
                "stale worker file",
            )
    if recovery is not None:
        require(
            attach
            and launched
            and launched.keys() == recovery["native_bindings"].keys()
            and recovery["held"]
            and not recovery["closed"]
            and watch["authoring"]
            and watch["cutoff"] == recovery["deadline"],
            "changed recovery cohort",
        )
    from .support_notices import bind

    bound = (
        _bound(dep, deadline, startup=True)
        if launched is not None and recovery is None
        else _bound(dep, deadline)
    )
    roster = {a.agent_id for a in dep.request.agents}
    selected_ids = roster if launched is None else set(launched)
    require(
        selected_ids and selected_ids <= roster, "empty or foreign launch observations"
    )
    selected_agents = [a for a in dep.request.agents if a.agent_id in selected_ids]
    offline: Object = {}
    if dep.request.offline_namespace:
        from .support_offline import registration

        offline = registration(dep, deadline)
    routes: list[Object] = []
    contacts: dict[str, str] = {}
    bindings: Object = {}
    mail: Object = {}

    def inspect_agent(
        agent: Agent,
    ) -> tuple[Object, list[str], Object, Object, str, str]:
        aid = agent.agent_id
        run = as_member(dispatch, aid)
        row = document(checked_path(dep.run / "launch-receipts" / f"{aid}.json"))
        require(
            row["agent_id"] == aid
            and row["revision"] == dep.request.revision
            and row["worker_dir"] == agent.worker_dir,
            "worker identity",
        )
        native = [
            "houmao-mgr",
            "--print-json",
            "agents",
            "single",
            "--agent-id",
            row["native_id"],
        ]
        if launched is not None:
            home, state = launched[aid]
        else:
            home = json.loads(run(*native, "home"))
            state = json.loads(run(*native, "state"))
        require(
            state["availability"] == "available"
            and state["turn"]["phase"] in {"ready", "idle"}
            and state["turn"]["active_turn_id"] is None,
            "worker not idle",
        )
        generation, session = _launched_binding(row, home, state)
        require(
            int(run("stat", "-c", "%i", row["home"])) == row["home_inode"],
            "native home inode",
        )

        def client(name: str, directory: str = agent.worker_dir) -> Object:
            return dict(json.loads(run("cat", str(Path(directory) / ".heming" / name))))

        peers = client("peers.json")
        require(
            peers["agent_id"] == aid and peers["peers"] == dep.request.peers_for(agent),
            "recipient policy",
        )
        grant_doc: Object = {}
        if dep.request.chat_enabled(agent):
            from .support_gateway import inspect_chat

            grant_doc = document(checked_path(dep.root / f"cccc-{aid}.json"))
            require(
                grant_doc["actor_id"] == aid
                and grant_doc["client_type"] == "managed"
                and grant_doc["endpoint"] == dep.request.services["cccc"].endpoint
                and grant_doc["peers"] == dep.request.peers_for(agent, "cccc"),
                "chat binding",
            )
            inspect_chat(dep, agent, grant_doc, row, run, native, attach)
        control = dep.run / "worker-control" / f"{aid}.json"
        require(
            run("sha256sum", str(control)).decode().split()[0] == digest(control)
            and document(control)["agent_id"] == aid,
            "control visibility",
        )
        if {"git", "forgejo"} & dep.request.services.keys():
            require(
                run(
                    "git",
                    "-C",
                    agent.worker_dir + "/project",
                    "branch",
                    "--show-current",
                )
                .decode()
                .strip()
                == agent.ref,
                "worker branch",
            )
            require(
                run(
                    "git",
                    "-C",
                    agent.worker_dir + "/project",
                    "remote",
                    "get-url",
                    "origin",
                )
                .decode()
                .strip()
                == client("git.json")["url"],
                "Git origin",
            )
            _git_helper(run, Path(agent.worker_dir), client("git.json")["url"])
            if launched is None:
                head = run(
                    "git",
                    "-C",
                    agent.worker_dir + "/project",
                    "-c",
                    "http.followRedirects=false",
                    "ls-remote",
                    "--exit-code",
                    "--heads",
                    "origin",
                    "refs/heads/" + agent.ref,
                )
                require(
                    head.decode().strip().endswith("\trefs/heads/" + agent.ref),
                    "worker Git access",
                )
        if agent.observer and "observer" in dep.request.services:
            require(
                client("model.json")["base_url"]
                == dep.request.services["observer"].client_url("observer"),
                "model origin",
            )
        return row, native, state["mailboxes"], grant_doc, generation, session

    def contact_for(agent: Agent) -> tuple[Object, Object, str, list[Object]]:
        observation = inspect_agent(agent)
        aid = agent.agent_id
        run = as_member(dispatch, aid)
        row, native, mailboxes, grant_doc, generation, session = observation
        mailbox = _mail(
            dep,
            agent,
            row,
            mailboxes,
            run,
            native,
            attach,
            reattach=launched is not None,
        )
        contact, selected = _contact(
            dep, agent, generation, grant_doc, mailbox, bound["bindings"], offline
        )
        file = checked_path(dep.run / "worker-control" / f"operator-{aid}.json")
        if attach:
            if not file.exists():
                save(file, contact)
            elif document(file) != contact:
                from .support_control import _replace

                previous = document(file)
                require(
                    (
                        not (dep.root / "controller.json").exists()
                        or (
                            recovery is not None
                            and previous["generation"]
                            == recovery["native_bindings"][aid]["generation"]
                        )
                    )
                    and {
                        **previous,
                        "generation": generation,
                        "channels": contact["channels"],
                    }
                    == contact
                    and channel_bindings(previous["channels"])
                    == channel_bindings(contact["channels"]),
                    "operator contact drift",
                )
                _replace(file, contact, worker_uid=worker_uid(dep, aid))
            grant_access(file, worker_uid(dep, aid), 4)
        require(
            document(file) == contact and json.loads(run("cat", str(file))) == contact,
            "operator contact drift",
        )
        _notifier(run, native, mailbox, file, attach)
        return (
            mailbox,
            {
                "generation": generation,
                "native_session_id": session,
                "native_id": row["native_id"],
                "peer_routes": {
                    "cccc": {
                        peer: peer
                        for peer in grant_doc["peers"]
                        if peer in selected_ids
                    }
                }
                if grant_doc
                else {},
            },
            digest(file),
            selected,
        )

    for agent, observed in zip(
        selected_agents,
        _check_roster(selected_agents, contact_for, startup=launched is not None),
        strict=True,
    ):
        aid = agent.agent_id
        mail[aid], bindings[aid], contacts[aid], selected = observed
        routes.extend(selected)
    for agent in selected_agents:
        aid = agent.agent_id
        peers = {
            other: mail[other]["address"]
            for other in dep.request.peers_for(agent, agent.mail)
            if mail.get(other) and mail[other]["channel"] == mail[aid].get("channel")
        }
        if mail[aid]:
            bindings[aid]["peer_routes"][agent.mail] = peers
        file = checked_path(dep.run / "worker-control" / f"peers-{aid}.json")
        if attach and not file.exists():
            save(file, peers)
            grant_access(file, worker_uid(dep, aid), 4)
        elif attach and launched is not None and document(file) != peers:
            from .support_control import _replace

            previous = document(file)
            require(
                not (dep.root / "controller.json").exists()
                and previous.keys() <= set(dep.request.peers_for(agent, agent.mail))
                and all(
                    previous[k] == peers[k] for k in previous.keys() & peers.keys()
                ),
                "peer address drift",
            )
            _replace(file, peers, worker_uid=worker_uid(dep, aid))
        require(document(file) == peers, "different published peers")
    from .support_guidance import inspect_discovery

    operator = bind(dep, deadline, routes, attach=attach)
    guidance = inspect_discovery(
        dep,
        deadline,
        bound,
        bindings,
        run,
        attach=attach,
        startup=launched is not None,
        **({"recovery": recovery} if recovery is not None else {}),
    )
    require(
        all(bound.get(k) == v for k, v in container(dep, deadline).items()),
        "support replaced during inspection",
    )
    return {
        "mail": mail,
        "container_id": obj["Id"],
        "container_started_at": obj["State"]["StartedAt"],
        "native_bindings": bindings,
        "operator_binding": operator,
        "guidance": guidance,
        "operator_sha256": contacts,
        "versions": versions,
        "python_evidence": dep.record["python_evidence"],
        "python_observation": plan["python_observation"],
        "houmao_version": houmao_version,
        "revision": dep.request.revision,
        "run_id": dep.request.run_id,
        "support_container_id": bound["container_id"],
        "pending": ["consumer checks"],
    }


def _notifier(
    run: Callable[..., bytes],
    native: list[str],
    mailbox: Object,
    contact: Path,
    attach: bool,
) -> None:
    if not mailbox:
        return
    channel = mailbox["channel"]
    args = [*native, "gateway", "mail-notifier"]
    hint = (
        "## Incoming mail\n"
        f"- Operator contact — `{contact}`\n"
        "1. Inspect up to 10 unread messages using the installed mail handler.\n"
        "2. Verify each sender.\n"
        "3. Read each complete body.\n"
        "4. Claim notices before acting.\n"
        "5. Mark handled mail read.\n"
        "- Continue authorized work without waiting for an operator reply."
    )
    status = json.loads(run(*args, "status", "--channel", channel))
    if not status["enabled"] and attach:
        run(
            *args,
            "enable",
            "--channel",
            channel,
            "--interval-seconds",
            "30",
            "--mode",
            "unread_only",
            "--appendix-text",
            hint,
        )
        status = json.loads(run(*args, "status", "--channel", channel))
    require(
        status["enabled"] is True
        and status["supported"] is True
        and status["mode"] == "unread_only"
        and status["appendix_text"] == hint
        and status["interval_seconds"] == 30
        and not status["last_error"],
        "mail notifier unavailable or changed",
    )


def _chat_identity(grant: Object, enrollment: str, generation: str) -> str:
    return json.dumps(
        [
            grant["service_id"],
            grant["group_id"],
            grant["group_generation"],
            enrollment,
            generation,
        ]
    )


def _contact(
    dep: Deployment,
    agent: Agent,
    generation: str,
    grant: Object,
    mail: Object,
    resources: list[Object],
    offline: Object,
) -> tuple[Object, list[Object]]:
    aid = agent.agent_id
    keys = {(r["service"], r["key"]): r for r in resources}
    channels: Object = {}
    routes = []
    for selected in dep.request.operator_routes:
        if selected.agent_id != aid:
            continue
        channel = selected.channel
        if channel == "cccc":
            if agent.chat_group is None:
                raise Blocked("missing chat group")
            group = keys[channel, "group/" + agent.chat_group]["native_id"]
            worker = keys[channel, "grant/" + aid]
            operator = keys[channel, "operator/grant/" + agent.chat_group]
            gen = keys[channel, "operator/generation/" + agent.chat_group]
            require(
                group
                and grant["group_id"]
                == group
                == worker["parent"]
                == operator["parent"]
                == gen["parent"]
                and grant["enrollment_id"]
                == worker["native_id"]
                != operator["native_id"]
                and grant["actor_id"] == aid
                and grant["operator"] == OPERATOR
                and grant["actor_generation"],
                "operator group binding",
            )
            from .support_gateway import _selection

            _, selection = _selection(dep, agent, grant)
            channels[channel] = {
                "group_id": group,
                "actor_generation": grant["actor_generation"],
                "instance": next(iter(selection["gateway"]["plugins"])),
                "gateway_incarnation": grant["gateway_incarnation"],
            }
            address = aid
            actor = OPERATOR
            worker_id = _chat_identity(
                grant, grant["enrollment_id"], grant["actor_generation"]
            )
            operator_id = _chat_identity(grant, operator["native_id"], gen["native_id"])
        else:
            worker_id = mail["binding_id"]
            address = mail["address"]
            require(
                mail["channel"] == ("online" if channel == "stalwart" else "offline")
                and mail["generation"] == generation
                and mail["agent_id"] == aid
                and mail["revision"] == dep.request.revision,
                "worker mailbox changed",
            )
            if channel == "stalwart":
                account = keys[channel, "operator/address"]
                actor = account["native_id"]
                operator_id = account["parent"]
                require(
                    address == agent.mail_address
                    and actor == dep.request.operator_mail_address,
                    "changed JMAP worker or operator address",
                )
            else:
                actor = offline["address"]
                operator_id = offline["id"]
            require(
                actor
                and actor.casefold() != address.casefold()
                and worker_id
                and operator_id,
                "missing operator mailbox",
            )
            channels[channel] = {"address": actor, "binding_id": worker_id}
        routes.append(
            {
                "worker": aid,
                "channel": channel,
                "namespace": selected.namespace,
                "generation": generation,
                "binding_id": worker_id,
                "address": address,
                "operator": actor,
                "operator_binding_id": operator_id,
            }
        )
    expected: set[str] = {agent.mail} if agent.mail != "disabled" else set()
    if agent.chat_group:
        expected.add("cccc")
    require(channels.keys() == expected, "missing contact")
    return {
        "run_id": dep.request.run_id,
        "agent_id": aid,
        "revision": dep.request.revision,
        "generation": generation,
        "operator": OPERATOR,
        "operator_replies": dep.request.operator_replies,
        "channels": channels,
    }, routes


def check_notification_path(
    dep: Deployment, deadline: float, wave: Object, route: Object
) -> None:
    """Check a current native gateway without requiring an idle authoring turn.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    deadline : float
        Monotonic upper bound on the observation.
    wave : dict
        Controller's original container and session pins.
    route : dict
        Accepted operator notification route to verify.
    """
    aid = route["worker"]
    row = document(checked_path(dep.run / "launch-receipts" / f"{aid}.json"))
    require(
        row["revision"] == dep.request.revision and row["agent_id"] == aid,
        "foreign gateway",
    )
    native = [
        "houmao-mgr",
        "--print-json",
        "agents",
        "single",
        "--agent-id",
        row["native_id"],
    ]

    def run(*args: str) -> bytes:
        result = _invoke(
            [
                "docker",
                "exec",
                wave["target"]["container_id"],
                "heming-run-mgr",
                "service",
                "launch",
                "--member",
                aid,
                "--",
                *args,
            ],
            deadline,
        )
        require(result.returncode == 0, "worker notification path unavailable")
        return result.stdout

    state = json.loads(run(*native, "state"))
    generation, session = _launched_binding(
        row, json.loads(run(*native, "home")), state
    )
    current = wave["native_bindings"][aid]
    require(
        generation == current["generation"]
        and session == current["native_session_id"]
        and state["identity"]["lifecycle_state"] == "active",
        "changed worker notification generation",
    )
    gateway = state.get("gateway") or {}
    require(
        gateway.get("gateway_health") == "healthy"
        and gateway.get("managed_agent_connectivity") == "connected",
        "disconnected worker gateway",
    )
    if route["channel"] == "cccc":
        agent = next(a for a in dep.request.agents if a.agent_id == aid)
        grant_doc = document(checked_path(dep.root / f"cccc-{aid}.json"))
        from .support_gateway import inspect_chat

        inspect_chat(dep, agent, grant_doc, row, run, native, False)
    else:
        slot = "online" if route["channel"] == "stalwart" else "offline"
        status = json.loads(
            run(*native, "gateway", "mail-notifier", "status", "--channel", slot)
        )
        require(
            status.get("enabled") is True and not status.get("last_error"),
            "mail notifier unavailable",
        )
