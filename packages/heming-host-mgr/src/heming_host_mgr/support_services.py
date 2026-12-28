"""Bounded host access to the selected campaign daemons, Compose service and CLI."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from heming.campaign import SupervisorError, uds_request
from heming.campaign.supervisor import verify_manager_status
from heming.mgr.admin_auth import admin_token
from heming.support import (
    BUILTIN_SUPPORT_SERVICES,
    OPERATOR,
    ExportIndex,
    Receipt,
    Request,
    postgres_dependent_services,
    resolve_service_plugin,
)
from heming.support_installation import ENV_PREFIX, allocate

from .deployment import (
    Deployment,
    _manager_config,
    attachment_generation,
    save,
)
from .provider_actions import operation
from .support_access import publish_workers
from .support_gateway import stage_existing_chat
from .support_inputs import (
    Blocked,
    Object,
    checked_path,
    digest,
    require,
)


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    require(left > 0, "setup budget exhausted")
    return left


def _invoke(
    argv: list[str], deadline: float, *, payload: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith((ENV_PREFIX, "COMPOSE_", "DOCKER_HOST", "DOCKER_CONTEXT"))
    }
    return subprocess.run(
        argv,
        env=env,
        check=False,
        stdin=subprocess.DEVNULL if payload is None else None,
        input=payload,
        capture_output=True,
        timeout=_remaining(deadline),
    )


def compose(
    dep: Deployment, deadline: float, *args: str, payload: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    """Run only this deployment's pinned project, env file and definition.

    Parameters
    ----------
    dep : Deployment
        Resolved deployment with bundled Compose settings.
    deadline : float
        Monotonic deadline in seconds.
    *args : str
        Compose argument vector.
    payload : bytes or None, optional
        Optional standard input payload.

    Returns
    -------
    subprocess.CompletedProcess
        Captured result. Do not emit unvalidated private process output.
    """
    require(dep.env, "no bundled deployment")
    return _invoke(
        [
            "docker",
            "compose",
            "--project-name",
            dep.env[f"{ENV_PREFIX}PROJECT_NAME"],
            "--file",
            str(dep.installation / "compose.yaml"),
            "--env-file",
            str(dep.installation / "support.env"),
            *args,
        ],
        deadline,
        payload=payload,
    )


def _checked(result: subprocess.CompletedProcess[bytes], step: str) -> Any:
    require(result.returncode == 0, step)
    return json.loads(result.stdout)


def _verify_manager(dep: Deployment, deadline: float) -> None:
    """Verify private storage and live worker scoping before admitting the roster."""
    if not dep.request.agents and "manager" not in dep.record["host_services"]:
        return
    manifest = dep.manifest
    if not manifest:
        raise Blocked("missing campaign for manager readiness")
    cfg = _manager_config(manifest)
    agent = dep.manager_socket("agent")
    routes: list[tuple[Path, str]] = [
        (dep.manager_socket("admin"), admin_token(dep.run))
    ]
    members = dep.record.get("worker_accounts", {}).get("members", {})
    if members:
        from .support_workers import _worker, worker_plan

        visible = _worker(dep, deadline, worker_plan(dep, deadline, create=False))
        require(members.keys() == cfg.agent_tokens.keys(), "worker coverage")
        for member in members.values():
            result = _checked(
                _invoke(
                    [
                        "docker",
                        "exec",
                        "--user",
                        f"{member['uid']}:{member['gid']}",
                        visible["Id"],
                        "/usr/local/bin/heming-run-mgr",
                        "--config",
                        member["cwd"] + "/.heming/heming-run-mgr.yaml",
                        "status",
                        "--json",
                    ],
                    deadline,
                ),
                "member access denied",
            )
            require(
                result.get("run_id") == cfg.run_id and "state_store" not in result,
                "manager worker scope",
            )
    else:
        routes.extend((agent, token) for token in cfg.agent_tokens.values())
    for route, token in routes:
        status = uds_request(
            route,
            "GET",
            "/v1/status",
            token=token,
            timeout_s=_remaining(deadline),
        ).body
        if route != agent:
            try:
                verify_manager_status(status, cfg.run_id, cfg.state_store.backend)
            except SupervisorError:
                raise Blocked("live manager storage mismatch or outage") from None
        else:
            require(
                status.get("run_id") == cfg.run_id and "state_store" not in status,
                "manager worker scope",
            )


def _check_config(dep: Deployment, deadline: float) -> Object:
    if dep.record.get("executors") and "executor_services" not in dep.record:
        return {
            p.env[f"{ENV_PREFIX}INSTALLATION_ID"]: _check_config(p, deadline)
            for p in dep.partitions()
            if p.env
        }
    cfg = _checked(
        compose(dep, deadline, "config", "--format", "json"), "compose config"
    )
    require(
        cfg["name"] == dep.env[f"{ENV_PREFIX}PROJECT_NAME"]
        and set(cfg["services"]) == {"support"},
        "Compose identity",
    )
    spec = cfg["services"]["support"]
    require(
        spec["image"] == dep.env[f"{ENV_PREFIX}IMAGE"]
        and {
            key: value
            for key, value in spec["environment"].items()
            if key.startswith(ENV_PREFIX)
        }
        == dep.env,
        "Compose overrides",
    )
    require(
        spec["read_only"]
        and not any(
            spec.get(key)
            for key in ("privileged", "devices", "gpus", "ports", "network_mode")
        ),
        "unsafe runtime",
    )
    require(
        cfg["networks"]["default"]["name"] == cfg["name"] + "_default",
        "foreign support network",
    )
    allocation = json.loads((dep.installation / "config/allocation.json").read_bytes())
    mounts = allocation["mounts"]
    require(
        {v["target"] for v in spec["volumes"]} == mounts.keys()
        and len(spec["volumes"]) == len(mounts),
        "mount set",
    )
    for v in spec["volumes"]:
        expected = mounts[v["target"]]
        require(
            v["type"] == "bind"
            and v["source"] == expected["source"]
            and v.get("read_only", False) == expected["read_only"]
            and not v.get("bind", {}).get("create_host_path"),
            "foreign Compose mount",
        )
    return dict(mounts)


def container(dep: Deployment, deadline: float) -> Object:
    """Verify the live single-service identity, resolved binds and health.

    Parameters
    ----------
    dep : Deployment
        Verified host deployment.
    deadline : float
        Monotonic deadline in seconds.

    Returns
    -------
    dict of str to Any
        Live support container identity and installation allocation metadata.
    """
    if dep.record.get("executors") and "executor_services" not in dep.record:
        lives = [container(p, deadline) for p in dep.partitions() if p.env]
        return {
            "container_id": lives[0]["container_id"] if len(lives) == 1 else None,
            "installations": lives,
            "service_revision": dep.request.revision,
        }
    ids = compose(dep, deadline, "ps", "--quiet", "support")
    require(
        ids.returncode == 0 and len(ids.stdout.split()) == 1,
        "expected one support container",
    )
    image = dep.env[f"{ENV_PREFIX}IMAGE"]
    image_info = _checked(
        _invoke(["docker", "image", "inspect", image], deadline), "image inspection"
    )[0]
    while True:
        obj = _checked(
            _invoke(["docker", "inspect", ids.stdout.decode().strip()], deadline),
            "container inspection",
        )[0]
        require(obj["Image"] == image_info["Id"], "container digest")
        health = obj["State"]["Health"]["Status"]
        if health != "starting":
            require(health == "healthy", "container health")
            break
        time.sleep(min(0.25, _remaining(deadline)))
    require(
        obj["Config"]["Labels"]["com.docker.compose.project"]
        == dep.env[f"{ENV_PREFIX}PROJECT_NAME"],
        "wrong project",
    )
    require(
        not any(
            obj["HostConfig"].get(key)
            for key in ("Privileged", "DeviceRequests", "Devices")
        ),
        "support privileges",
    )
    expected = json.loads((dep.installation / "config/allocation.json").read_bytes())[
        "mounts"
    ]
    mounts = {
        m["Destination"]: (m["Source"], not m["RW"])
        for m in obj["Mounts"]
        if m["Type"] == "bind"
    }
    require(
        mounts == {k: (v["source"], v["read_only"]) for k, v in expected.items()}
        and not any(m["Type"] == "volume" for m in obj["Mounts"]),
        "container mount drift",
    )
    return {
        "container_id": obj["Id"],
        "image_id": obj["Image"],
        "project": dep.env[f"{ENV_PREFIX}PROJECT_NAME"],
        "allocation_sha256": digest(dep.installation / "config/allocation.json"),
        "installation_id": dep.env[f"{ENV_PREFIX}INSTALLATION_ID"],
        "support_started_at": obj["State"]["StartedAt"],
    }


def up(dep: Deployment, deadline: float) -> Object:
    """Verify existing support or explicitly create its first shared instance.

    Parameters
    ----------
    dep : Deployment
        Staged host deployment.
    deadline : float
        Monotonic deadline in seconds.

    Returns
    -------
    dict of str to Any
        Live support container metadata.
    """
    require(not dep.teardown_only, "teardown-only deployment")
    if dep.record.get("executors") and "executor_services" not in dep.record:
        for p in dep.partitions():
            if p.env:
                up(p, deadline)
        live = container(dep, deadline)
        dep.publish("ready-to-provision", {**live, "pending": ["member bindings"]})
        return live
    allocate(dep.installation / "support.env")
    _check_config(dep, deadline)
    ids = compose(dep, deadline, "ps", "--all", "--quiet", "support")
    require(ids.returncode == 0 and len(ids.stdout.split()) <= 1, "ambiguous support")
    if not ids.stdout.strip():
        require(
            compose(
                dep,
                deadline,
                "up",
                "--no-recreate",
                "--no-build",
                "--wait",
                "--wait-timeout",
                str(max(int(_remaining(deadline)), 1)),
                "support",
            ).returncode
            == 0,
            "support startup",
        )
    live = container(dep, deadline)
    if "executor_services" not in dep.record:
        dep.publish("ready-to-provision", {**live, "pending": ["member bindings"]})
    return live


def _scope(result: Receipt | ExportIndex, request: Request) -> None:
    require(
        (
            result.schema_version,
            result.registration_id,
            result.fleet_id,
            result.run_id,
            result.revision,
            result.scope,
        )
        == (
            2,
            request.registration_id,
            request.fleet_id,
            request.run_id,
            request.revision,
            "run",
        ),
        "CLI identity, revision or scope",
    )
    require(
        sorted(result.agents) == sorted(a.agent_id for a in request.agents),
        "member coverage",
    )


class _ProviderUnavailable(Blocked):
    def __init__(self, message: str, services: set[str]) -> None:
        super().__init__(message)
        self.services = services


def _failed_providers(dep: Deployment, reply: Receipt) -> set[str]:
    request = dep.request
    failures: set[str] = set()
    pg_dependents = postgres_dependent_services(dep.providers)
    for error in reply.errors:
        if error.service and error.service in request.services:
            failures.add(error.service)
        elif error.service in {"git", "forgejo"}:
            failures.update({"git", "forgejo"} & request.services.keys())
        elif error.service == "postgres":
            failures.update(
                name
                for name, service in request.services.items()
                if name in pg_dependents and service.mode == "provision"
            )
        else:
            return set()
    return failures


def _cli(dep: Deployment, deadline: float, verb: str) -> Receipt:
    result = operation(dep, deadline, verb, "run", compose)
    raw = json.loads(result.stdout)
    require(
        type(raw.get("schema_version")) is int
        and {"scope", "outcome", "agents", "resources", "pending", "errors"}
        <= raw.keys(),
        "incomplete CLI receipt",
    )
    reply = Receipt.model_validate(raw)
    path = dep.root / "receipts" / f"{verb}-{uuid4().hex}.json"
    save(path, reply.model_dump(mode="json"))
    _scope(reply, dep.request)
    if result.returncode or reply.outcome != "ok" or reply.pending or reply.errors:
        raise _ProviderUnavailable(
            f"{verb} incomplete, see {path}", _failed_providers(dep, reply)
        )

    problems: dict[str, str] = {}

    def check(service: str, condition: object, message: str) -> None:
        if not condition:
            problems.setdefault(service, message)

    observed = set()
    native = {}
    for resource in reply.resources:
        require(resource.service in dep.request.services, "unselected provider")
        provider = dep.request.services[resource.service]
        key_pair = (resource.service, resource.key)
        check(resource.service, key_pair not in native, "duplicate native binding")
        native[key_pair] = resource
        check(
            resource.service,
            resource.endpoint == provider.endpoint
            and resource.native_id
            and resource.state == "ready",
            "incomplete native binding",
        )
        if resource.key == "service":
            check(
                resource.service,
                resource.owner == provider.owner
                and resource.native_id == (provider.native_id or resource.service),
                "service identity or ownership",
            )
            observed.add(resource.service)
        else:
            expected_owner = (
                provider.owner
                if resource.key == "domain" or provider.provisioning == "existing"
                else "run"
            )
            check(
                resource.service,
                resource.owner == expected_owner,
                "unexpected child owner",
            )
    expected = set(dep.request.services)
    for missing in sorted(expected ^ observed):
        problems.setdefault(missing, "service coverage")
    if verb not in {"doctor", "prepare"}:
        git = "git" if "git" in dep.request.services else "forgejo"
        keys = {(item.service, item.key): item.native_id for item in reply.resources}
        grants = set()
        groups = set()
        for namespace in {
            r.namespace for r in dep.request.operator_routes if r.channel == "cccc"
        }:
            group = keys.get(("cccc", "group/" + namespace))
            grant = keys.get(("cccc", "operator/grant/" + namespace))
            check(
                "cccc",
                group
                and group not in groups
                and grant
                and grant not in grants
                and keys.get(("cccc", "operator/actor/" + namespace)) == OPERATOR
                and all(
                    ("cccc", "operator/" + k + "/" + namespace) in native
                    and native["cccc", "operator/" + k + "/" + namespace].parent
                    == group
                    for k in ("grant", "actor", "generation")
                ),
                "operator CCCC binding",
            )
            groups.add(group)
            grants.add(grant)
        if any(a.mail == "stalwart" for a in dep.request.agents):
            mailbox = keys.get(("stalwart", "operator/mailbox"))
            check(
                "stalwart",
                mailbox
                and keys.get(("stalwart", "operator/address"))
                == dep.request.operator_mail_address
                and ("stalwart", "operator/roles") in keys
                and all(
                    ("stalwart", "operator/" + k) in native
                    and native["stalwart", "operator/" + k].parent == mailbox
                    for k in ("address", "identity")
                ),
                "operator mail binding",
            )
        for agent in dep.request.agents:
            required: dict[str, list[str]] = {
                git: ["account", "branch"],
                "cccc": ["actor", "grant"] if dep.request.chat_enabled(agent) else [],
                "observer": ["token"] if agent.observer else [],
            }
            if agent.mail == "stalwart":
                required["stalwart"] = ["mailbox", "roles"]
            for service in dep.request.services:
                for key in required.get(service, []):
                    check(
                        service,
                        (service, f"{key}/{agent.agent_id}") in keys,
                        f"missing {service} {key} for {agent.agent_id}",
                    )
    if problems:
        raise _ProviderUnavailable(next(iter(problems.values())), set(problems))
    return reply


def worker_files(dep: Deployment, export: Object) -> list[Object]:
    """Check every member-scoped, digest-bound worker input against the CLI schema.

    Parameters
    ----------
    dep : Deployment
        Verified host deployment.
    export : dict
        Published export reference from the provider receipt.

    Returns
    -------
    list of dict
        Verified publication sources, targets, and digests for the worker binds.
    """
    require(export["path"] == f"{dep.request.revision}/index.json", "stale export")
    path = dep.registration / "exports" / export["path"]
    refs: Object = {}
    if len(dep.partitions()) > 1:
        path = dep.root / "receipts" / ("export-" + dep.request.revision + ".json")
    require(digest(path) == export["sha256"], "export index digest")
    raw = json.loads(path.read_bytes())
    if len(dep.partitions()) > 1:
        refs = raw["sources"]
        raw = raw["index"]
    require(type(raw.get("schema_version")) is int, "export schema")
    index = ExportIndex.model_validate(raw)
    _scope(index, dep.request)
    required = {
        "forgejo": {"git.json", "git-credential.json"},
        "git": {"git.json", "git-credential.json"},
        "cccc": {"chat.json"},
        "observer": {"model.json", "model-token"},
    }
    has_plugins = any(
        name not in BUILTIN_SUPPORT_SERVICES
        and resolve_service_plugin(name, svc.kind, registry=dep.providers) is not None
        for name, svc in dep.request.services.items()
    )
    mounts = []
    for agent in dep.request.agents:
        names = {"peers.json"}
        for key in dep.request.services:
            if key == "observer" and not agent.observer:
                continue
            if key == "cccc" and not dep.request.chat_enabled(agent):
                continue
            names.update(required.get(key, set()))
        if agent.mail == "stalwart":
            names.update({"mail.json", "mail-credential.json"})
        files = [f for f in index.files if f.agent_id == agent.agent_id]
        actual_names = {Path(f.path).name for f in files}
        require(
            names <= actual_names if has_plugins else actual_names == names,
            "missing or unexpected worker input",
        )
        for f in files:
            source = checked_path(refs[f.path]) if refs else path.parent / f.path
            require(
                digest(source) == f.sha256 and source.stat().st_mode & 0o077 == 0,
                "worker input digest or permissions",
            )
            require(
                Path(f.target) == Path(agent.worker_dir) / ".heming" / source.name,
                "worker input target",
            )
            mounts.append(
                {
                    "source": str(source),
                    "target": f.target,
                    "read_only": True,
                    "sha256": f.sha256,
                }
            )
    return mounts


def reverify(dep: Deployment, deadline: float, bound: Object) -> None:
    """Recheck active resources before using worker or release evidence.

    Parameters
    ----------
    dep : Deployment
        Active host deployment.
    deadline : float
        Absolute operation deadline in monotonic seconds.
    bound : dict
        Original verified grant set.
    """
    from .support_guidance import _manager

    mapping = {
        "git": "git",
        "forgejo": "git",
        "stalwart": "jmap",
        "cccc": "cccc",
        "observer": "observer",
    }
    affected = set(dep.request.services)
    try:
        reply = _cli(dep, deadline, "verify")
        current = {
            (r.service, r.key): r.model_dump(mode="json") for r in reply.resources
        }
        original = {(r["service"], r["key"]): r for r in bound["bindings"]}
        require(
            len(original) == len(bound["bindings"])
            and all(name in affected for name, _ in original),
            "invalid original bindings",
        )
        affected = {
            name
            for name, key in original.keys() | current.keys()
            if current.get((name, key)) != original.get((name, key))
        }
        require(not affected, "provider identity changed")
    except (
        Blocked,
        ValueError,
        KeyError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        if isinstance(error, _ProviderUnavailable) and error.services:
            affected &= error.services
        routes = sorted({mapping.get(k, k) for k in affected if k != "postgres"})
        if routes:
            status = _manager(dep, deadline)
            if status.get("phase") in {"attached", "prepared"}:
                _manager(
                    dep,
                    deadline,
                    {
                        "run_id": dep.request.run_id,
                        "unavailable": routes,
                        "previous_digest": status["binding_digest"],
                    },
                )
        raise


def provision(dep: Deployment, deadline: float) -> Object:
    """Run the administration sequence and withhold launch on any incomplete step.

    Parameters
    ----------
    dep : Deployment
        Staged host deployment.
    deadline : float
        Monotonic deadline in seconds.

    Returns
    -------
    dict of str to Any
        Published receipt path and pending steps.
    """
    require(not dep.teardown_only, "teardown-only deployment")
    _verify_manager(dep, deadline)
    require(dep.env or dep.record.get("executors"), "missing provider executor")
    live = container(dep, deadline)
    stage_existing_chat(dep)
    _cli(dep, deadline, "doctor")
    applied = _cli(dep, deadline, "apply")
    verified = _cli(dep, deadline, "verify")
    require(
        applied.resources == verified.resources, "changed native identities after apply"
    )
    exported = _cli(dep, deadline, "export") if dep.request.agents else None
    return _finish(dep, deadline, live, verified, exported)


def activate(dep: Deployment, deadline: float) -> Object:
    """Activate only pending dependencies and publish final worker grants.

    Parameters
    ----------
    dep : Deployment
        Staged registration.
    deadline : float
        Absolute monotonic deadline for startup.

    Returns
    -------
    dict of str to Any
        Activation receipt, native profiles, launch order, and pending items.
    """
    from .preparation import prepared, verify_activation

    require(
        not dep.teardown_only and dep.manifest and dep.manifest.support,
        "missing preparation",
    )
    assert dep.manifest and dep.manifest.support
    live = container(dep, deadline)
    record = prepared(dep, live)
    launch_order = record["scope"].get("launch_order", [])
    current = dep.manifest.support.read(dep.request.run_id)
    require(
        current["stage"] in ("ready-to-provision", "bound"),
        "not prepared for activation",
    )
    if current["stage"] == "bound" and current.get(
        "activation_generation"
    ) == attachment_generation(dep.record):
        require(
            all(current.get(k) == v for k, v in live.items())
            and current["preparation_sha256"] == digest(dep.root / "preparation.json"),
            "active preparation changed",
        )
        return {
            "native": record["native"],
            "launch_order": launch_order,
            "pending": current["pending"],
        }
    _verify_manager(dep, deadline)
    reply = _cli(dep, deadline, "activate")
    verify_activation(record, reply)
    done = _finish(dep, deadline, live, reply, reply, activation=True)
    return {**done, "native": record["native"], "launch_order": launch_order}


def _finish(
    dep: Deployment,
    deadline: float,
    live: Object,
    verified: Receipt,
    exported: Receipt | None,
    *,
    activation: bool = False,
) -> Object:
    details: Object = {
        **live,
        "bindings": [r.model_dump(mode="json") for r in verified.resources],
        "pending": ["worker launch", "consumer checks"]
        if dep.request.agents
        else ["consumer checks"],
    }
    if dep.request.agents:
        assert exported is not None
        require(
            exported.resources == verified.resources,
            "changed native identities during export",
        )
        require(exported.export, "missing export reference")
        details["export"] = exported.model_dump(mode="json")["export"]
        details["mounts"] = worker_files(dep, details["export"])
        publish_workers(dep, details["mounts"])
        if any(dep.request.chat_enabled(a) for a in dep.request.agents):
            from .support_workers import publish_chat

            publish_chat(dep, details["mounts"])
    require(live == container(dep, deadline), "support replaced during provisioning")
    if dep.request.agents:
        from .support_guidance import prepare

        details["guidance"] = prepare(dep, deadline, details["mounts"])
    if activation:
        details.update(
            activation_generation=attachment_generation(dep.record),
            preparation_sha256=digest(dep.root / "preparation.json"),
        )
    receipt = dep.publish("bound", details)
    return {"receipt": str(receipt), "pending": details["pending"]}
