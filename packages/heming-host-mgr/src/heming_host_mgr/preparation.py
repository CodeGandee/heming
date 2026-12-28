"""External operator preparation of unlaunched Heming fleet materials."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from uuid import uuid4

from heming.fleet.common import inventory, verify_inventory
from heming.mgr.sockets import operator_acl
from heming.mgr.web_proxy import PROXY_ENV
from heming.support import Receipt

from .containers import docker, docker_environment
from .deployment import Deployment, save
from .support_access import grant
from .support_gateway import prepare_chat, stage_existing_chat
from .support_inputs import Blocked, Object, checked_path, digest, document, require
from .support_peers import RunNetwork
from .support_services import _cli, _remaining, container


def _materials(dep: Deployment) -> Object:
    """Bind the host receipt to the actual installed inputs and declared resources."""
    rev = dep.request.revision
    root = dep.run / "instantiation"
    runtime = document(checked_path(dep.record["target"]))
    result: Object = {
        "schema_version": 1,
        "run_id": dep.request.run_id,
        "registration": dep.request.registration_id,
        "revision": rev,
        "generation": dep.record["generation"],
        "members": [a.agent_id for a in dep.request.agents],
        "providers": {},
        "image": runtime.get("worker_image"),
        "python_bindings": dep.record.get("python_bindings"),
    }
    for part in dep.partitions():
        part.verify_registration()
        path = checked_path(part.registration / "env-mgr/prepared.json")
        require(not path.stat().st_mode & 0o077, "provider preparation permissions")
        result["providers"][",".join(sorted(part.service_names))] = digest(path)
    if dep.request.agents:
        require(
            checked_path(runtime["instantiation"]) == root,
            "missing fleet instantiation",
        )
        verify_inventory(dep.run / "inputs")
        result["materials"] = inventory(root)
        result["launch_order"] = document(checked_path(root / "launch.yaml"))[
            "launch_order"
        ]
        result["required_tools"] = [
            "git",
            "houmao-mgr",
            "pixi",
            "heming-fleet-mgr",
            "heming-run-mgr",
        ]
        result["model_relay_refs"] = runtime.get("model_relay_refs", [])
        result["manifest"] = digest(root / "provenance/manifest.yaml")
        result["plan"] = digest(dep.run / "run-service/registration.json")
    return result


def _launch_inputs(dep: Deployment, runtime: Object) -> Object:
    checkouts: Object = {}
    expected_clone = dep.request.bound_clone()
    for part in dep.partitions():
        part.verify_registration()
        path = checked_path(part.registration / "env-mgr/prepared.json")
        require(
            path.is_file() and not path.stat().st_mode & 0o077,
            "private preparation required",
        )
        record = json.loads(path.read_bytes())
        require(
            record["scope"]
            == {
                "version": 2,
                "registration": dep.request.registration_id,
                "generation": dep.record["generation"],
                "members": [a.agent_id for a in dep.request.agents],
                "revision": dep.request.revision,
                "services": sorted(part.service_names),
            },
            "foreign provider preparation",
        )
        for a in dep.request.agents:
            source = record["files"][a.agent_id]
            if "cccc" in part.service_names and dep.request.chat_enabled(a):
                from heming.providers.chat_keys import validate_descriptor
                from heming.providers.session import Blocked as EnrollmentError

                public = document(
                    checked_path(part.registration / "env-mgr/cccc-public.json")
                )
                selection = source["chat.json"]
                service = dep.request.services["cccc"]
                pin = (
                    document(checked_path(dep.root / "cccc-service.json"))
                    if service.installation_id
                    else service.model_dump()
                )
                try:
                    validate_descriptor(
                        selection["descriptor"],
                        a.agent_id,
                        selection["group_id"],
                        pin,
                        public["keys"][a.agent_id],
                    )
                except EnrollmentError as exc:
                    raise Blocked(exc.code) from None
                require(
                    all(
                        selection[k] == v
                        for k, v in selection["descriptor"]["binding"].items()
                    )
                    and selection["enrollment_id"]
                    == selection["descriptor"]["enrollment_id"]
                    and public["revision"] == dep.request.revision
                    and public["registration_id"] == dep.request.registration_id,
                    "foreign CCCC enrollment",
                )
                prepare_chat(dep, a, selection)
            if {"forgejo", "git"} & part.service_names:
                require(
                    source["git.json"]["branch"] == a.ref
                    and (
                        not expected_clone
                        or source["git.json"]["url"] == expected_clone
                    ),
                    "unverified worker branch or repository",
                )
                checkouts[a.agent_id] = {
                    k: source[k] for k in ("git.json", "git-credential.json")
                }
    return {
        "registration": dep.request.registration_id,
        "run_id": dep.request.run_id,
        "seed": dep.request.seed.commit
        if dep.request.seed
        else (
            dep.request.services["git"].seed_commit
            if "git" in dep.request.services
            else None
        ),
        "checkouts": checkouts,
        "model_relay_refs": runtime.get("model_relay_refs", []),
    }


def _native_access(run: Path, uid: int, *, private: bool = False) -> None:
    for root in (run / "inputs", run / "instantiation"):
        grant(checked_path(root), uid, 5)
        for directory, dirs, files in os.walk(root):
            path = checked_path(directory)
            if path == run / "instantiation":
                dirs[:] = [d for d in dirs if d != "houmao"]
            for name in dirs + files:
                item = checked_path(path / name)
                if item.stat().st_uid == os.geteuid():
                    grant(item, uid, 5 if item.is_dir() else 4)
    if private:
        return
    project = checked_path(run / "instantiation/houmao")
    project.mkdir(mode=0o700, exist_ok=True)
    grant(project, uid, 7)
    record = checked_path(run / "instantiation/provenance")
    grant(record, uid, 7)
    os.setxattr(record, "system.posix_acl_default", operator_acl(7, {os.geteuid(): 5}))


def _prepare_args(
    dep: Deployment, plan: Object, member: Object | None = None
) -> list[str]:
    uid, gid = (
        (member["uid"], member["gid"])
        if member
        else (dep.record["worker_uid"], dep.record["worker_gid"])
    )
    args = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user",
        f"{uid}:{gid}",
        "--network",
        plan["network"],
        "--entrypoint",
        "/usr/local/bin/heming-fleet-mgr",
    ]
    for key in sorted(PROXY_ENV):
        args.extend(["--env", key])
    environment = dict(plan["worker_environment"])
    if member:
        environment.update(
            HOME=member["home"],
            USER=member["name"],
            LOGNAME=member["name"],
            HOUMAO_GLOBAL_REGISTRY_DIR=member["registry"],
        )
        for group in member["groups"]:
            args.extend(["--group-add", str(group)])
    for key, value in environment.items():
        args.extend(["--env", f"{key}={value}"])
    inputs: list[Object] = [
        *plan["mounts"],
        {
            "source": str(dep.run / "run-service/config/capabilities.json"),
            "target": "/opt/heming/config/capabilities.json",
            "read_only": True,
        },
    ]
    if member:
        # Do not bind another checkout, registry or prefix during preparation.
        inputs = [
            item
            for item in inputs
            if item["target"] in {member["cwd"], "/opt/heming/config/capabilities.json"}
        ]
        native = Path(member["project"]).parent
        for source in (dep.run / "inputs", dep.run / "instantiation", native):
            inputs.append(
                {
                    "source": str(source),
                    "target": str(source),
                    "read_only": source != native,
                }
            )
        for kind in ("passwd", "group"):
            inputs.append(
                {
                    "source": str(dep.run / "run-service/accounts" / kind),
                    "target": "/etc/" + kind,
                    "read_only": True,
                }
            )
    if dep.record.get("worker_trust") or (
        "cccc" in dep.request.services and dep.request.services["cccc"].trust_ref
    ):
        inputs.append(
            {
                "source": str(dep.run / "run-service/config/trust"),
                "target": "/opt/heming/config/trust",
                "read_only": True,
            }
        )
    for item in inputs:
        src = checked_path(item["source"])
        target = item["target"]
        protected = dep.run / "guidance"
        require(
            not src.is_relative_to(protected) and not protected.is_relative_to(src),
            "protected guidance overlaps a preparation mount",
        )
        require(
            src.exists() and "," not in str(src) and "," not in target,
            "invalid preparation mount",
        )
        readonly = ",readonly" if item["read_only"] else ""
        args.extend(["--mount", f"type=bind,src={src},dst={target}{readonly}"])
    return [
        *args,
        plan["image"],
        "--json",
        "instantiate",
        "prepare",
        "--source",
        str(dep.run / "instantiation"),
        "--deployment-stdin",
    ]


def _native(dep: Deployment, deadline: float) -> Object:
    from .support_workers import worker_plan

    runtime = document(checked_path(dep.record["target"]))
    require(
        runtime.get("instantiation") == str(dep.run / "instantiation"),
        "fleet preparation required",
    )
    plan = worker_plan(dep, deadline)
    handoff = _launch_inputs(dep, runtime)
    network = RunNetwork(docker, document(checked_path(plan["plan"])))
    members = dep.record["worker_accounts"]["members"]
    try:
        network.connect()
        if not members:
            _native_access(dep.run, dep.record["worker_uid"])
            return _prepare_native(dep, plan, handoff, deadline)
        aggregate: Object = {
            "active_agents": 0,
            "profiles": {},
            "generations": {},
            "checkouts": {},
        }
        for aid, member in members.items():
            _native_access(dep.run, member["uid"], private=True)
            scoped = {
                **handoff,
                "member": aid,
                "checkouts": {aid: handoff["checkouts"][aid]}
                if handoff["checkouts"]
                else {},
            }
            native = _prepare_native(dep, plan, scoped, deadline, member)
            aggregate["profiles"].update(native["profiles"])
            aggregate["generations"][aid] = native["generation"]
            aggregate["checkouts"].update(native["checkouts"])
        return aggregate
    finally:
        network.disconnect()


def _prepare_native(
    dep: Deployment,
    plan: Object,
    handoff: Object,
    deadline: float,
    member: Object | None = None,
) -> Object:
    result = subprocess.run(
        _prepare_args(dep, plan, member),
        env=docker_environment(),
        capture_output=True,
        input=json.dumps(handoff).encode(),
        timeout=_remaining(deadline),
        check=False,
    )
    if result.returncode:
        try:
            error = json.loads(result.stderr)
        except (UnicodeError, ValueError):
            error = None
        if (
            isinstance(error, dict)
            and error.keys() == {"error"}
            and isinstance(error["error"], str)
            and len(error["error"]) <= 512
        ):
            raise Blocked("worker preparation failed: " + error["error"])
        raise Blocked(f"worker preparation process failed (exit {result.returncode})")
    native: Object = json.loads(result.stdout)
    roster = {handoff["member"]} if member else {a.agent_id for a in dep.request.agents}
    require(
        native["active_agents"] == 0
        and native["generation"]
        and {row["agent_name"] for row in native["profiles"].values()} == roster
        and len(native["profiles"]) == len(roster),
        "prepared native roster",
    )
    if member:
        return native
    manifest = document(
        checked_path(dep.run / "instantiation/provenance/manifest.yaml")
    )["prepare"]
    require(
        manifest["generation"] == native["generation"] and manifest["state"] == "ready",
        "incomplete native generation",
    )
    native["tool_version"] = manifest["tool_version"]
    return native


def _bindings(reply: Receipt) -> list[Object]:
    return [r.model_dump(mode="json") for r in reply.resources]


def prepare(dep: Deployment, deadline: float) -> Object:
    """Prepare provider resources and the mounted project without a running fleet.

    Parameters
    ----------
    dep : Deployment
        Staged host deployment.
    deadline : float
        Absolute operation deadline in monotonic seconds.

    Returns
    -------
    dict of str to Any
        Preparation receipt path, pending steps, and timing breakdown.
    """
    begin = time.monotonic()
    require(not dep.teardown_only, "teardown-only deployment")
    require(
        not checked_path(dep.record["container_receipt"]).exists(),
        "prepare before deployment",
    )
    require(not (dep.root / "controller.json").exists(), "wave already recorded")
    live = container(dep, deadline)
    stage_existing_chat(dep)
    _cli(dep, deadline, "doctor")
    verified = _cli(dep, deadline, "prepare")
    middle = time.monotonic()
    native = _native(dep, deadline) if dep.request.agents else {}
    require(live == container(dep, deadline), "support replaced during preparation")
    details = {
        "scope": _materials(dep),
        "support": live,
        "bindings": _bindings(verified),
        "native": native,
        "pending": ["live verification", "final export"],
        "durations_s": {
            "providers": middle - begin,
            "native": time.monotonic() - middle,
            "total": time.monotonic() - begin,
        },
    }
    path = checked_path(dep.root / "preparation.json")
    pending = dep.root / ("." + uuid4().hex)
    save(pending, details)
    pending.replace(path)
    return {
        "receipt": str(path),
        "pending": details["pending"],
        "durations_s": details["durations_s"],
    }


def prepared(dep: Deployment, live: Object) -> Object:
    """Check private preparation evidence against the current deployment.

    Parameters
    ----------
    dep : Deployment
        Current registration.
    live : dict
        Verified support installations snapshot.

    Returns
    -------
    dict of str to Any
        Validated preparation record.
    """
    path = checked_path(dep.root / "preparation.json")
    require(
        path.is_file() and not path.stat().st_mode & 0o077,
        "run support prepare before startup",
    )
    record: Object = json.loads(path.read_bytes())
    require(record["support"] == live, "support changed since preparation")
    require(record["scope"] == _materials(dep), "stale preparation materials")
    return record


def verify_activation(record: Object, reply: Receipt) -> None:
    """Reject a different set of prepared identities in a live activation.

    Parameters
    ----------
    record : dict
        Host preparation receipt.
    reply : Receipt
        Live provider activation receipt.
    """
    current = _bindings(reply)
    require(
        all(item in current for item in record["bindings"]),
        "prepared resource identity changed",
    )
