"""Bind a worker's managed CCCC inbox at launch and verify its live grant."""

from __future__ import annotations

import hashlib
import json
import os
import ssl
import stat
from collections.abc import Callable
from pathlib import Path

from heming.support import OPERATOR, Agent

from .deployment import Deployment, save
from .support_access import WORKER_UID
from .support_access import grant as grant_access
from .support_inputs import (
    Blocked,
    Object,
    checked_path,
    digest,
    document,
    require,
)


def stage_existing_chat(dep: Deployment) -> None:
    """Stage pre-enrolled client inputs before read-only provider checks.

    Parameters
    ----------
    dep : Deployment
        Run selected for preparation or provisioning by the host operator.
    """
    service = dep.request.services.get("cccc")
    if not (dep.request.agents and service and service.provisioning == "existing"):
        return
    for part in dep.partitions():
        if "cccc" in part.service_names:
            stage_chat_authority(part)


def stage_chat_authority(dep: Deployment) -> None:
    """Verify the selected CCCC authority before any registration mutation.

    Parameters
    ----------
    dep : Deployment
        Verified installation partition or remote provider executor.
    """
    from heming.providers.chat_keys import prepare_workers
    from heming.providers.session import Blocked as ProviderBlocked

    dep.verify_registration()
    request = dep.request
    service = request.services["cccc"]
    if service.installation_id:
        root = dep.installation / "env-mgr"
        pin_file = checked_path(root / "cccc-service.json")
        ca = checked_path(root / "cccc-ca.pem")
        for source in (pin_file, ca):
            info = source.stat()
            require(
                source.is_file()
                and info.st_uid == os.geteuid()
                and info.st_nlink == 1
                and not info.st_mode & 0o022,
                "untrusted installation CCCC identity",
            )
        pin = document(pin_file)
        require(
            pin["installation_id"] == service.installation_id
            and pin["ca_sha256"] == digest(ca)
            and all(
                pin[k] and (not getattr(service, k) or getattr(service, k) == pin[k])
                for k in ("service_id", "service_public_key")
            ),
            "foreign installation CCCC identity",
        )
        ssl.create_default_context(cafile=str(ca))
        receipt = checked_path(dep.root / "cccc-service.json")
        if not receipt.exists():
            save(receipt, pin)
        require(document(receipt) == pin, "changed CCCC installation identity")
        public = checked_path(dep.run / "run-service/config/trust")
        public.mkdir(mode=0o755, parents=True, exist_ok=True)
        public.chmod(0o755)
        destination = checked_path(public / ca.name)
        if not destination.exists():
            with destination.open("xb") as out:
                out.write(ca.read_bytes())
            destination.chmod(0o444)
        require(digest(destination) == pin["ca_sha256"], "changed CCCC installation CA")
        request = request.model_copy(
            update={
                "services": {
                    **request.services,
                    "cccc": service.model_copy(
                        update={k: pin[k] for k in ("service_id", "service_public_key")}
                    ),
                }
            }
        )
    try:
        prepare_workers(request, dep.run, dep.registration)
    except ProviderBlocked as exc:
        raise Blocked(exc.code) from None


def _selection(dep: Deployment, agent: Agent, grant: Object) -> tuple[Path, Object]:
    require(
        dep.request.chat_enabled(agent)
        and not {"token", "private_key", "protocol_version"}.intersection(grant)
        and grant.get("client_type") == "managed"
        and grant.get("registration_id") == dep.request.registration_id
        and grant.get("revision") == dep.request.revision
        and grant.get("peers") == dep.request.peers_for(agent, "cccc")
        and grant.get("endpoint") == dep.request.services["cccc"].endpoint
        and grant.get("agent_id") == grant.get("actor_id") == agent.agent_id
        and grant.get("operator") == OPERATOR
        and all(
            isinstance(grant.get(k), str) and grant[k].strip()
            for k in (
                "service_id",
                "service_public_key",
                "binding_id",
                "enrollment_id",
                "group_id",
                "group_generation",
                "actor_generation",
            )
        ),
        "invalid managed CCCC worker grant",
    )
    service = dep.request.services["cccc"]
    pins = (
        document(checked_path(dep.root / "cccc-service.json"))
        if service.installation_id
        else service.model_dump()
    )
    require(
        all(grant[k] == pins[k] for k in ("service_id", "service_public_key"))
        and (
            service.provisioning != "existing"
            or service.groups.get(str(agent.chat_group)) == grant["group_id"]
        ),
        "foreign CCCC service or group",
    )
    directory = checked_path(Path(agent.worker_dir) / ".heming")
    config = {
        key: grant[key]
        for key in (
            "service_id",
            "binding_id",
            "endpoint",
            "group_id",
            "group_generation",
            "actor_id",
            "actor_generation",
        )
    }
    if service.trust_ref and not service.relay_upstream:
        config["ca_bundle_path"] = "/opt/heming/config/trust/" + service.trust_ref
    scope = json.dumps(
        [
            dep.request.run_id,
            dep.request.revision,
            grant["enrollment_id"],
            grant["service_public_key"],
            config,
        ],
        sort_keys=True,
    )
    instance = "cccc-" + hashlib.sha256(scope.encode()).hexdigest()[:16]
    plugin = {
        "implementation": "cccc",
        "credential_ref": {
            "file": str(dep.run / "worker-runtime" / "cccc" / f"{agent.agent_id}.json")
        },
        "config": {**config, "delivery": {"transport": "push", "push_policy": "asap"}},
    }
    return checked_path(directory / "cccc-plugins.json"), {
        "schema_version": 1,
        "gateway": {"plugins": {instance: plugin}},
    }


def prepare_chat(dep: Deployment, agent: Agent, grant: Object) -> None:
    """Prepare a non-secret plugin selection for the installed Houmao launch CLI.

    Parameters
    ----------
    dep : Deployment
        Verified deployment.
    agent : Agent
        Selected worker agent.
    grant : dict
        Private CCCC grant exported for ``agent``.
    """
    path, selection = _selection(dep, agent, grant)
    if path.exists():
        require(document(path) == selection, "stale CCCC plugin selection")
    else:
        save(path, selection)
    grant_access(path, dep.record.get("worker_uid", WORKER_UID), 4)


_WINDOW = r"""
socket="$1"
session="$2"
shift 2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unset TMUX TMUX_PANE
done_key="heming-cccc-${work##*/}"
tmux -S "$socket" new-window -d -t "=$session:" -e "HOUMAO_GLOBAL_REGISTRY_DIR=$HOUMAO_GLOBAL_REGISTRY_DIR" \
  sh -c 'work=$1; key=$2; shift 2
         "$@" > "$work/out" && touch "$work/ok"
         tmux wait-for -S "$key"' sh "$work" "$done_key" "$@"
timeout 25 tmux -S "$socket" wait-for "$done_key"
test -e "$work/ok"
cat "$work/out"
"""

_DENIAL = """
import http.client,sys,urllib.parse,ssl
url=urllib.parse.urlsplit(sys.argv[1])
client=http.client.HTTPSConnection if url.scheme=='https' else http.client.HTTPConnection
options={"context":ssl.create_default_context(cafile=sys.argv[2])} if sys.argv[2] else {}
for method,path in (
    ("POST","/v1/cccc/admin-challenge"),
    ("GET","/v1/cccc/admin/status"),
    ("GET","/v1/cccc/admin/clients"),
    ("POST","/v1/cccc/admin/bindings"),
    ("GET","/api/v1/health"),
    ("GET","/api/v1/groups"),
    ("GET","/v1/cccc/rpc"),
):
    conn=client(url.hostname,url.port,timeout=5,**options)
    conn.request(method,url.path.rstrip('/')+path)
    if conn.getresponse().status not in (403,404,405): sys.exit(1)
    conn.close()
print("denied")
"""


def managed_prefix(row: Object) -> list[str]:
    """Select the owning Houmao context for a verified worker probe.

    Parameters
    ----------
    row : dict
        Host launch receipt with the verified session or native manifest.

    Returns
    -------
    list of str
        Arguments preceding a public self-discovery command.
    """
    if "tmux_session" in row or "tmux_socket" in row:
        require(
            isinstance(row.get("tmux_socket"), str)
            and row["tmux_socket"].startswith("/")
            and isinstance(row.get("tmux_session"), str)
            and row["tmux_session"],
            "missing managed tmux binding",
        )
        return [
            "sh",
            "-ec",
            _WINDOW,
            "sh",
            row["tmux_socket"],
            row["tmux_session"],
        ]
    require(row.get("manifest_path"), "missing managed worker locator")
    return ["env", f"HOUMAO_MANIFEST_PATH={checked_path(row['manifest_path'])}"]


def inspect_chat(
    dep: Deployment,
    agent: Agent,
    grant: Object,
    row: Object,
    run: Callable[..., bytes],
    native: list[str],
    attach: bool,
) -> None:
    """Inspect one connected inbox through the worker's public native commands.

    Parameters
    ----------
    dep : Deployment
        Active deployment.
    agent : Agent
        Selected worker.
    grant : dict
        Verified CCCC grant (updated with ``gateway_incarnation``).
    row : dict
        Accepted launch receipt.
    run : callable
        Worker command executor.
    native : list of str
        Scoped Houmao agent command prefix.
    attach : bool
        Attachment mode indicator (inspection is read-only in both modes).
    """
    del attach
    path, selection = _selection(dep, agent, grant)
    instance = next(iter(selection["gateway"]["plugins"]))
    require(
        row["native_id"] == agent.agent_id
        and native[-2:] == ["--agent-id", row["native_id"]]
        and document(path) == selection
        and run("sha256sum", str(path)).decode().split()[0] == digest(path),
        "foreign CCCC owner or plugin selection",
    )
    credential = selection["gateway"]["plugins"][instance]["credential_ref"]["file"]
    require(
        run("stat", "-c", "%u:%f:%h", credential).decode().strip()
        == f"{dep.record.get('worker_uid', WORKER_UID)}:{stat.S_IFREG | 0o600:x}:1"
        and run("sha256sum", credential).split()[0]
        == digest(
            checked_path(dep.run / "run-service/config/cccc" / f"{agent.agent_id}.json")
        ).encode(),
        "managed CCCC credential mismatch",
    )
    cli = ["houmao-mgr", "--print-json", "agents", "self"]
    help_text = run(*cli, "chat", "--help").decode()
    require(
        all(name in help_text.split() for name in ("inbox", "get-body", "mark-read")),
        "missing managed CCCC commands",
    )
    require(
        run(
            "python3",
            "-IBc",
            _DENIAL,
            grant["endpoint"],
            selection["gateway"]["plugins"][instance]["config"].get(
                "ca_bundle_path", ""
            ),
        ).strip()
        == b"denied",
        "unrestricted CCCC endpoint",
    )
    prefix = managed_prefix(row)

    def inspect(*args: str) -> Object:
        data = json.loads(run(*prefix, *cli, *args))
        require(isinstance(data, dict), "managed CCCC response")
        return data

    needed = {
        "inbox",
        "messages",
        "history",
        "messages/{handle}/body",
        "messages/{handle}/read",
    }
    binding = None
    target = None
    continuation: list[str] = []
    for _ in range(8):
        page = inspect("capabilities", "--limit", "100", *continuation)
        target = target or page.get("target")
        require(
            page.get("gateway_mode") == "managed"
            and target
            and target == page.get("target")
            and target["owner"]["agent_id"] == row["native_id"]
            and target["owner"].get("context_id") == row["context_id"]
            and target.get("incarnation"),
            "foreign CCCC gateway",
        )
        for operation in page["operations"]:
            if "/chat/" not in (operation.get("path") or ""):
                continue
            binding = binding or operation.get("binding_id")
            require(
                operation.get("instance") == instance
                and binding
                and operation["binding_id"] == binding
                and operation["readiness"] == "ready",
                "stale or disconnected CCCC instance",
            )
            needed.discard(
                operation["path"].removeprefix(f"/v1/plugins/{instance}/chat/")
            )
        if not page.get("next_cursor"):
            break
        continuation = ["--cursor", page["next_cursor"]]
    else:
        require(False, "unbounded CCCC capabilities")
    require(not needed, "missing managed CCCC inbox capabilities")
    inbox = inspect("chat", "--instance", instance, "inbox", "--limit", "1")
    require(isinstance(inbox.get("messages"), list), "unavailable managed CCCC inbox")
    require(target and target["incarnation"], "unverified CCCC notification owner")
    assert target
    grant["gateway_incarnation"] = target["incarnation"]
