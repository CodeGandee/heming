"""External operator actions for isolated run containers."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Annotated, Any, Literal, Self
from uuid import uuid4

import click
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from heming.commands import PublicError
from heming.mgr.web_proxy import HANDOFF_BYTES, PROXY_ENV, PROXY_VALUE_BYTES
from heming.plugins.tasks import TaskRuntimeSpec
from heming.support_installation import ENV_PREFIX

from .role_plan import (
    ENTRY_PATH,
    STATE_PATH,
    TASK_PATH,
    Bind,
    Role,
    RolePlan,
    ServiceLayout,
    check_roles,
    role_directory,
)
from .websearch_state import WEBSEARCH_TARGET, WebsearchBinding, verify_state

type Document = dict[str, Any]
type Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")]

CAPABILITIES = ("SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "KILL")


class Registration(BaseModel):
    """Sealed isolated run-container contract verified on create and inspection."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    version: Literal["v2"]
    fleet_id: Identifier
    run_id: Identifier
    worker_uid: int = Field(gt=0)
    service_uid: int = Field(gt=0)
    network: Identifier
    support_digest: str
    roles: dict[Role, RolePlan]
    exchange: str
    task_runtime: TaskRuntimeSpec
    task_revision: str = Field(min_length=1)
    worker_accounts: Document
    participation: Document | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    @model_validator(mode="after")
    def _validate(self) -> Self:
        check_roles(
            self.roles, self.task_runtime, self.worker_uid, self.worker_accounts
        )
        if bool(self.task_runtime.external) != bool(self.participation):
            raise ValueError("invalid service participation")
        if self.participation:
            from .service_enrollment import validate_pin

            validate_pin(
                self.participation, self.task_runtime, self.task_revision, self.mounts
            )
        elif ENTRY_PATH in self.mounts:
            raise ValueError("unexpected participant path")
        if self.roles["agent"].uid != self.service_uid:
            raise ValueError("wrong service uid")
        return self

    @property
    def mounts(self) -> dict[str, Bind]:
        """Return only the agent role's mounts for the private launch handoff."""
        return self.roles["agent"].mounts

    websearch_binding: WebsearchBinding | None = None
    python_projects: dict[str, str] = Field(default_factory=dict)
    extensions: dict[str, Any] = Field(default_factory=dict)


def fingerprint(data: object) -> str:
    """Compute a deterministic canonical JSON SHA-256 hex digest.

    Parameters
    ----------
    data : object
        JSON-serializable value.

    Returns
    -------
    str
        Lowercase 64-character SHA-256 hex digest.
    """
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
            "utf-8"
        )
    ).hexdigest()


def read_object(raw: bytes | str) -> Document:
    """Parse a JSON object strictly without duplicate keys or NaN/Infinity.

    Parameters
    ----------
    raw : bytes or str
        JSON input text or bytes.

    Returns
    -------
    dict of str to Any
        Decoded JSON mapping.
    """

    def _no_duplicates(pairs: list[tuple[str, Any]]) -> Document:
        result: Document = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    parsed = json.loads(
        text,
        object_pairs_hook=_no_duplicates,
        parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)),
    )
    if not isinstance(parsed, dict):
        raise TypeError("expected JSON object")
    return parsed


def parse_contract[M: BaseModel](model: type[M], data: object) -> M:
    """Validate ``data`` against a strict Pydantic contract model."""
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise ValueError(f"invalid {model.__name__} contract") from exc


def docker_environment() -> dict[str, str]:
    """Return a clean local Docker CLI environment without ambient overrides."""
    blocked = set(PROXY_ENV)
    return {
        key: value
        for key, value in os.environ.items()
        if key not in blocked
        and not key.startswith(
            (ENV_PREFIX, "COMPOSE_", "DOCKER_HOST", "DOCKER_CONTEXT")
        )
    }


def inspect_container(container_id: str) -> Document | None:
    """Inspect a single local container by ID, returning ``None`` if absent."""
    result = subprocess.run(
        ["docker", "inspect", container_id],
        env=docker_environment(),
        text=True,
        check=False,
        capture_output=True,
        timeout=30,
    )
    if result.returncode != 0:
        return None
    try:
        rows = json.loads(result.stdout)
    except ValueError:
        return None
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        return None
    return rows[0]


def run_tmpfs(reg: Registration | ServiceLayout, role: str = "agent") -> dict[str, str]:
    """Return the read-only container's standard writable tmpfs mounts."""
    mounts = {"/tmp": "rw,nosuid,nodev"}
    if role == "agent" and isinstance(reg, Registration):
        mounts["/run/heming-init"] = (
            f"rw,nosuid,nodev,mode=0710,uid=0,gid={reg.service_uid}"
        )
    return mounts


def check_proxy_isolation(config: Document) -> None:
    """Reject ambient proxy environment variables inside an isolated run container."""
    env_entries = config.get("Env") or []
    for entry in env_entries:
        key, _, val = str(entry).partition("=")
        if key in PROXY_ENV and val:
            raise ValueError(f"ambient proxy variable forbidden: {key}")


def _mount_pair(value: tuple[str, bool] | list[Any]) -> tuple[str, bool]:
    if (
        len(value) != 2
        or not isinstance(value[0], str)
        or not isinstance(value[1], bool)
    ):
        raise ValueError("invalid mount specification")
    return value[0], value[1]


def _capabilities_match(host: Document, role: str) -> bool:
    """Docker may prefix individual additions with CAP_ during inspection."""
    if host.get("CapDrop") != ["ALL"]:
        return False
    added = host.get("CapAdd")
    if added is None:
        return role != "agent"
    if not isinstance(added, list) or not all(isinstance(name, str) for name in added):
        return False
    expected = set(CAPABILITIES) if role == "agent" else set()
    return {name.removeprefix("CAP_") for name in added} == expected


def device_projection(reg: Registration | ServiceLayout, role: str) -> Document | None:
    """Load the approved backend's exact device request for this sealed consumer."""
    from heming.plugins import EP_RESOURCES, managed_registry

    placement = (reg.roles[role].resource or {}).get("placement", {})
    if not placement.get("device_ids"):
        return None
    if isinstance(reg, ServiceLayout):
        raise TypeError("service device projection")
    kind = placement["kind"]
    refs = [
        r
        for r in reg.task_runtime.extensions
        if r.group == EP_RESOURCES and r.name == kind and not r.members
    ]
    if role != "agent" or len(refs) != 1:
        raise ValueError("unapproved device projection")
    plugin = managed_registry(refs, groups=[EP_RESOURCES]).get_resource_backend(kind)
    project = getattr(plugin, "device_projection_v1", None)
    if not project:
        raise ValueError("missing device projection interface")
    result: Document = project(placement["device_ids"])
    return result


def verify_visible(reg: Registration, role: str, container_id: str) -> None:
    """Check the physical view as each worker account before granting access."""
    from heming.accounts import worker_uids

    if view := device_projection(reg, role):
        for uid in set(
            worker_uids(
                {"worker_uid": reg.worker_uid, "worker_accounts": reg.worker_accounts}
            )
        ):
            actual = docker(
                "exec",
                "--user",
                f"{uid}:{reg.worker_uid}",
                container_id,
                *view["probe"],
            ).splitlines()
            if sorted(actual) != sorted(view["request"]["DeviceIDs"]):
                raise ValueError("worker device identity drift")


def _owner_labels(reg: Registration | ServiceLayout) -> dict[str, str]:
    if isinstance(reg, ServiceLayout):
        return {"deployment": "service-v1"}
    return {"run": reg.run_id, "fleet": reg.fleet_id}


def validate_container(
    obj: Document,
    reg: Registration | ServiceLayout,
    name: str,
    generation: int,
    *,
    role: str = "agent",
) -> None:
    """Verify container labels, hardening flags, mounts, and proxy isolation.

    Parameters
    ----------
    obj : dict
        Result of ``docker inspect`` for the container.
    reg : Registration
        Expected sealed registration contract.
    name : str
        Registration identifier.
    generation : int
        Expected positive generation number.
    """
    plan = reg.roles[role]
    cfg = obj["Config"]
    host = obj["HostConfig"]
    labels = cfg.get("Labels") or {}
    projection = device_projection(reg, role)
    expected_requests = [projection["request"]] if projection else []
    if (host.get("DeviceRequests") or []) != expected_requests or host.get(
        "DeviceCgroupRules"
    ):
        raise ValueError("container device request drift")
    if (
        labels.get("heming.role") != role
        or labels.get("heming.registration") != name
        or labels.get("heming.generation") != str(generation)
        or any(labels.get("heming." + k) != v for k, v in _owner_labels(reg).items())
    ):
        raise ValueError("container label mismatch")
    if (
        not host.get("ReadonlyRootfs")
        or host.get("Privileged")
        or set(host.get("SecurityOpt") or [])
        not in ({"no-new-privileges"}, {"no-new-privileges=true"})
        or cfg.get("Image") != plan.image
        or (plan.image.startswith("sha256:") and obj["Image"] != plan.image)
        or (role != "agent" and cfg.get("User") != f"{plan.uid}:{plan.uid}")
        or (role == "agent" and cfg.get("User", "") not in ("", "0", "root", "0:0"))
        or host.get("Memory") != plan.memory_mb * 1024 * 1024
        or host.get("NanoCpus") != plan.cpus * 10**9
        or host.get("PidsLimit") != plan.pids
        or host.get("Tmpfs") != run_tmpfs(reg, role)
        or not _capabilities_match(host, role)
        or any(
            host.get(k)
            for k in (
                "Devices",
                "PortBindings",
                "Binds",
                "VolumesFrom",
                "GroupAdd",
                "Links",
                "PublishAllPorts",
            )
        )
        or any(
            host.get(k) not in (None, "", "private")
            for k in ("PidMode", "IpcMode", "UTSMode")
        )
        or host.get("NetworkMode") != reg.network
        or any(
            m["Type"] != "bind" or m.get("Propagation", "rprivate") != "rprivate"
            for m in obj.get("Mounts", [])
        )
    ):
        raise ValueError("container hardening mismatch")
    check_proxy_isolation(cfg)
    expected_mounts = {dest: _mount_pair(spec) for dest, spec in plan.mounts.items()}
    actual_mounts = {
        m["Destination"]: (m["Source"], not m["RW"])
        for m in obj.get("Mounts", [])
        if m.get("Type") == "bind"
    }
    if actual_mounts != expected_mounts:
        raise ValueError("container bind mount drift")


def docker(*args: str) -> str:
    """Run an explicit local operator Docker action with bounded command time."""
    command = ["docker", args[0]]
    if args[0] in {"create", "run"}:
        for key in sorted(PROXY_ENV):
            command.extend(["--env", key])
    result = subprocess.run(
        [*command, *args[1:]],
        env=docker_environment(),
        text=True,
        check=False,
        capture_output=True,
        timeout=60,
    )
    if result.returncode:
        raise ValueError("deployment operation failed")
    return result.stdout.strip()


def create_args(
    reg: Registration | ServiceLayout,
    registration: str,
    generation: int,
    *,
    role: str = "agent",
    extra_args: list[str] | None = None,
) -> list[str]:
    """Build one read-only isolated run container creation argument vector.

    Parameters
    ----------
    reg : Registration
        Sealed run registration specifying image, network, UIDs, and mounts.
    registration : str
        Registration identifier.
    generation : int
        Positive container generation number.
    extra_args : list of str or None, optional
        Rejected. Host resource access uses a scoped service attachment.

    Returns
    -------
    list of str
        Argument list beginning with ``"create"`` and ending with the pinned role image.
    """
    if extra_args:
        raise ValueError("unapproved Docker arguments")
    plan = reg.roles[role]
    if role == "agent":
        from .support_inputs import digest

        for dest, expected in plan.account_files.items():
            file = Path(plan.mounts[dest][0])
            info = file.stat()
            if (
                info.st_uid != os.geteuid()
                or info.st_nlink != 1
                or info.st_mode & 0o022
                or digest(file) != expected
            ):
                raise ValueError("changed account inventory")
    if plan.state_identity is not None:
        state = Path(plan.mounts[STATE_PATH if role != "agent" else "/run/heming"][0])
        role_directory(state, plan.uid, 7, create=False)
        info = state.stat()
        if plan.state_identity != [info.st_dev, info.st_ino]:
            raise ValueError("changed task store")
    if TASK_PATH in plan.mounts:
        role_directory(Path(plan.mounts[TASK_PATH][0]), plan.uid, 5, create=False)
    argv = [
        "create",
        "--network-alias",
        "heming-" + role,
        "--cpus",
        str(plan.cpus),
        "--memory",
        str(plan.memory_mb) + "m",
        "--pids-limit",
        str(plan.pids),
        "--network",
        reg.network,
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
    ]
    if projection := device_projection(reg, role):
        argv.extend(projection["args"])
    for directory, options in run_tmpfs(reg, role).items():
        argv.extend(["--tmpfs", f"{directory}:{options}"])
    if role == "agent":
        for cap in CAPABILITIES:
            argv.extend(["--cap-add", cap])
    else:
        argv.extend(["--user", f"{plan.uid}:{plan.uid}"])
    for key, value in {
        "registration": registration,
        "generation": str(generation),
        "role": role,
        **_owner_labels(reg),
    }.items():
        argv.extend(["--label", f"heming.{key}={value}"])
    for dest, spec in plan.mounts.items():
        src, ro = _mount_pair(spec)
        path = Path(src)
        if (
            path.resolve(strict=True) != path
            or path.is_socket()
            or any((parent / ".git").exists() for parent in (path, *path.parents))
            or any(
                (path / prohibited).exists()
                and not (
                    prohibited == "admin.sock"
                    and dest == "/run/heming/private"
                    and (path / prohibited).is_socket()
                    and not (path / prohibited).is_symlink()
                    and isinstance(reg, Registration)
                    and (path / prohibited).stat().st_uid == reg.service_uid
                )
                for prohibited in (
                    "scripts",
                    "docker.sock",
                    "admin.sock",
                    "packages",
                    "fleets",
                )
            )
        ):
            raise ValueError("unsafe host bind")
        argv.extend(
            ["--mount", f"type=bind,src={src},dst={dest}" + (",readonly" if ro else "")]
        )
    return [*argv, plan.image]


def verified(record: Document, generation: int) -> Document:
    """Verify the operator's pinned target independently of daemon availability."""
    if generation != record["generation"]:
        raise ValueError("stale selection")
    obj = inspect_container(record["container_id"])
    if not obj:
        raise ValueError("absent container")
    labels = obj["Config"]["Labels"]
    if (
        obj["Id"] != record["container_id"]
        or labels.get("heming.role") != record["role"]
        or labels.get("heming.registration") != record["registration"]
        or labels.get("heming.generation") != str(generation)
    ):
        raise ValueError("foreign target")
    if record.get("started_at") and obj["State"]["StartedAt"] != record["started_at"]:
        raise ValueError("stale start identity")
    return obj


def save(path: Path, data: Document) -> None:
    """Retain the target identity outside the run across process loss."""
    tmp = path.with_name(f".{path.name}.{uuid4().hex}.new")
    with tmp.open("x", encoding="utf-8") as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(data, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    tmp.replace(path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _attachment(reg: Registration, name: str, generation: int) -> bool:
    """Bind the generation and return its private websearch handoff requirement."""
    mount_raw = reg.mounts.get("/opt/heming/config")
    if not mount_raw:
        if reg.websearch_binding:
            raise ValueError("missing websearch launch settings")
        return False
    mount_src, mount_ro = _mount_pair(mount_raw)
    config = Path(mount_src)
    if (
        not mount_ro
        or config.stat().st_uid != os.geteuid()
        or config.stat().st_mode & 0o022
    ):
        raise ValueError("untrusted launch directory")
    init = config / "init.json"
    if init.resolve(strict=True) != init:
        raise ValueError("unsafe launch settings")
    original = json.loads(init.read_bytes())
    handoff = original["websearch_proxy_handoff"]
    if (
        type(handoff) is not bool
        or original["registration"] != name
        or generation < original["generation"]
        or handoff != bool(reg.websearch_binding)
    ):
        raise ValueError("stale launch settings")
    if reg.websearch_binding:
        ws_src, _ = _mount_pair(reg.mounts[WEBSEARCH_TARGET])
        verify_state(Path(ws_src), reg.websearch_binding)
    if not handoff and not (config / "private/manager.json").is_file():
        return False
    path = config / "attachment.json"
    if path.is_symlink():
        raise ValueError("unsafe attachment path")
    if path.exists():
        previous = json.loads(path.read_bytes())
        if previous["registration"] != name or previous["generation"] not in {
            generation - 1,
            generation,
        }:
            raise ValueError("stale attachment record")
    save(path, {"version": 1, "registration": name, "generation": generation})
    path.chmod(0o644)
    return handoff


class HandoffError(ValueError):
    """The current generation has no confirmed private launch environment."""


def _websearch_input(record: Document) -> bytes | None:
    """Capture only this start's allowlisted proxy values, including an empty map."""
    required, delivered = (
        record["websearch_proxy_handoff"],
        record["websearch_proxy_delivered"],
    )
    if type(required) is not bool or type(delivered) is not bool:
        raise HandoffError
    if not required or delivered:
        return None
    environment = {
        key: os.environ[key] for key in sorted(PROXY_ENV) if key in os.environ
    }
    try:
        if any(len(v.encode()) > PROXY_VALUE_BYTES for v in environment.values()):
            raise HandoffError
    except UnicodeError:
        raise HandoffError from None
    envelope = json.dumps(
        {
            "registration": record["registration"],
            "generation": record["generation"],
            "environment": environment,
        },
        separators=(",", ":"),
    ).encode("ascii")
    if len(envelope) > HANDOFF_BYTES:
        raise HandoffError
    return envelope


def _deliver_websearch(record: Document, envelope: bytes) -> None:
    """Retry the identical proxy snapshot during init startup or after a lost reply."""
    command = [
        "docker",
        "exec",
        "-i",
        "--user",
        "0",
        record["container_id"],
        "/usr/local/bin/heming-run-mgr",
        "service",
        "websearch-environment",
    ]
    deadline = time.monotonic() + 25
    for delay in (0, 0.2, 0.4, 0.8, 1.6, 2):
        if time.monotonic() + delay >= deadline:
            break
        if delay:
            time.sleep(delay)
        if not verified(record, record["generation"])["State"]["Running"]:
            raise HandoffError
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            reply = subprocess.run(
                command,
                input=envelope,
                capture_output=True,
                env=docker_environment(),
                check=False,
                timeout=min(3, remaining),
            )
            if reply.returncode:
                continue
            data = json.loads(reply.stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        if isinstance(data, dict) and data.keys() == {"ok"} and data["ok"] is True:
            if verified(record, record["generation"])["State"]["Running"]:
                return
            raise HandoffError
    raise HandoffError


def operate(
    action: str,
    path: Path,
    generation: int,
    *,
    plan: Path | None = None,
    support: str | None = None,
    role: str | None = None,
) -> Document:
    """Execute an external container lifecycle operation with a generation-bound receipt.

    Parameters
    ----------
    action : str
        One of ``create``, ``replace``, ``start``, ``stop``, ``kill``,
        ``inspect``, or ``remove``.
    path : Path
        Host path to the operator's persistent container receipt JSON.
    generation : int
        Positive integer target generation.
    plan : Path or None, optional
        Staged run plan JSON path (required for ``create`` and ``replace``).
    role : str or None, optional
        Explicit role. Required for destructive multi-role operations.
    support : str or None, optional
        Optional assertion matching the sole support peer pinned by ``plan``.

    Returns
    -------
    dict of str to Any
        Updated container receipt.
    """
    from heming.host_resources import ResourceError

    from .role_lifecycle import operate as perform

    try:
        return perform(action, path, generation, plan=plan, support=support, role=role)
    except ResourceError as exc:
        raise ValueError("unverified resource attachment") from exc


@click.group()
def container() -> None:
    """Inspect or reconcile one v2 registration and its container generations."""


def _register(action: str) -> None:
    @container.command(action)
    @click.option("--receipt", type=click.Path(path_type=Path), required=True)
    @click.option("--generation", type=click.IntRange(min=1), required=True)
    @click.option(
        "--role",
        help="Target one declared role. Required for destructive multi-role actions.",
    )
    @click.option("--plan", type=click.Path(path_type=Path))
    @click.option(
        "--support",
        help="Optional assertion matching the sole support peer pinned by the plan.",
    )
    @click.option("--json", "as_json", is_flag=True)
    def command(receipt: Path, generation: int, as_json: bool, **options: Any) -> None:
        """Execute an isolated Docker lifecycle operation using operator credentials."""
        del as_json
        try:
            data = operate(action, receipt, generation, **options)
        except HandoffError:
            raise PublicError(
                "websearch_handoff_unconfirmed",
                "Check the generation and proxy input limits. Retry start with the original "
                "launch environment while init is running.",
            ) from None
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            raise click.ClickException(
                "Deployment failed. Check the plan, target generation and runtime."
            ) from None
        result = {
            k: v
            for k, v in data.items()
            if k not in {"support_peers", "credentials", "history", "plan", "roles"}
        }
        result["roles"] = {
            key: {
                k: v
                for k, v in state.items()
                if k not in {"mounts", "entrypoint", "effect_id"}
            }
            for key, state in data["roles"].items()
        }
        result["support_peers"] = [
            {k: v for k, v in peer.items() if k != "root"}
            for peer in data.get("support_peers", [])
        ]
        click.echo(json.dumps(result))


for _action in ("create", "replace", "start", "stop", "kill", "inspect", "remove"):
    _register(_action)
