"""External operator actions for isolated run containers."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import uuid4

import click
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from heming.commands import PublicError
from heming.mgr.web_proxy import HANDOFF_BYTES, PROXY_ENV, PROXY_VALUE_BYTES
from heming.support_installation import ENV_PREFIX

from .websearch_state import WEBSEARCH_TARGET, WebsearchBinding, verify_state

type Document = dict[str, Any]
type Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")]

CAPABILITIES = ("SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "KILL")


class Registration(BaseModel):
    """Sealed isolated run-container contract verified on create and inspection."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    version: Literal["v1"]
    fleet_id: Identifier
    run_id: Identifier
    worker_uid: int = Field(gt=0)
    service_uid: int = Field(gt=0)
    network: Identifier
    support_digest: str
    image: str
    exchange: str
    mounts: dict[str, tuple[str, bool] | list[Any]]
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


def run_tmpfs(reg: Registration) -> dict[str, str]:
    """Return the read-only container's standard writable tmpfs mounts."""
    del reg
    return {"/tmp": "rw,nosuid,nodev"}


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


def validate_container(
    obj: Document,
    reg: Registration,
    name: str,
    generation: int,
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
    cfg = obj["Config"]
    host = obj["HostConfig"]
    labels = cfg.get("Labels") or {}
    if (
        labels.get("heming.role") != "run"
        or labels.get("heming.registration") != name
        or labels.get("heming.generation") != str(generation)
        or labels.get("heming.run") != reg.run_id
        or labels.get("heming.fleet") != reg.fleet_id
    ):
        raise ValueError("container label mismatch")
    if (
        not host.get("ReadonlyRootfs")
        or host.get("Privileged")
        or "no-new-privileges" not in (host.get("SecurityOpt") or [])
    ):
        raise ValueError("container hardening mismatch")
    check_proxy_isolation(cfg)
    expected_mounts = {dest: _mount_pair(spec) for dest, spec in reg.mounts.items()}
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
    reg: Registration,
    registration: str,
    generation: int,
    *,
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
        Optional extra Docker flags supplied by an authorized resource plugin.

    Returns
    -------
    list of str
        Argument list beginning with ``"create"`` and ending with ``reg.image``.
    """
    argv = [
        "create",
        "--network",
        reg.network,
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
    ]
    for directory, options in run_tmpfs(reg).items():
        argv.extend(["--tmpfs", f"{directory}:{options}"])
    for cap in CAPABILITIES:
        argv.extend(["--cap-add", cap])
    for key, value in {
        "registration": registration,
        "generation": str(generation),
        "role": "run",
        "run": reg.run_id,
        "fleet": reg.fleet_id,
    }.items():
        argv.extend(["--label", f"heming.{key}={value}"])
    if extra_args:
        argv.extend(extra_args)
    for dest, spec in reg.mounts.items():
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
    return [*argv, reg.image]


def verified(record: Document, generation: int) -> Document:
    """Verify the operator's pinned target independently of daemon availability."""
    if generation != record["generation"]:
        raise ValueError("stale selection")
    obj = inspect_container(record["container_id"])
    if not obj:
        raise ValueError("absent container")
    labels = obj["Config"]["Labels"]
    if (
        labels.get("heming.role") != "run"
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
    support : str or None, optional
        Optional assertion matching the sole support peer pinned by ``plan``.

    Returns
    -------
    dict of str to Any
        Updated container receipt.
    """
    from .support_peers import RunNetwork

    record = json.loads(path.read_bytes()) if path.exists() else {}
    if action in ("create", "replace"):
        if not plan:
            raise ValueError("plan required")
        spec = read_object(plan.read_bytes())
        original_digest = fingerprint(spec)
        name = spec["registration"]
        reg = parse_contract(Registration, spec["config"])
        network = RunNetwork(docker, spec)
        pinned = network.peers[0].container_id if len(network.peers) == 1 else None
        if support is not None and support != pinned:
            raise ValueError("support ID disagrees with the operator plan")
        argv = create_args(reg, name, generation)
        if action == "replace":
            previous = verified(record, generation - 1)
            if (
                previous["State"]["Running"]
                or record["registration"] != name
                or record["support_peers"] != spec.get("support_peers", [])
                or record["plan_digest"] != original_digest
            ):
                raise ValueError("stop previous generation before replacement")
            network.network_id = record["network_id"]
            network.verify(previous)
            handoff = _attachment(reg, name, generation)
            docker("rm", record["container_id"])
            network.verify()
        elif record and not record.get("removed"):
            raise ValueError("existing run")
        else:
            network.connect()
            handoff = _attachment(reg, name, generation)
        container_id = docker(*argv)
        record = {
            "registration": name,
            "generation": generation,
            "container_id": container_id,
            "support": pinned,
            "support_peers": spec.get("support_peers", []),
            "network": reg.network,
            "network_id": network.network_id,
            "replace": action == "replace",
            "plan_digest": original_digest,
            "websearch_proxy_handoff": handoff,
            "websearch_proxy_delivered": False,
            "started_at": None,
        }
        save(path, record)
        validate_container(verified(record, generation), reg, name, generation)
    elif (
        action == "remove"
        and record.get("removed")
        and record.get("generation") == generation
    ):
        if not record.get("network_removed"):
            RunNetwork(docker, record).disconnect()
            record["network_removed"] = True
            save(path, record)
        return record
    else:
        obj = verified(record, generation)
        if action == "start":
            network = RunNetwork(docker, record)
            network.verify(obj)
            check_proxy_isolation(obj["Config"])
            envelope = _websearch_input(record)
            if not obj["State"]["Running"]:
                if record.get("started_at"):
                    raise ValueError("replace a stopped generation")
                docker("start", record["container_id"])
                obj = verified(record, generation)
            if not obj["State"]["Running"]:
                raise ValueError("failed to start run")
            network.verify(obj)
            record["started_at"] = obj["State"]["StartedAt"]
            save(path, record)
            if envelope is not None:
                _deliver_websearch(record, envelope)
                record["websearch_proxy_delivered"] = True
                save(path, record)
        elif action == "inspect":
            RunNetwork(docker, record).verify(obj)
            return {**record, "running": obj["State"]["Running"]}
        elif action in ("kill", "stop"):
            if not record.get("started_at"):
                raise ValueError("missing start identity")
            if obj["State"]["Running"]:
                docker(action, record["container_id"])
            if verified(record, generation)["State"]["Running"]:
                raise ValueError("unconfirmed stop")
        elif action == "remove":
            if obj["State"]["Running"]:
                raise ValueError("stop before removal")
            network = RunNetwork(docker, record)
            network.verify(obj)
            docker("rm", record["container_id"])
            record["removed"] = True
            save(path, record)
            network.disconnect()
            record["network_removed"] = True
            save(path, record)
        else:
            raise ValueError("unsupported deployment operation")
    return record


@click.group()
def container() -> None:
    """Perform explicit, independent operator actions on one run container generation."""


def _register(action: str) -> None:
    @container.command(action)
    @click.option("--receipt", type=click.Path(path_type=Path), required=True)
    @click.option("--generation", type=click.IntRange(min=1), required=True)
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
        result = {k: v for k, v in data.items() if k != "support_peers"}
        result["support_peers"] = [
            {k: v for k, v in peer.items() if k != "root"}
            for peer in data.get("support_peers", [])
        ]
        click.echo(json.dumps(result))


for _action in ("create", "replace", "start", "stop", "kill", "inspect", "remove"):
    _register(_action)
