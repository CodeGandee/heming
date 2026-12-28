"""Compose, validate and fingerprint watchdog policies."""

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from threading import Lock
from typing import cast

from hydra import compose, initialize_config_dir
from hydra.errors import HydraException
from omegaconf import MISSING, OmegaConf
from omegaconf.errors import OmegaConfBaseException
from yaml import YAMLError  # type: ignore[import-untyped]

_SEARCH_PATH = "hydra.searchpath=[pkg://heming_resource_gpu.watchdog.configs]"
_COMPOSE_LOCK = Lock()
_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]*")
_FIELD = re.compile(r"[+~]?[+]?[a-zA-Z0-9_][a-zA-Z0-9_@./-]*")
_NUMERIC = re.compile(r"-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_REFERENCE = re.compile(r"env:[A-Za-z_][A-Za-z0-9_]*|file:/[^\s\x00]+")
_INTERPOLATION = re.compile(r"\$\{[.\w-]+(?:\[[\w-]+\])*\}")
_GPU_UUID = re.compile(
    r"GPU-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_PINNED_IMAGE = re.compile(r"(?:[a-zA-Z0-9][a-zA-Z0-9./_:-]*@)?sha256:[a-f0-9]{64}")


class PolicyError(ValueError):
    """Report an invalid watchdog configuration."""


@dataclass
class HostProfile:
    """Identify a host and the physical devices managed by its watchdog.

    Attributes
    ----------
    name
        Operator-assigned host identity.
    default_reserved_s
        Default wall time for a reserved workload attempt.
    gpu_uuids
        Physical GPU UUIDs that this host may supervise.
    lock_dir
        Directory for local locks and watchdog scope records.
    gpu_booking_owner_uid
        Optional owner of the standalone local booking registry.
    canhazgpu_admin_socket
        Host-private allocator endpoint for verifying coordinated reserved leases.
    mgr_admin_socket
        Per-run ``heming-run-mgr`` admin Unix socket for HTTP/UDS GPU fencing and audits.
    """

    name: str = MISSING
    default_reserved_s: float = MISSING
    gpu_uuids: list[str] = field(default_factory=list)
    lock_dir: str = "/var/lib/heming-watchdog/gpu-locks"
    gpu_booking_owner_uid: int | None = None
    canhazgpu_admin_socket: str | None = None
    mgr_admin_socket: str | None = None


@dataclass
class ExecutorPolicy:
    """Select the workload runtime, delegation and guard manager."""

    kind: str = MISSING
    cgroup_root: str | None = None
    docker_socket: str | None = None
    guard_manager: str = "system"


@dataclass
class JobPolicy:
    """Define workload enforcement and whether operators can amend the budget."""

    mode: str = MISSING
    wall_time_s: float = MISSING
    grace_s: float = 2
    ranked: bool = False
    allow_amendment: bool = False


@dataclass
class StaleCudaParameters:
    """Define the stale utilization signature and the trusted helper image."""

    samples: int = 3
    sample_interval_s: float = 2
    reported_utilization_pct: float = 100
    memory_limit_mib: int = 4
    independent_activity_pct: float = 0
    allowed_xids: list[int] = field(default_factory=lambda: [43])
    max_grant_age_s: float = 120
    helper_image: str | None = None
    management_clients: list[str] = field(
        default_factory=lambda: [
            "/usr/bin/nvidia-persistenced",
            "/usr/sbin/nvidia-persistenced",
        ]
    )


MAINTENANCE_PARAMETERS = {"stale_cuda_context": StaleCudaParameters}


@dataclass
class MaintenancePolicy:
    """Configure the triggers, authorization and bounds for a named handler."""

    handler: str = MISSING
    mode: str = "observation"
    max_attempts: int = 1
    timeout_s: float = 30
    scan_interval_s: float = 30
    on_exit: bool = True
    parameters: StaleCudaParameters = field(default_factory=StaleCudaParameters)


@dataclass
class HostPolicy:
    """Represent the effective settings accepted by the host watchdog."""

    host: HostProfile = MISSING
    executor: ExecutorPolicy = MISSING
    jobs: dict[str, JobPolicy] = field(default_factory=dict)
    maintenance: dict[str, MaintenancePolicy] = field(default_factory=dict)
    secret_refs: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ComposedPolicy:
    """Carry a validated policy and its redacted source provenance."""

    policy: HostPolicy
    source: str
    overrides: tuple[str, ...]

    @property
    def settings(self) -> dict[str, object]:
        """Return JSON-compatible effective settings."""
        return asdict(self.policy)


def redact_overrides(overrides: Sequence[str]) -> tuple[str, ...]:
    """Retain override names and safe values in original order."""
    redacted = []
    for override in overrides:
        key, equals, value = override.partition("=")
        if not _FIELD.fullmatch(key):
            redacted.append("[redacted]")
        elif not equals:
            redacted.append(key)
        elif key.lstrip("+~").split(".", 1)[0] == "secret_refs":
            redacted.append(
                override if _REFERENCE.fullmatch(value) else f"{key}=[redacted]"
            )
        elif value in {"true", "false", "null", "[redacted]"} or _NUMERIC.fullmatch(
            value
        ):
            redacted.append(override)
        else:
            redacted.append(f"{key}=[redacted]")
    return tuple(redacted)


def _checked(condition: bool, path: str, requirement: str) -> None:
    if not condition:
        raise PolicyError(f"{path}: {requirement}")


def _inspect(value: object, path: str, *, interpolation: bool) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            _checked(isinstance(key, str), path, "mapping keys must be strings")
            _inspect(
                child, f"{path}.{key}" if path else key, interpolation=interpolation
            )
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _inspect(child, f"{path}[{index}]", interpolation=interpolation)
    elif isinstance(value, str):
        allowed = _INTERPOLATION.sub("", value) if interpolation else value
        _checked(
            "${" not in allowed,
            path,
            "only configuration field interpolation is allowed",
        )


def _check_input_types(value: object, effective: object, path: str = "") -> None:
    if isinstance(value, dict) and isinstance(effective, dict):
        for key, child in value.items():
            _check_input_types(child, effective[key], f"{path}.{key}" if path else key)
    elif isinstance(value, list) and isinstance(effective, list):
        for index, (child, validated) in enumerate(zip(value, effective, strict=True)):
            _check_input_types(child, validated, f"{path}[{index}]")
    else:
        _checked(
            type(value) is type(effective)
            or (type(value) is int and type(effective) is float),
            path,
            f"expected {type(effective).__name__}",
        )


def _omega_error(exc: OmegaConfBaseException) -> PolicyError:
    # Error text can include literal values rejected by the schema.
    path = exc.full_key or "policy"
    error = type(exc).__name__
    return PolicyError(f"{path}: invalid configuration ({error})")


def _duration(value: float, path: str, *, zero_allowed: bool = False) -> None:
    _checked(
        math.isfinite(value) and (value > 0 or (zero_allowed and value == 0)),
        path,
        "expected a finite nonnegative duration"
        if zero_allowed
        else "expected a finite positive duration",
    )


def _absolute_path(value: str, path: str) -> None:
    _checked(
        Path(value).is_absolute() and "\x00" not in value,
        path,
        "expected an absolute path",
    )


def _validate_jobs(jobs: Mapping[str, JobPolicy]) -> None:
    for name, job in jobs.items():
        path = f"jobs.{name}"
        _checked(bool(_NAME.fullmatch(name)), path, "invalid job policy name")
        _checked(
            job.mode in {"hard_deadline", "cooperative"},
            f"{path}.mode",
            "unknown workload mode",
        )
        _duration(job.wall_time_s, f"{path}.wall_time_s")
        _duration(job.grace_s, f"{path}.grace_s", zero_allowed=True)
        _checked(
            not job.ranked or (job.mode == "hard_deadline" and not job.allow_amendment),
            path,
            "ranked jobs require an immutable hard deadline",
        )
        _checked(
            not job.allow_amendment or job.mode == "hard_deadline",
            f"{path}.allow_amendment",
            "amendments require a hard deadline",
        )


def _validate_maintenance(policy: HostPolicy) -> None:
    for name, job in policy.maintenance.items():
        path = f"maintenance.{name}"
        _checked(bool(_NAME.fullmatch(name)), path, "invalid maintenance policy name")
        _checked(
            job.handler in MAINTENANCE_PARAMETERS,
            f"{path}.handler",
            "unregistered maintenance handler",
        )
        _checked(
            job.mode in {"observation", "repair"},
            f"{path}.mode",
            "unknown maintenance authority",
        )
        _checked(
            job.max_attempts >= 1,
            f"{path}.max_attempts",
            "expected at least one attempt",
        )
        _duration(job.timeout_s, f"{path}.timeout_s")
        _duration(job.scan_interval_s, f"{path}.scan_interval_s")
        params = job.parameters
        _checked(
            params.samples >= 2,
            f"{path}.parameters.samples",
            "expected at least two samples",
        )
        _duration(params.sample_interval_s, f"{path}.parameters.sample_interval_s")
        _duration(params.max_grant_age_s, f"{path}.parameters.max_grant_age_s")
        _checked(
            0 < params.reported_utilization_pct <= 100,
            f"{path}.parameters.reported_utilization_pct",
            "expected a percentage greater than zero and at most 100",
        )
        _checked(
            0 <= params.independent_activity_pct < params.reported_utilization_pct,
            f"{path}.parameters.independent_activity_pct",
            "expected a percentage below the reported-utilization threshold",
        )
        _checked(
            params.memory_limit_mib >= 0,
            f"{path}.parameters.memory_limit_mib",
            "expected nonnegative memory",
        )
        _checked(
            bool(params.allowed_xids) and all(xid > 0 for xid in params.allowed_xids),
            f"{path}.parameters.allowed_xids",
            "expected at least one positive Xid",
        )
        clients = f"{path}.parameters.management_clients"
        _checked(
            len(set(params.management_clients)) == len(params.management_clients),
            clients,
            "expected unique management executable paths",
        )
        for index, executable in enumerate(params.management_clients):
            _absolute_path(executable, f"{clients}[{index}]")
        if params.helper_image is not None:
            _checked(
                bool(_PINNED_IMAGE.fullmatch(params.helper_image)),
                f"{path}.parameters.helper_image",
                "expected a pinned SHA-256 image",
            )
        if job.mode == "repair":
            _checked(
                bool(policy.host.gpu_uuids),
                "host.gpu_uuids",
                "repair requires an explicit physical UUID allowlist",
            )
            _checked(
                policy.executor.kind == "docker",
                "executor.kind",
                "repair requires the Docker executor",
            )
            _checked(
                params.helper_image is not None,
                f"{path}.parameters.helper_image",
                "repair requires a pinned helper image",
            )


def validate_policy(settings: Mapping[str, object]) -> HostPolicy:
    """Validate resolved policy settings from composition or the host protocol."""
    values = dict(settings)
    _inspect(values, "", interpolation=False)
    try:
        policy = OmegaConf.to_object(
            OmegaConf.merge(OmegaConf.structured(HostPolicy), values)
        )
    except OmegaConfBaseException as exc:
        raise _omega_error(exc) from None
    assert isinstance(policy, HostPolicy)
    _check_input_types(values, asdict(policy))
    _checked(bool(_NAME.fullmatch(policy.host.name)), "host.name", "invalid host name")
    _duration(policy.host.default_reserved_s, "host.default_reserved_s")
    _absolute_path(policy.host.lock_dir, "host.lock_dir")
    if policy.host.canhazgpu_admin_socket is not None:
        _absolute_path(
            policy.host.canhazgpu_admin_socket, "host.canhazgpu_admin_socket"
        )
    if policy.host.mgr_admin_socket is not None:
        _absolute_path(policy.host.mgr_admin_socket, "host.mgr_admin_socket")
        _checked(
            policy.host.canhazgpu_admin_socket is None,
            "host.mgr_admin_socket",
            "cannot be combined with host.canhazgpu_admin_socket",
        )
    if policy.host.gpu_booking_owner_uid is not None:
        _checked(
            policy.host.gpu_booking_owner_uid >= 0,
            "host.gpu_booking_owner_uid",
            "expected a non-negative executor UID",
        )
    _checked(
        len({uuid.lower() for uuid in policy.host.gpu_uuids})
        == len(policy.host.gpu_uuids)
        and all(_GPU_UUID.fullmatch(uuid) for uuid in policy.host.gpu_uuids),
        "host.gpu_uuids",
        "expected unique full physical GPU UUIDs",
    )
    policy.host.gpu_uuids = [
        f"GPU-{uuid[4:].lower()}" for uuid in policy.host.gpu_uuids
    ]
    _checked(
        policy.executor.kind in {"docker", "cgroup"}, "executor.kind", "unknown runtime"
    )
    _checked(
        policy.executor.guard_manager in {"system", "user"},
        "executor.guard_manager",
        "unknown service manager",
    )
    if policy.executor.cgroup_root is not None:
        _absolute_path(policy.executor.cgroup_root, "executor.cgroup_root")
    if policy.executor.docker_socket is not None:
        _absolute_path(policy.executor.docker_socket, "executor.docker_socket")
        _checked(
            policy.executor.kind == "docker",
            "executor.docker_socket",
            "requires the Docker executor",
        )
    _validate_jobs(policy.jobs)
    _validate_maintenance(policy)
    for name, reference in policy.secret_refs.items():
        _checked(
            bool(_NAME.fullmatch(name)), "secret_refs", "invalid secret reference name"
        )
        _checked(
            bool(_REFERENCE.fullmatch(reference)),
            f"secret_refs.{name}",
            "expected an env:NAME or file:/absolute/path reference",
        )
    return policy


def compose_policy(path: Path, overrides: Sequence[str] = ()) -> ComposedPolicy:
    """Compose an operator YAML and ordered overrides against packaged groups."""
    source = path.resolve()
    _checked(
        source.suffix == ".yaml" and source.is_file(),
        "config",
        "expected an existing .yaml file",
    )
    for override in overrides:
        key = override.partition("=")[0].lstrip("+~")
        _checked(
            not re.match(r"hydra(?:[.//@]|$)", key),
            "overrides",
            "Hydra runtime settings are reserved",
        )
    try:
        with (
            _COMPOSE_LOCK,
            initialize_config_dir(config_dir=str(source.parent), version_base="1.3"),
        ):
            cfg = compose(config_name=source.name, overrides=[_SEARCH_PATH, *overrides])
        _inspect(OmegaConf.to_container(cfg, resolve=False), "", interpolation=True)
        values = OmegaConf.to_container(cfg, resolve=True, throw_on_missing=True)
    except OmegaConfBaseException as exc:
        raise _omega_error(exc) from None
    except HydraException as exc:
        key_match = re.search(r"Could not override '([a-zA-Z0-9_@./-]+)'", str(exc))
        if key_match:
            raise PolicyError(f"{key_match[1]}: invalid override") from None
        raise PolicyError(
            "config: Hydra could not compose the selected YAML and overrides"
        ) from None
    except (YAMLError, UnicodeError):
        raise PolicyError("config: invalid YAML") from None
    assert isinstance(values, dict)
    return ComposedPolicy(
        validate_policy(cast(dict[str, object], values)),
        str(source),
        redact_overrides(overrides),
    )
