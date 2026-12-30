"""Validate private placement choices separately from the Heming fleet handoff."""

from __future__ import annotations

import os
import socket
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field, PositiveInt, ValidationError

from heming.accounts import WorkerAccounts
from heming.campaign.manifest import ModelTransportMode
from heming.host_resources import ResourceLimit
from heming.plugins import ExtensionRef
from heming.python_env import Identifier
from heming.service_bindings import GatewayAdminEndpoint, ServiceBindings

from .support_inputs import Blocked, Object, checked_path, require

type Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
type Image = Annotated[
    str, Field(pattern=r"^(?:[a-zA-Z0-9][a-zA-Z0-9_./:-]*@)?sha256:[0-9a-f]{64}$")
]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class _Installation(_Strict):
    installation: str
    image: Image
    release: str
    release_sha256: Sha256
    enabled: list[str] | None = None
    setup_seconds: PositiveInt = 300


class _Provider(_Strict):
    installation_id: str | None = None
    admin_endpoint: str | None = None
    service_id: str | None = None
    service_public_key: str | None = None
    gateway_admin_endpoint: GatewayAdminEndpoint | None = None
    gateway_admin_ref: str | None = None
    admin_ref: str | None = None
    reference_endpoint: str | None = None
    native_id: str | None = None
    owner: str | None = None
    upstream_url: str | None = None
    request_limit: PositiveInt | None = None


class _Support(_Strict):
    providers: dict[str, _Provider] = Field(default_factory=dict)
    installations: dict[str, _Installation] = Field(default_factory=dict)
    credentials: dict[str, str] = Field(default_factory=dict)
    trust: dict[str, str] = Field(default_factory=dict)


class _Seed(_Strict):
    ref: str
    sha256: Sha256
    commit: Annotated[str, Field(pattern="^[0-9a-f]{40}$")]


class _Placement(_Strict):
    role: Identifier | None = None
    owner: str | None = None


class _Observation(_Strict):
    fleet_id: str
    run_id: str
    registration: str
    bindings: ServiceBindings


class _Supervision(_Strict):
    version: Literal[1] = 1
    action: Literal["terminate", "interrupt", "notify", "immediate"] = "terminate"
    grace_s: int = Field(default=2, ge=0, le=3600)
    soft_s: PositiveInt | None = Field(default=None, le=31536000)
    stall_s: PositiveInt | None = Field(default=None, le=31536000)
    preflight_s: int = Field(default=300, gt=0, le=7200)


class TaskImage(_Strict):
    """Protected task service release, protocol and execution limits."""

    image: Image
    protocol: str = Field(min_length=1)
    memory_mb: int = Field(default=512, ge=64, le=1 << 24)
    cpus: int = Field(default=1, ge=1, le=4096)
    pids: int = Field(default=128, ge=8, le=1 << 20)


class ResourcePlacement(_Strict):
    """Sealed role capacity and optional worker device view derived by the host adapter."""

    version: Literal[1]
    kind: Identifier
    quantity: PositiveInt
    permissions: dict[Identifier, bool] = Field(default_factory=dict)
    device_ids: list[Identifier] = Field(default_factory=list)


class ServiceSelection(_Strict):
    """Protected enrollment approval for a run with an external service."""

    reference: Identifier
    state_dir: str
    registration: Identifier
    plan_digest: Sha256
    expires: float = Field(gt=0, allow_inf_nan=False)
    allowance: PositiveInt | None = None


class HostTarget(_Strict):
    """Protected physical placement and references selected by the external operator.

    Attributes
    ----------
    hostname
        Target host name verified against ``socket.gethostname()``.
    worker_image
        Pinned run-container image digest for fleet deployments.
    slots, role_priorities, pins, resource_backend, resource_config
        Generic resource-slot capacity and optional plugin backend configuration.
    extensions
        Optional plugin-owned placement fields for installed resource or domain plugins.
    """

    hostname: str
    worker_image: Image | None = None
    participation: ServiceSelection | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    approved_extensions: list[ExtensionRef] = Field(default_factory=list)
    task_images: dict[str, TaskImage] = Field(default_factory=dict)
    worker_clients: dict[str, str] = Field(default_factory=dict)
    operation_grants: dict[str, dict[str, list[str]]] = Field(default_factory=dict)
    task_provider_grants: dict[str, dict[str, str]] = Field(default_factory=dict)
    worker_accounts: WorkerAccounts = Field(default_factory=WorkerAccounts)
    host_admin_socket: str | None = None
    resource_placements: dict[Identifier, ResourcePlacement] = Field(
        default_factory=dict, exclude_if=lambda v: not v
    )
    host_resources: list[ResourceLimit] = Field(default_factory=list)
    socks_dir: str | None = None
    slots: dict[Identifier, Annotated[int, Field(ge=0)]] = Field(default_factory=dict)
    role_priorities: dict[Identifier, int] = Field(default_factory=dict)
    pins: dict[Identifier, _Placement] = Field(default_factory=dict)
    resource_backend: Identifier | None = None
    resource_config: dict[str, Any] = Field(default_factory=dict)
    worker_policy: _Supervision = Field(default_factory=_Supervision)
    support: _Support = Field(default_factory=_Support)
    service_only: _Observation | None = None
    seed: _Seed | None = None
    model_relay_refs: list[str] = Field(default_factory=list)
    model_transport: ModelTransportMode = "direct_ip"
    websearch_startup: str | None = None
    websearch_state_dir: str | None = None
    admin_token_file: str | None = None
    extensions: dict[str, Any] = Field(default_factory=dict)


class _Unique(yaml.SafeLoader):
    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> Object:
        result: Object = super().construct_mapping(node, deep)
        require(len(result) == len(node.value), "duplicate host setting")
        return result


def read_target(path: Path) -> HostTarget:
    """Read a single operator-owned file and report only safe field diagnostics.

    Parameters
    ----------
    path : Path
        Canonical protected YAML or JSON target file.

    Returns
    -------
    HostTarget
        Validated target placement configuration.
    """
    info = checked_path(path).stat()
    require(
        path.is_file()
        and info.st_uid == os.geteuid()
        and info.st_nlink == 1
        and not info.st_mode & 0o077,
        "private host-config permissions",
    )
    try:
        target = HostTarget.model_validate(yaml.load(path.read_bytes(), Loader=_Unique))
    except ValidationError as exc:
        loc = exc.errors()[0]["loc"]
        field = (
            str(loc[0]) if loc and loc[0] in HostTarget.model_fields else "host-config"
        )
        raise Blocked(
            "invalid " + field + " field, use a bound Heming fleet run"
        ) from None
    except yaml.YAMLError:
        raise Blocked("malformed host-config") from None
    require(target.hostname == socket.gethostname(), "target hostname")
    if target.service_only:
        require(
            target.model_fields_set <= {"hostname", "support", "service_only"},
            "service-only placement",
        )
    else:
        require(
            target.worker_policy.action != "immediate"
            or target.worker_policy.grace_s == 0,
            "immediate cutoff cannot have grace",
        )
        require(
            len(target.model_relay_refs) == len(set(target.model_relay_refs))
            and all(ref.strip() for ref in target.model_relay_refs),
            "invalid model relay reference",
        )
        require(bool(target.worker_image), "worker_image required")
        if target.host_admin_socket is not None:
            require(
                checked_path(target.host_admin_socket).name == "admin.sock",
                "host_admin_socket",
            )
    return target
