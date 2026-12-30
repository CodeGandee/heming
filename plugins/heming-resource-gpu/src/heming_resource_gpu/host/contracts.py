"""Versioned contracts shared by the external operator and physical authority."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from heming.python_env import PythonProject, run_project_root

from ..models import RESERVED_SLOT_NAME, reject_gpu_overrides
from ..scheduling import GpuOrder, Placement, Positive, placement

type Document = dict[str, Any]
type Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][a-zA-Z0-9_.-]{0,95}$")]
type Device = Annotated[
    str, Field(pattern=r"^GPU-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
]
type Generation = Annotated[int, Field(ge=1)]
type PinRole = Annotated[str, Field(pattern=r"^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$")]


def fingerprint(data: object) -> str:
    """Hash canonical wire data, rejecting non-finite numbers."""
    return hashlib.sha256(
        json.dumps(
            data, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


def read_object(source: bytes | str) -> Document:
    """Decode one unambiguous JSON object, including UUID generation maps."""

    def unique(pairs: list[tuple[str, Any]]) -> Document:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JSON field")
        return result

    data = json.loads(source, object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise TypeError("expected a JSON object")
    return data


class Contract(BaseModel):
    """Reject incompatible fields, coercions and revisions at every boundary."""

    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, allow_inf_nan=False
    )
    version: Literal["v1"]


class Request(Contract):
    """One authenticated operation on a single endpoint."""

    registration: Identifier
    generation: int = Field(ge=0)
    operation: Identifier
    request_id: Identifier
    payload: Document


class _Payload(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class PoolAdd(_Payload):
    """Identify the exact physical devices to admit under host management."""

    uuids: list[Device] = Field(min_length=1)

    @model_validator(mode="after")
    def unique(self) -> Self:
        """Require a distinct physical identity for every requested member."""
        if len(set(self.uuids)) != len(self.uuids):
            raise ValueError("duplicate pool member")
        return self


class PoolRelease(_Payload):
    """Select current ownership generations and an explicit idle-check policy."""

    member_generations: dict[Device, Generation] = Field(min_length=1)
    force: bool = False


type PoolOperation = Literal["add", "status", "release"]


class PoolRequest(Contract):
    """Address host membership directly on the private administration socket."""

    operation: PoolOperation
    request_id: Identifier
    payload: Document

    @model_validator(mode="after")
    def verify(self) -> Self:
        """Validate parameters for the selected operation before any effects."""
        if self.operation == "add":
            PoolAdd.model_validate(self.payload)
        elif self.operation == "release":
            PoolRelease.model_validate(self.payload)
        elif self.payload:
            raise ValueError("unexpected pool status parameters")
        return self


class PoolReceipt(Contract):
    """Echo the administration request identity without a synthetic registration."""

    request_id: Identifier
    request_digest: str
    result: Document

    def check(self, request: PoolRequest) -> Document:
        """Require the original request and its exact operation and payload."""
        if self.request_id != request.request_id or self.request_digest != fingerprint(
            request.model_dump()
        ):
            raise ValueError("stale pool receipt")
        return self.result


class Receipt(Contract):
    """Result bound to the request and authenticated attachment."""

    registration: Identifier
    generation: int
    request_id: Identifier
    result: Document

    def check(self, request: Request) -> Document:
        """Refuse receipts replayed against a different binding."""
        if (self.registration, self.generation, self.request_id) != (
            request.registration,
            request.generation,
            request.request_id,
        ):
            raise ValueError("stale host receipt")
        return self.result


WEBSEARCH_TARGET = "/run/heming/websearch"


class WebsearchBinding(_Payload):
    """Pin a dedicated directory independently of its mutable rule revision.

    Attributes
    ----------
    device, inode
        Identity of the approved local directory.
    instance_id
        Durable identity issued by the websearch service.
    """

    device: int = Field(ge=0)
    inode: int = Field(gt=0)
    instance_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class Registration(Contract):
    """Immutable operator-approved identities and host mount contract."""

    fleet_id: Identifier | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    run_id: Identifier | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    service_role: Identifier | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    operator_probe: bool = False
    service_uid: int = Field(gt=0)
    worker_uid: int | None = Field(
        default=None, gt=0, exclude_if=lambda value: value is None
    )
    image: str = Field(pattern=r"^(?:[a-zA-Z0-9./:_-]+@)?sha256:[a-f0-9]{64}$")
    network: Identifier
    support_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    allocation_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    schedule_revision: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    execution_timeout_seconds: Positive | None = None
    eligible_uuids: list[Device] | None = None
    expected_hardware: tuple[str, str | None] | None = None
    exchange: str
    # Container destination -> literal absolute host path and read-only flag.
    mounts: dict[str, tuple[str, bool]]
    websearch_binding: WebsearchBinding | None = None
    python_projects: dict[str, Literal["per-run", "cross-fleet", "per-fleet"]] = Field(
        default_factory=dict
    )
    profiles: dict[Identifier, Document] = Field(default_factory=dict, repr=False)

    def _home_space_mount(self, target: str) -> bool:
        """Allow only this run's worker paths and declared Pixi mounts in ~/heming-space."""
        path = Path(target)
        if path.parts[1:2] != ("home",) or path.parts[3:4] != ("heming-space",):
            return False
        if not self.fleet_id or not self.run_id:
            return False
        space = Path(*path.parts[:4])
        run = space / "fleets" / self.fleet_id / "runs" / self.run_id
        agents = space / "workspaces" / self.fleet_id / self.run_id / "agents"
        if path.parent == agents:
            return True
        if path.parent == run:
            return path.name in {
                "inputs",
                "instantiation",
                "worker-control",
                "worker-runtime",
                "houmao-registry",
            }
        return target in self._project_sources()

    def shared_sources(self) -> dict[str, tuple[str, str | None, bool]]:
        """Identify exact Pixi mounts eligible for reuse by another registration."""
        return {
            path: key
            for path, key in self._project_sources().items()
            if self.python_projects[key[0]] != "per-run"
        }

    def _project_sources(self) -> dict[str, tuple[str, str | None, bool]]:
        """Validate every bound project, including the private run installation."""
        sources: dict[str, tuple[str, str | None, bool]] = {}
        if list(self.python_projects.values()).count("per-run") > 1:
            raise ValueError("multiple run-owned Pixi projects")
        for directory, scope in self.python_projects.items():
            if not self.fleet_id or not self.run_id:
                raise ValueError("worker project without a run")
            root = Path(directory)
            owner = self.fleet_id if scope != "cross-fleet" else None
            dedicated = directory in self.mounts
            if scope == "per-run":
                if (
                    not dedicated
                    or len(root.parents) < 4
                    or root
                    != run_project_root(root.parents[3], self.fleet_id, self.run_id)
                ):
                    raise ValueError("invalid run-owned Pixi project")
                # Worker and deployment mounts independently identify the space.
                # Matching only the last four components could admit the same
                # fleet and run IDs from an unrelated installation.
                space = root.parents[3]
                anchors = {
                    ("workspaces", self.fleet_id, self.run_id, "agents"),
                    ("fleets", self.fleet_id, "runs", self.run_id),
                }
                for source, _ in self.mounts.values():
                    parent = Path(source).parent
                    if parent.parts[-4:] in anchors and parent.parents[3] != space:
                        raise ValueError("foreign run-owned Pixi project space")
            else:
                PythonProject(scope=scope, fleet_id=owner, manifest=root / "pixi.toml")
            if (
                str(root) != directory
                or dedicated
                and (
                    root.name
                    in {"workspaces", "fleets", "runs", "agents", "heming-space"}
                    or root.parent.name == "workspaces"
                )
            ):
                raise ValueError("unsafe Pixi root")
            key = (directory, owner, dedicated)
            paths = (
                [root]
                if dedicated
                else [root / name for name in ("pixi.toml", "pixi.lock", ".pixi")]
            )
            for path in (*paths, root / "wheels"):
                name = str(path)
                if (
                    self.mounts.get(name) != (name, path == root / "wheels")
                    or name in sources
                ):
                    raise ValueError("invalid Pixi mount inventory")
                sources[name] = key
        for target, (source, _) in self.mounts.items():
            for name, key in sources.items():
                if source == target and sources.get(source) == key:
                    continue
                if any(
                    Path(p).is_relative_to(name) or Path(name).is_relative_to(p)
                    for p in (source, target)
                ):
                    raise ValueError("overlapping Pixi mounts")
        return sources

    def validate_peer_mounts(self, peer: Registration) -> None:
        """Allow writable overlap only for explicitly shared projects or service data.

        Parameters
        ----------
        peer
            An existing registration in the same physical authority.
        """
        shared, previous = self.shared_sources(), peer.shared_sources()
        for path, ro in self.mounts.values():
            for older, readonly in peer.mounts.values():
                if not (ro and readonly) and (
                    Path(path).is_relative_to(older) or Path(older).is_relative_to(path)
                ):
                    if path in shared and shared[path] == previous.get(older):
                        continue
                    if (
                        path == older
                        and self.websearch_binding
                        and self.websearch_binding == peer.websearch_binding
                        and self.service_uid == peer.service_uid
                        and self.mounts[WEBSEARCH_TARGET] == (path, False)
                        and peer.mounts[WEBSEARCH_TARGET] == (path, False)
                    ):
                        continue
                    raise ValueError("overlapping writable mounts")

    @model_validator(mode="after")
    def verify(self) -> Self:
        """Require separate unprivileged accounts and explicit isolated binds."""
        if any(
            v is not None
            for v in (
                self.schedule_revision,
                self.eligible_uuids,
                self.execution_timeout_seconds,
            )
        ) and (
            not self.schedule_revision
            or not self.eligible_uuids
            or not self.execution_timeout_seconds
            or len(set(self.eligible_uuids)) != len(self.eligible_uuids)
        ):
            raise ValueError("incomplete schedule binding")
        if self.expected_hardware is not None and (
            not self.eligible_uuids
            or not self.expected_hardware[0].strip()
            or (
                self.expected_hardware[1] is not None
                and not self.expected_hardware[1].strip()
            )
        ):
            raise ValueError("incomplete hardware qualification")
        if self.service_role is None:
            if not self.fleet_id or not self.run_id or not self.worker_uid:
                raise ValueError("incomplete run registration")
        elif (
            self.service_role in {"agent", "host", "admin", "support"}
            or self.fleet_id
            or self.run_id
            or self.operator_probe
            or self.worker_uid
            or self.websearch_binding
            or self.python_projects
            or not self.profiles
            or set(self.mounts) != {"/run/heming/exchange"}
            or not self.allocation_digest
        ):
            raise ValueError("invalid independent service registration")
        if self.worker_uid == self.service_uid:
            raise ValueError("service and worker identities overlap")
        if self.mounts.get("/run/heming/exchange") != (self.exchange, False):
            raise ValueError("missing exchange binding")
        websearch = self.mounts.get(WEBSEARCH_TARGET)
        if bool(websearch) != bool(self.websearch_binding):
            raise ValueError("missing websearch binding")
        if websearch:
            data = Path(websearch[0])
            if websearch[1] or any(
                data.is_relative_to(source)
                or Path(source).is_relative_to(data)
                or Path(target).is_relative_to(WEBSEARCH_TARGET)
                for target, (source, _) in self.mounts.items()
                if target != WEBSEARCH_TARGET
            ):
                raise ValueError("unsafe websearch mount")
        for target, (source, _) in self.mounts.items():
            for value in (source, target):
                path = Path(value)
                if (
                    not path.is_absolute()
                    or ".." in path.parts
                    or {".worker-pixi-cache", "python-templates"}.intersection(
                        path.parts
                    )
                    or str(path) != value
                    or len(path.parts) < 3
                    or re.search(
                        r"(^|/)(scripts|docker\.sock|admin\.sock|\.git|\.ssh)(/|$)",
                        value,
                    )
                    or "," in value
                ):
                    raise ValueError("unsafe mount")
            if (
                target
                not in {
                    "/run/heming",
                    "/opt/heming/config",
                    "/run/heming-mgr",
                    "/home/heming-worker",
                }
                and not (
                    source == target
                    and (
                        re.fullmatch(r"/home/[^/]+/workspace/.+", target)
                        or self._home_space_mount(target)
                    )
                )
                and not target.startswith(
                    (
                        "/run/heming/",
                        "/run/worker/",
                        "/workspace/",
                        "/home/heming-worker/",
                        "/opt/dlami/nvme/home/",
                        "/opt/heming/config/",
                        "/mnt/heming/",
                        "/srv/workspaces/",
                        "/srv/runs/",
                        "/srv/heming/",
                    )
                )
            ):
                raise ValueError("unexpected mount destination")
        self._project_sources()
        return self


class Pin(BaseModel):
    """Optional per-device eligibility restrictions."""

    model_config = ConfigDict(extra="forbid", strict=True)
    role: PinRole | None = None
    owner: Identifier | None = None


class Allocation(Contract):
    """Complete physical device set with optional eligibility restrictions."""

    uuids: list[Device] = Field(min_length=1)
    gpu_order: GpuOrder | None = Field(default=None, exclude_if=lambda v: v is None)
    worker_allow_yellow: dict[Identifier, bool] = Field(
        default_factory=dict, exclude_if=lambda v: not v
    )
    pins: dict[Device, Pin] = Field(default_factory=dict)
    slots: dict[Identifier, Annotated[int, Field(gt=0)]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def verify(self) -> Self:
        """Reject duplicate UUIDs and out-of-allocation pins."""
        if len(set(self.uuids)) != len(self.uuids) or set(self.pins).difference(
            self.uuids
        ):
            raise ValueError("invalid allocation set")
        width = self.placement().width
        if RESERVED_SLOT_NAME in self.slots and self.slots[RESERVED_SLOT_NAME] != width:
            raise ValueError(
                f"{RESERVED_SLOT_NAME} must match the reserved-eligible GPU UUIDs"
            )
        if width:
            self.slots[RESERVED_SLOT_NAME] = width
        return self

    def qualification_revision(self, scope: str, source: Registration) -> str:
        """Bind a disposable canary to the physical selection and production policy."""
        return fingerprint(
            [
                scope,
                self.model_dump(),
                source.execution_timeout_seconds,
                source.schedule_revision,
            ]
        )

    def visible(self) -> list[str]:
        """Return the exact worker-visible Docker device set."""
        return list(self.placement().workers)

    def placement(self) -> Placement:
        """Resolve the complete ordered role lists within this allocation."""
        return placement(self.uuids, [], self.pins, order=self.gpu_order)


class BindRequest(_Payload):
    """Pin every device in the sealed allocation to a host ownership generation."""

    allocation: Allocation
    member_generations: dict[Device, Generation] = Field(min_length=1)

    @staticmethod
    def select(allocation: Document, snapshot: Document) -> Document:
        """Select generations only from verified host pool status rows.

        Parameters
        ----------
        allocation
            Original allocation document from the staged plan.
        snapshot
            Private, operator-selected host pool status.
        """
        selected = parse_contract(Allocation, allocation)
        generations: dict[str, int] = {}
        for uuid in selected.uuids:
            row = snapshot["members"][uuid]
            if (
                row["uuid"] != uuid
                or row["state"] != "managed"
                or row["authority"] != "verified"
                or row["pending"] is not None
                or row["transition"] is not False
            ):
                raise ValueError("pool membership unverified")
            generations[uuid] = row["generation"]
        return {"allocation": allocation, "member_generations": generations}

    @classmethod
    def parse(cls, data: Document) -> Self:
        """Preserve host-only setting diagnostics on the original input."""
        reject_gpu_overrides(data)
        if isinstance(data.get("allocation"), dict):
            reject_gpu_overrides(data["allocation"])
        return cls.model_validate(data)

    @model_validator(mode="after")
    def verify(self) -> Self:
        """Reject partial snapshots or members outside the selected subset."""
        if set(self.allocation.uuids) != self.member_generations.keys():
            raise ValueError("inconsistent GPU membership selection")
        return self


class UnbindRequest(_Payload):
    """End only the identified registration's current allocation."""

    allocation_id: Identifier
    allocation_generation: Generation


class BindingPin(UnbindRequest):
    """Record both the assignment and the exact physical generations it uses."""

    member_generations: dict[Device, Generation] = Field(min_length=1)

    @classmethod
    def from_record(cls, record: Document) -> Self:
        """Extract only the binding identity from a host receipt or plan."""
        return cls.model_validate({k: record.get(k) for k in cls.model_fields})

    @classmethod
    def matches(cls, record: Document, status: Document) -> bool:
        """Require the same current, verified binding before granting GPU access."""
        if not status.get("allocated"):
            return not any(
                key in record for key in cls.model_fields
            ) and not status.get("visible")
        try:
            return (
                status.get("authority_verified") is True
                and not status.get("pending")
                and not status.get("active_qualification")
                and cls.from_record(record) == cls.from_record(status)
            )
        except ValueError:
            return False


class Attachment(Contract):
    """Verified immutable container and process membership evidence."""

    container_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    started_at: str = Field(min_length=1)
    init_pid: int = Field(gt=0)
    start_ticks: int = Field(gt=0)
    boot_id: str = Field(min_length=1)
    namespace: str = Field(min_length=1)
    cgroup: str = Field(min_length=1)
    generation: Generation


def parse_contract[T: Contract](model: type[T], data: Document) -> T:
    """Validate JSON without reflecting private input in diagnostics."""
    if model in (Allocation, Registration):
        reject_gpu_overrides(data)
    try:
        return model.model_validate_json(json.dumps(data, allow_nan=False))
    except (ValueError, TypeError):
        raise ValueError(f"invalid {model.__name__} contract") from None
