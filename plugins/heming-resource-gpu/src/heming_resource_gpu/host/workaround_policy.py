"""Built-in host workaround contracts and atomic operator policy updates."""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Annotated, Literal, Self

from omegaconf import OmegaConf
from omegaconf.errors import OmegaConfBaseException
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)
from yaml import YAMLError  # type: ignore[import-untyped]

from heming.mgr.state import StateError
from heming.mgr.storage import ManagerStore

from ..telemetry import DEFAULT_RECOVERY_VRAM_THRESHOLD_MIB
from .contracts import Document, fingerprint

_KIND = "workaround_policy"
_FIELD = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]{0,95}")
_Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,95}$")]
# Host deadlines use integer nanoseconds. Shorter intervals would truncate to zero.
_Duration = Annotated[float, Field(ge=1e-9, le=2**31 - 1)]
_Percentage = Annotated[float, Field(ge=0, le=100)]
_Mode = Literal["disabled", "observe", "automatic"]


class WorkaroundPolicyError(ValueError):
    """Identify an invalid policy field without exposing operator values."""


class _Frozen(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        hide_input_in_errors=True,
        allow_inf_nan=False,
        validate_default=True,
    )


class WorkaroundAccess(_Frozen):
    """Bound a privileged executor to its reviewed image and resource lists.

    Attributes
    ----------
    image
        SHA-256 image digest, optionally qualified by repository.
    capabilities, devices, mounts
        Exact capabilities, the selected device only, and read-only bind pairs.
    """

    image: str = Field(
        pattern=r"^(?:[a-zA-Z0-9][a-zA-Z0-9./_:-]*@)?sha256:[a-f0-9]{64}$"
    )
    capabilities: tuple[Literal["SYS_NICE", "IPC_LOCK"], ...] = ()
    devices: tuple[Literal["target_gpu"], ...] = ()
    mounts: tuple[str, ...] = ()

    @field_validator("capabilities", "devices", "mounts", mode="before")
    @classmethod
    def _freeze(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @model_validator(mode="after")
    def _limits(self) -> Self:
        for values in (self.capabilities, self.devices, self.mounts):
            if len(values) != len(set(values)):
                raise ValueError("duplicate workaround access")
        targets: set[str] = set()
        for mount in self.mounts:
            fields = mount.split(":")
            if len(fields) != 3 or fields[-1] != "ro" or fields[1] in targets:
                raise ValueError("invalid read-only mount")
            targets.add(fields[1])
            for raw in fields[:2]:
                path = PurePosixPath(raw)
                if (
                    not re.fullmatch(r"/[a-zA-Z0-9._/+\-]+", raw)
                    or path.anchor != "/"
                    or str(path) != raw
                    or ".." in path.parts
                    or path.name.endswith(".sock")
                    or (
                        raw == fields[1]
                        and any(
                            path.is_relative_to(root)
                            for root in ("/bin", "/sbin", "/usr", "/lib", "/lib64")
                        )
                    )
                    or any(
                        path.is_relative_to(root)
                        or PurePosixPath(root).is_relative_to(path)
                        for root in (
                            "/proc",
                            "/sys",
                            "/etc",
                            "/dev",
                            "/run",
                            "/var/run",
                            "/var/lib/docker",
                        )
                    )
                ):
                    raise ValueError("unsafe workaround mount")
        return self


class WorkaroundTriggers(_Frozen):
    """Select the independent sources of host observations."""

    periodic: bool = True
    lease_request: bool = True
    workload_exit: bool = True
    driver_fault: bool = True


class WorkaroundDetection(_Frozen):
    """Specify the utilization signature and exclusive VRAM limit in MiB."""

    utilization_pct: float = Field(default=100, gt=0, le=100)
    vram_threshold_mib: int = Field(default=DEFAULT_RECOVERY_VRAM_THRESHOLD_MIB, gt=0)
    max_sm_activity_pct: _Percentage = 0
    max_graphics_activity_pct: _Percentage = 0


class WorkaroundRecovery(_Frozen):
    """Limit the explicit device buffer and post-exit observation window.

    Attributes
    ----------
    allocation_mib
        Whole MiB allocated once in the isolated child.
    settling_timeout_s, poll_interval_s
        Independent verification budget and minimum spacing between polls.
    """

    allocation_mib: int = Field(default=1, ge=1, le=16)
    settling_timeout_s: _Duration = 5
    poll_interval_s: _Duration = 0.5

    @model_validator(mode="after")
    def _room_for_two_polls(self) -> Self:
        if 2 * self.poll_interval_s > self.settling_timeout_s:
            raise WorkaroundPolicyError("poll_interval_s")
        return self


class WorkaroundBackoff(_Frozen):
    """Bound the delay after each ineffective intervention."""

    initial_s: _Duration = 60
    multiplier: float = Field(default=2, ge=1)
    maximum_s: _Duration = 600

    @model_validator(mode="after")
    def _order(self) -> Self:
        if self.maximum_s < self.initial_s:
            raise WorkaroundPolicyError("maximum_s")
        return self


class WorkaroundSettings(_Frozen):
    """Effective, immutable settings for a registered workaround.

    Attributes
    ----------
    mode, triggers
        Operational authority and allowed observation sources.
    scan_interval_s, confirmation_window_s, recovery_timeout_s
        Periodic sweep interval, evidence window, and isolated action limit.
    detection, recovery, backoff
        Suspect signature, bounded action and verification, and retry policy.
    grant
        Optional explicit resource approval for a privileged action.
    """

    mode: _Mode = "automatic"
    triggers: WorkaroundTriggers = WorkaroundTriggers()
    scan_interval_s: _Duration = 10
    confirmation_window_s: _Duration = 15
    recovery_timeout_s: _Duration = 15
    detection: WorkaroundDetection = WorkaroundDetection()
    recovery: WorkaroundRecovery = WorkaroundRecovery()
    backoff: WorkaroundBackoff = WorkaroundBackoff()
    grant: WorkaroundAccess | None = None

    @model_validator(mode="after")
    def _safety(self) -> Self:
        if self.mode == "automatic":
            for name in ("max_sm_activity_pct", "max_graphics_activity_pct"):
                if getattr(self.detection, name) > 0:
                    raise WorkaroundPolicyError("detection." + name)
        return self


class WorkaroundDescriptor(_Frozen):
    """Declare immutable implementation contracts in reviewed Python code.

    Attributes
    ----------
    name, version, risk
        Stable handler identity, implementation revision and risk classification.
    detection, action, verification
        Names of host observation, isolated effect and recovery contracts.
    executor, access
        Required execution method and exact privileged resources, if any.
    """

    name: _Name
    version: int = Field(default=1, ge=1)
    risk: Literal["low", "medium", "high"]
    executor: Literal["subprocess", "docker"]
    detection: _Name
    action: _Name
    verification: _Name
    access: WorkaroundAccess | None = None

    @model_validator(mode="after")
    def _access(self) -> Self:
        if (self.executor == "docker") != (self.access is not None):
            raise ValueError("workaround privilege and executor disagree")
        return self

    @property
    def default_mode(self) -> _Mode:
        """Return the mode associated with the built-in risk level."""
        return "automatic" if self.risk == "low" else "observe"

    def authorize(self, settings: WorkaroundSettings) -> None:
        """Require automatic mode and exact access immediately before dispatch.

        Parameters
        ----------
        settings
            Current validated host settings for this descriptor.
        """
        if settings.mode != "automatic" or settings.grant != self.access:
            raise WorkaroundPolicyError("workarounds." + self.name + ".grant")


class WorkaroundRegistry(Mapping[str, WorkaroundDescriptor]):
    """Freeze unique, trusted declarations in installation order.

    Parameters
    ----------
    handlers
        Python declarations vetted with the host implementation.
    """

    def __init__(self, handlers: Iterable[WorkaroundDescriptor]):
        items: dict[str, WorkaroundDescriptor] = {}
        for handler in handlers:
            if not isinstance(handler, WorkaroundDescriptor) or handler.name in items:
                raise WorkaroundPolicyError(
                    "invalid or duplicate workaround declaration"
                )
            items[handler.name] = handler
        if not items:
            raise WorkaroundPolicyError("empty workaround registry")
        self._items = MappingProxyType(items)

    def __getitem__(self, name: str) -> WorkaroundDescriptor:
        return self._items[name]

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[str]:
        return iter(self._items)


STALE_CUDA_UTILIZATION = WorkaroundDescriptor(
    name="stale_cuda_utilization",
    version=2,
    risk="low",
    executor="subprocess",
    detection="stale_cuda_utilization",
    action="cuda_allocation_refresh",
    verification="utilization_cleared",
)
WORKAROUNDS = WorkaroundRegistry([STALE_CUDA_UTILIZATION])

# The v1 snapshot always contained all defaults and this exact declaration.
# It did not record whether an operator supplied the inclusive memory limit.
_V1_HANDLERS = {
    "stale_cuda_utilization": {
        "name": "stale_cuda_utilization",
        "version": 1,
        "risk": "low",
        "executor": "subprocess",
        "detection": "stale_cuda_utilization",
        "action": "cuda_context_refresh",
        "verification": "strict_idle",
        "access": None,
        "default_mode": "automatic",
    }
}


def _field(name: object) -> str:
    return name if isinstance(name, str) and _FIELD.fullmatch(name) else "unknown"


def load_workarounds(path: Path) -> Document:
    """Read local YAML without allowing executable resolvers or plugin imports.

    Parameters
    ----------
    path
        Operator file on the invoking host.

    Returns
    -------
    dict
        Field overrides for server-side composition. The path stays local.
    """
    try:
        config = OmegaConf.load(path)
        # Only simple policy-field references are eligible for interpolation.
        plain = OmegaConf.to_container(config, resolve=False, throw_on_missing=True)
        if "${" in re.sub(r"\$\{[.\w-]+\}", "", str(plain)):
            raise WorkaroundPolicyError("workarounds.interpolation")
        values = OmegaConf.to_container(config, resolve=True, throw_on_missing=True)
    except (
        YAMLError,
        OmegaConfBaseException,
        UnicodeError,
        OSError,
        TypeError,
        RecursionError,
    ):
        raise WorkaroundPolicyError("workarounds.yaml") from None
    if not isinstance(values, dict) or not all(isinstance(k, str) for k in values):
        raise WorkaroundPolicyError("workarounds")
    return {k: v for k, v in values.items() if isinstance(k, str)}


def _compose(
    registry: WorkaroundRegistry, policy: object
) -> dict[str, WorkaroundSettings]:
    if not isinstance(policy, dict) or policy.keys() != {"workarounds"}:
        raise WorkaroundPolicyError("workarounds")
    overrides = policy["workarounds"]
    if not isinstance(overrides, dict):
        raise WorkaroundPolicyError("workarounds")
    for name in overrides:
        if name not in registry:
            raise WorkaroundPolicyError("workarounds." + _field(name))
    settings = {}
    for name, handler in registry.items():
        root = "workarounds." + name
        raw = overrides.get(name, {})
        if not isinstance(raw, dict):
            raise WorkaroundPolicyError(root)
        try:
            effective = WorkaroundSettings.model_validate(
                {"mode": handler.default_mode, **raw}
            )
        except ValidationError as exc:
            error = exc.errors(include_input=False)[0]
            fields = [root, *(_field(k) for k in error["loc"])]
            issue = error.get("ctx", {}).get("error")
            if isinstance(issue, WorkaroundPolicyError):
                fields.append(str(issue))
            raise WorkaroundPolicyError(".".join(fields)) from None
        if effective.grant is not None and effective.grant != handler.access:
            raise WorkaroundPolicyError(root + ".grant")
        if effective.mode == "automatic":
            handler.authorize(effective)
        settings[name] = effective
    return settings


def _upgrade_v1(saved: Document) -> dict[str, WorkaroundSettings]:
    name = STALE_CUDA_UTILIZATION.name
    try:
        previous = dict(saved["workarounds"][name])
        detection = dict(previous["detection"])
        limit = detection.pop("max_memory_mib")
    except (KeyError, TypeError, ValueError):
        raise WorkaroundPolicyError("workarounds.revision") from None
    if (
        type(limit) is not int
        or limit < 0
        or (previous.get("mode") == "automatic" and limit > 4)
        or "vram_threshold_mib" in detection
        or "recovery" in previous
    ):
        raise WorkaroundPolicyError("workarounds.revision")
    previous["detection"] = {**detection, "vram_threshold_mib": limit + 1}
    settings = _compose(WORKAROUNDS, {"workarounds": {name: previous}})
    # Rebuild the canonical previous description from validated settings. Even a
    # self-consistent fingerprint on an incomplete or changed declaration fails.
    old = settings[name].model_dump(mode="json", exclude={"recovery"})
    old["detection"]["max_memory_mib"] = old["detection"].pop("vram_threshold_mib") - 1
    public = {"handlers": _V1_HANDLERS, "workarounds": {name: old}}
    if saved != {**public, "revision": fingerprint(public)}:
        raise WorkaroundPolicyError("workarounds.revision")
    return settings


class WorkaroundPolicy:
    """Publish whole-host policy revisions independently of allocation lifetimes.

    Parameters
    ----------
    store
        Single-writer store of the physical authority.
    path
        Optional YAML for initial policy creation. A durable revision survives restart.
    registry
        Trusted built-in declarations compiled into this installation.
    """

    def __init__(
        self,
        store: ManagerStore,
        path: Path | None = None,
        *,
        registry: WorkaroundRegistry = WORKAROUNDS,
    ):
        self.store = store
        self.lock = threading.RLock()
        self.registry = registry
        saved = store.documents(_KIND).get("active")
        if saved is None:
            initial = (
                load_workarounds(path) if path is not None else {"workarounds": {}}
            )
            self._commit(_compose(registry, initial))
            return
        if path is not None:
            _compose(registry, load_workarounds(path))
        if saved.get("revision") != fingerprint(
            {k: v for k, v in saved.items() if k != "revision"}
        ):
            raise WorkaroundPolicyError("workarounds.revision")
        if registry is WORKAROUNDS and saved.get("handlers") == _V1_HANDLERS:
            self._commit(_upgrade_v1(saved), previous=saved)
            return
        self._settings = _compose(registry, {"workarounds": saved.get("workarounds")})
        if self._describe(self._settings) != saved:
            raise WorkaroundPolicyError("workarounds.revision")
        self._revision = saved["revision"]

    def _describe(self, settings: dict[str, WorkaroundSettings]) -> Document:
        public = {
            "handlers": {
                k: {**v.model_dump(mode="json"), "default_mode": v.default_mode}
                for k, v in self.registry.items()
            },
            "workarounds": {k: v.model_dump(mode="json") for k, v in settings.items()},
        }
        return {"revision": fingerprint(public), **public}

    def _commit(
        self,
        settings: dict[str, WorkaroundSettings],
        *,
        previous: Document | None = None,
    ) -> None:
        snapshot = self._describe(settings)
        records = {(_KIND, "active"): snapshot}
        if previous:
            records[(_KIND, previous["revision"])] = previous
        self.store.put_documents(
            records,
            "workaround_policy_upgraded" if previous else "workaround_policy_applied",
            policy_revision=snapshot["revision"],
        )
        self._settings = settings
        self._revision = snapshot["revision"]

    @property
    def revision(self) -> str:
        """Return the fingerprint of the active settings and implementation contracts."""
        with self.lock:
            return self._revision

    def settings(self, name: str) -> WorkaroundSettings:
        """Look up the current immutable settings by registered handler name."""
        with self.lock:
            if name not in self._settings:
                raise WorkaroundPolicyError("workarounds." + _field(name))
            return self._settings[name]

    def handle(self, action: str, payload: Document) -> Document:
        """Handle an operator request after authentication by the host authority.

        Parameters
        ----------
        action, payload
            Active settings, preview, or compare-and-set application of a complete policy.

        Returns
        -------
        dict
            Validated settings and their canonical revision. Preview also reports
            the active predecessor for subsequent operator approval.
        """
        if action == "active" and not payload:
            with self.lock:
                return self._describe(self._settings)
        required = {"policy", "expected_revision"} if action == "apply" else {"policy"}
        if action not in ("preview", "apply") or payload.keys() != required:
            raise StateError(400, "invalid_workaround_request")
        try:
            candidate = _compose(self.registry, payload["policy"])
        except WorkaroundPolicyError as error:
            raise StateError(400, "invalid_" + str(error)) from None
        snapshot = self._describe(candidate)
        with self.lock:
            if action == "preview":
                return {**snapshot, "active_revision": self._revision}
            previous = payload["expected_revision"]
            if not isinstance(previous, str) or not re.fullmatch(
                "[0-9a-f]{64}", previous
            ):
                raise StateError(400, "invalid_expected_revision")
            if snapshot["revision"] != self._revision:
                if previous != self._revision:
                    raise StateError(409, "workaround_revision_conflict")
                self._commit(candidate)
            return snapshot
