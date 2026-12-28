"""Host-owned GPU signal and busyness settings for registered fleets."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Self

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .contracts import fingerprint

_GB = 10**9


class GpuPolicyError(ValueError):
    """An invalid operator setting, identified without echoing its value."""


class _Settings(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, allow_inf_nan=False
    )


def _resolve_size(data: object, prefix: str) -> object:
    """Select exactly one size before injecting defaults, including explicit zero."""
    if not isinstance(data, Mapping):
        return data
    gb, ratio = f"{prefix}_gb", f"{prefix}_ratio"
    if gb in data and ratio in data:
        raise ValueError(f"{gb} and {ratio} are mutually exclusive")
    if gb not in data and ratio not in data:
        return {**data, ratio: 0.01}
    if data.get(gb if gb in data else ratio) is None:
        raise ValueError(f"{gb} or {ratio} must be numeric")
    return data


def _bytes(gb: float | None, ratio: float | None, total_bytes: int) -> Decimal:
    if gb is not None:
        return Decimal(str(gb)) * _GB
    if ratio is None or total_bytes <= 0:
        raise ValueError("verified GPU memory total required")
    return Decimal(str(ratio)) * total_bytes


class VramReservation(_Settings):
    """Memory reservation in decimal GB or a fraction of physical memory."""

    target_gb: float | None = Field(default=None, ge=0, exclude_if=lambda n: n is None)
    target_ratio: float | None = Field(
        default=None, ge=0, le=1, exclude_if=lambda n: n is None
    )
    release_on_booking: bool = False

    @model_validator(mode="before")
    @classmethod
    def _select(cls, data: object) -> object:
        return _resolve_size(data, "target")

    def target_bytes(self, total_bytes: int) -> int:
        """Resolve the requested whole bytes before driver alignment.

        Parameters
        ----------
        total_bytes
            Verified memory total on the selected UUID.

        Returns
        -------
        int
            Bytes to request. Zero disables memory signaling.
        """
        return math.ceil(_bytes(self.target_gb, self.target_ratio, total_bytes))


class SmReservation(_Settings):
    """Best-effort GPU utilization signal, in percentage points."""

    target_utilization_pct: float = Field(default=0.0, ge=0, le=100)
    release_on_booking: bool = True


class GpuReservation(_Settings):
    """Independent signals for each eligible unbooked device."""

    vram: VramReservation = Field(default_factory=VramReservation)
    sm: SmReservation = Field(default_factory=SmReservation)


class VramThreshold(_Settings):
    """Inclusive external memory threshold for measured busyness."""

    threshold_gb: float | None = Field(
        default=None, gt=0, exclude_if=lambda n: n is None
    )
    threshold_ratio: float | None = Field(
        default=None, gt=0, le=1, exclude_if=lambda n: n is None
    )

    @model_validator(mode="before")
    @classmethod
    def _select(cls, data: object) -> object:
        return _resolve_size(data, "threshold")

    def threshold_bytes(self, total_bytes: int) -> float:
        """Resolve the unrounded busy boundary for one device.

        Parameters
        ----------
        total_bytes
            Verified memory total on the selected UUID.

        Returns
        -------
        float
            Threshold in bytes before any display rounding.
        """
        return float(_bytes(self.threshold_gb, self.threshold_ratio, total_bytes))


class SmThreshold(_Settings):
    """Inclusive external activity threshold in percentage points."""

    threshold_utilization_pct: float = Field(default=5.0, gt=0, le=100)


class GpuBusyness(_Settings):
    """Rolling external-use thresholds and delay after the last busy observation."""

    averaging_window_seconds: float = Field(default=5.0, gt=0)
    cooldown_seconds: float = Field(default=5.0, ge=0)
    vram: VramThreshold = Field(default_factory=VramThreshold)
    sm: SmThreshold = Field(default_factory=SmThreshold)


class RecoveryPolicy(_Settings):
    """Independent verification schedule for quarantined devices."""

    enabled: bool = True
    interval_seconds: float = Field(default=60, gt=0)
    timeout_seconds: float = Field(default=5, gt=0)
    successful_probes: int = Field(default=2, gt=0)


class HealthPolicy(_Settings):
    """Observation, classification and escalation settings for the whole host.

    Notes
    -----
    The noise allowances apply to external load classification. Measurement
    profiles retain their independent, mandatory clean handoff requirements.
    """

    scan_interval_seconds: float = Field(default=0.25, gt=0)
    sample_max_age_seconds: float = Field(default=5, gt=0)
    probe_timeout_seconds: float = Field(default=5, gt=0)
    signal_settle_seconds: float = Field(default=1.1, gt=0)
    signal_poll_seconds: float = Field(default=0.05, gt=0)
    max_residual_mib: int = Field(default=4, ge=0)
    max_unattributed_utilization_pct: float = Field(default=0, ge=0, le=100)
    suspect_utilization_pct: float = Field(default=100, gt=0, le=100)
    clean_samples: int = Field(default=2, gt=0)
    fault_window_seconds: float = Field(default=600, gt=0)
    faults_to_red: int = Field(default=3, gt=0)
    missing_confirmations: int = Field(default=1, gt=0)
    fault_cooldown_seconds: float = Field(default=30, ge=0)
    recovery: RecoveryPolicy = Field(default_factory=RecoveryPolicy)

    @model_validator(mode="after")
    def _timing(self) -> Self:
        if self.signal_poll_seconds > self.signal_settle_seconds:
            raise ValueError("signal_poll_seconds exceeds signal_settle_seconds")
        if self.scan_interval_seconds > self.sample_max_age_seconds:
            raise ValueError("scan_interval_seconds exceeds sample_max_age_seconds")
        return self


class GpuPolicy(_Settings):
    """Resolved host policy shared by every committed physical allocation."""

    gpu_reservation: GpuReservation = Field(default_factory=GpuReservation)
    gpu_busyness: GpuBusyness = Field(default_factory=GpuBusyness)
    gpu_health: HealthPolicy = Field(default_factory=HealthPolicy)

    @property
    def fingerprint(self) -> str:
        """Return the stable SHA-256 revision of the effective settings."""
        return fingerprint(self.model_dump(mode="json"))


def load_gpu_policy(path: Path | None) -> GpuPolicy:
    """Validate a local operator file before opening the host authority.

    Parameters
    ----------
    path
        YAML path or None for the built-in policy.

    Returns
    -------
    GpuPolicy
        Immutable settings with all defaults resolved.
    """
    if path is None:
        return GpuPolicy()
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if raw is None:
            raw = {}
        if not isinstance(raw, Mapping):
            raise TypeError("expected YAML mapping")
        return GpuPolicy.model_validate(raw)
    except ValidationError as exc:
        error = exc.errors(include_input=False, include_url=False)[0]
        field = ".".join(
            str(key) if re.fullmatch(r"[a-z_]{1,64}", str(key)) else "unknown"
            for key in error["loc"]
        )
        reason = error["msg"] if error["type"] == "value_error" else error["type"]
        raise GpuPolicyError(f"{field} ({reason})") from None
    except (
        OSError,
        TypeError,
        ValueError,
        yaml.YAMLError,
        RecursionError,
        OverflowError,
    ):
        raise GpuPolicyError("gpu-policy YAML") from None
