"""Versioned operator records for preparation, startup and independent wave admission."""

from __future__ import annotations

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

type Name = Annotated[str, Field(min_length=1, pattern=r"^\S+$")]
type Positive = Annotated[int, Field(gt=0)]
type Timestamp = Annotated[float, Field(gt=0, allow_inf_nan=False)]


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class DeploymentScope(_Record):
    """Live registration and immutable container identity for a single startup."""

    run_id: Name
    revision: Name
    registration_id: Name
    generation: Positive
    container_id: Name
    container_started_at: Name
    allocation_id: Name | None = None
    allocation_generation: Positive | None = None

    @model_validator(mode="after")
    def _pair(self) -> Self:
        if (self.allocation_id is None) != (self.allocation_generation is None):
            raise ValueError("incomplete allocation identity")
        return self


class Startup(_Record):
    """Separate setup supervision deadline from authoring time."""

    version: Literal["v1"]
    scope: DeploymentScope
    owner: Name
    roster: list[Name] = Field(min_length=1)
    started: Timestamp
    setup_deadline: Timestamp

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.started >= self.setup_deadline or len(set(self.roster)) != len(
            self.roster
        ):
            raise ValueError("invalid setup deadline or roster")
        return self


class Session(_Record):
    """One public native identity observed under the protected cohort."""

    native_id: Name
    generation: Name
    native_session_id: Name


class Readiness(_Record):
    """Redacted observations with no implied permission to start work."""

    version: Literal["v1"]
    scope: DeploymentScope
    sessions: dict[Name, Session]
    services: dict[Name, str]
    issues: dict[Name, str]
    binding_digest: str = ""
    observed_at: Timestamp
    durations_s: dict[Name, Annotated[float, Field(ge=0, allow_inf_nan=False)]]
    retries: int = Field(default=0, ge=0)

    def check(self, startup: Startup) -> None:
        """Reject stale deployments, unnamed absences and duplicate bindings."""
        if self.scope != startup.scope:
            raise ValueError("stale deployment")
        if set(self.sessions).difference(startup.roster) or set(
            startup.roster
        ).difference(self.sessions, self.issues):
            raise ValueError("unresolved startup roster")
        for attr in ("native_id", "native_session_id"):
            if len({getattr(value, attr) for value in self.sessions.values()}) != len(
                self.sessions
            ):
                raise ValueError("duplicate session identity")


class Attempt(_Record):
    """Correlate one bounded opt-in trial independently of the wave."""

    version: Literal["v1"]
    scope: DeploymentScope
    attempt_id: Name
    owner: Name
    worker: Name | None
    started: Timestamp
    expires: Timestamp
    outcome: Literal[
        "running",
        "passed",
        "failed",
        "incomplete",
        "cancelled",
        "timed_out",
        "interrupted",
    ]
    coverage: list[str]
    untested: list[str]
    detail: str = ""
    finished: Timestamp | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.expires <= self.started or (self.outcome == "running") != (
            self.finished is None
        ):
            raise ValueError("invalid trial times")
        if self.finished is not None and self.finished < self.started:
            raise ValueError("trial finished before start")
        if self.outcome == "passed" and (
            not self.worker
            or not self.coverage
            or not self.finished
            or self.finished > self.expires
        ):
            raise ValueError("incomplete trial")
        return self


class Kickoff(_Record):
    """Authenticated wave admission identity bound to a verified startup."""

    version: Literal["v1"]
    run_id: Name
    registration_id: Name
    revision: Name
    generation: Positive
    roster: list[Name] = Field(min_length=1)
    owner: Name
    wave_id: Name
    deadline_utc: Timestamp
    case_ids: list[Name] = Field(default_factory=list, max_length=1)
    schedule_revision: Name | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if bool(self.case_ids) != bool(self.schedule_revision) or len(
            set(self.roster)
        ) != len(self.roster):
            raise ValueError("conflicting wave identity")
        return self

    def verify(self, startup: Startup) -> None:
        """Bind the wave to its startup without consulting any trial records."""
        if (
            self.run_id,
            self.registration_id,
            self.generation,
            self.revision,
            self.owner,
            self.roster,
        ) != (
            startup.scope.run_id,
            startup.scope.registration_id,
            startup.scope.generation,
            startup.scope.revision,
            startup.owner,
            startup.roster,
        ):
            raise ValueError("conflicting kickoff scope")
