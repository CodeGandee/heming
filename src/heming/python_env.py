"""Worker Python project bindings and read-only Pixi environment discovery."""

from __future__ import annotations

import os
import re
import stat
import time
import tomllib
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator

Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")]
EnvironmentName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,127}$")]
Row = dict[str, Any]


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _is_deployment(path: Path) -> bool:
    """Distinguish a final target run from a locally exported handoff."""
    return path.parent.name == "runs" and path.parent.parent.parent.name == "fleets"


def run_project_root(
    space: Path, fleet_id: str, run_id: str, member: str | None = None
) -> Path:
    """Return the dedicated worker project directory without consulting the host.

    Parameters
    ----------
    space
        Absolute target Heming space.
    fleet_id, run_id
        Validated identifiers of the owner.
    member
        Optional private prefix selected by the host.

    Returns
    -------
    Path
        Directory beside this run's agent workspaces.
    """
    return (
        space
        / "workspaces"
        / fleet_id
        / run_id
        / ("pixi" if member is None else "pixi-" + member)
    )


class PythonProject(_Record):
    """Describe one resolved project and its ownership boundary.

    Attributes
    ----------
    scope, fleet_id, run_id
        The owner of the project. A cross-fleet project has no owner IDs.
    template
        Approved installation template for a run-owned project.
    manifest
        Absolute Pixi manifest at the same location in both views.
    """

    scope: Literal["per-run", "cross-fleet", "per-fleet"]
    manifest: Path
    member: Identifier | None = Field(default=None, exclude_if=lambda v: v is None)
    read_only: bool = Field(default=False, exclude_if=lambda v: not v)
    fleet_id: Identifier | None = None
    # Preserve the existing wire format of shared projects and their receipts.
    run_id: Identifier | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    template: Identifier | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    @property
    def root(self) -> Path:
        """Return the directory containing the manifest."""
        return self.manifest.parent

    @model_validator(mode="after")
    def _validate_owner(self) -> Self:
        if (
            not self.manifest.is_absolute()
            or self.manifest.name != "pixi.toml"
            or self.root == Path("/")
            or ".." in self.root.parts
            or "runs" in self.root.parts
            or any(ord(c) < 32 for c in str(self.root))
        ):
            raise ValueError(
                "expected an absolute project pixi.toml outside run directories"
            )
        if self.scope == "per-run":
            if not self.fleet_id or not self.run_id or not self.template:
                raise ValueError(
                    "per-run projects require fleet_id, run_id and template"
                )
            if len(self.root.parents) < 4 or self.root != run_project_root(
                self.root.parents[3], self.fleet_id, self.run_id, self.member
            ):
                raise ValueError("foreign run workspace as Python project")
            return self
        if (
            self.member is not None
            or self.run_id is not None
            or self.template is not None
        ):
            raise ValueError("shared projects cannot specify run_id or template")
        if (self.scope == "per-fleet") != (self.fleet_id is not None):
            raise ValueError(
                "per-fleet projects require a fleet_id, cross-fleet projects omit it"
            )
        if "workspaces" in self.root.parts:
            suffix = self.root.parts[self.root.parts.index("workspaces") + 1 :]
            if not self.fleet_id or suffix not in (
                (self.fleet_id,),
                (self.fleet_id, "pixi"),
            ):
                raise ValueError("foreign fleet or run workspace as Python project")
        return self


class PythonPair(_Record):
    """Identify one environment by its project and Pixi name."""

    project: Identifier
    environment: EnvironmentName


class PythonBindings(_Record):
    """Resolve the immutable prepared choices for one roster.

    Attributes
    ----------
    fleet_id, projects
        Fleet and its declared project map.
    default, overrides
        Required run selection and optional choices by logical instance.
    """

    fleet_id: Identifier
    projects: dict[Identifier, PythonProject]
    default: PythonPair
    overrides: dict[Identifier, PythonPair] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_projects(self) -> Self:
        private = {k: p.member for k, p in self.projects.items() if p.member}
        if private and (
            len(set(private.values())) != len(private)
            or any(p.member is None and not p.read_only for p in self.projects.values())
        ):
            raise ValueError("shared writable projects alongside private workers")
        if (
            sum(
                p.scope == "per-run" and p.member is None
                for p in self.projects.values()
            )
            > 1
        ):
            raise ValueError("only one run-owned Python project can be selected")
        if len({p.root for p in self.projects.values()}) != len(self.projects):
            raise ValueError("duplicate Python project root")
        if any(p.fleet_id not in (None, self.fleet_id) for p in self.projects.values()):
            raise ValueError("foreign fleet Python project")
        if any(
            p.project not in self.projects
            for p in [self.default, *self.overrides.values()]
        ):
            raise ValueError("unknown Python project")
        return self

    def selection(self, aid: str) -> PythonPair:
        """Return the prepared selection restored by reset."""
        return self.overrides.get(aid, self.default)

    def for_member(self, aid: str) -> Self:
        """Limit mutable project discovery and selection to one bound worker."""
        projects = {k: p for k, p in self.projects.items() if p.member in (None, aid)}
        choice = self.selection(aid)
        if choice.project not in projects:
            raise ValueError("foreign private project selection")
        if len(projects) == len(self.projects):
            return self
        return type(self)(
            fleet_id=self.fleet_id,
            projects=projects,
            default=choice,
            overrides={aid: choice},
        )

    def check_run(
        self, run_id: str, workspace: Path | None, deployment: Path | None = None
    ) -> None:
        """Match run-owned projects to their enclosing target without host I/O.

        Parameters
        ----------
        run_id
            Logical run from the binding or service.
        workspace
            Planned target workspace when present in the handoff.
        deployment
            Local deployment path. An offline export can reside elsewhere.

        Raises
        ------
        ValueError
            A project belongs to a different workspace or deployment.
        """
        for project in self.projects.values():
            if project.scope != "per-run":
                continue
            if project.run_id != run_id or (
                workspace is not None and project.root.parent != workspace
            ):
                raise ValueError("foreign Python project owner or workspace")
            if deployment is not None and _is_deployment(deployment):
                space = deployment.parents[3]
                if (
                    deployment != space / "fleets" / self.fleet_id / "runs" / run_id
                    or project.root
                    != run_project_root(space, self.fleet_id, run_id, project.member)
                ):
                    raise ValueError("foreign Python project deployment")
            elif workspace is None:
                raise ValueError("missing workspace for run-owned Python project")


def _resolve(
    resources: Mapping[str, Any],
    fleet: str,
    run_id: str,
    workspace: Path | None,
    default: object,
    overrides: Mapping[str, Any],
    roster: Collection[str],
    run: Path,
) -> PythonBindings:
    projects = TypeAdapter(dict[Identifier, PythonProject]).validate_python(
        resources.get("python_projects")
    )
    aliases = TypeAdapter(dict[Identifier, PythonPair]).validate_python(
        resources.get("python_environments")
    )
    if any(p.member or p.read_only for p in projects.values()):
        raise ValueError("account-specific Python paths must come from the host")
    if any(v.project not in projects for v in aliases.values()):
        raise ValueError("unknown Python project in environment declaration")
    if not isinstance(default, str) or default not in aliases:
        raise ValueError("python_environment must select a declared environment")
    if (
        not isinstance(overrides, Mapping)
        or not overrides.keys() <= set(roster)
        or any(
            not isinstance(name, str) or name not in aliases
            for name in overrides.values()
        )
    ):
        raise ValueError("unknown worker or Python environment override")
    for project in projects.values():
        if project.manifest.resolve() != project.manifest or (
            project.scope != "per-run" and project.root.is_relative_to(run)
        ):
            raise ValueError("private or redirected Python project")
    bindings = PythonBindings(
        fleet_id=fleet,
        projects=projects,
        default=aliases[default],
        overrides={aid: aliases[name] for aid, name in overrides.items()},
    )
    bindings.check_run(run_id, workspace, run)
    return bindings


def _prepared(
    path: Path,
    runtime: Mapping[str, Any] | None = None,
    agents: Collection[str] | None = None,
) -> PythonBindings | None:
    from omegaconf import OmegaConf

    def read(file: str) -> Row:
        value = OmegaConf.to_container(OmegaConf.load(path / file), resolve=False)
        if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
            raise TypeError(f"expected mapping in {file}")
        return {k: v for k, v in value.items() if isinstance(k, str)}

    config = read("run-service/config.yaml")
    rows = read("run-service/agents.yaml").get("agents")
    if not isinstance(rows, dict) or not all(
        isinstance(r, dict) for r in rows.values()
    ):
        raise ValueError("invalid instance roster")
    if agents is not None and set(rows) != set(agents):
        raise ValueError("different Python resource roster")
    if not rows:
        return None
    if runtime is not None and any(
        config.get(key) != runtime.get(key) for key in ("fleet_id", "run_id")
    ):
        raise ValueError("foreign Python resource assignment")
    if (
        runtime is not None
        and "workspace_root" in runtime
        and (runtime["workspace_root"] != config.get("workspace_root"))
    ):
        raise ValueError("foreign Python resource workspace")
    resources = read("resources.yaml")
    # Preserve extension data in the authoring document. Operational project
    # identity is computed from the standard fields only.
    for field in ("python_projects", "python_environments"):
        catalog = resources.get(field)
        if isinstance(catalog, dict):
            for entry in catalog.values():
                if isinstance(entry, dict) and not isinstance(
                    entry.pop("extra", {}), dict
                ):
                    raise TypeError(f"{field}.extra must be a mapping")
    return _resolve(
        resources,
        config["fleet_id"],
        config["run_id"],
        Path(config["workspace_root"]) if config.get("workspace_root") else None,
        config.get("python_environment"),
        {
            k: r["python_environment"]
            for k, r in rows.items()
            if "python_environment" in r
        },
        rows,
        path.parent,
    )


def resolve_instantiation(path: Path) -> PythonBindings | None:
    """Read prepared fleet resources without installing any packages.

    Parameters
    ----------
    path
        Instantiation directory containing resources and run-service inputs.

    Returns
    -------
    PythonBindings or None
        Resolved project pairs, omitted for an empty worker roster.
    """
    if path.absolute() != path.resolve():
        raise ValueError("redirected Python instantiation")
    return _prepared(path.resolve())


def resolve_runtime(
    runtime: Mapping[str, Any], agents: Collection[str], run: Path
) -> PythonBindings | None:
    """Resolve runtime bindings against a selected fleet and run.

    Parameters
    ----------
    runtime
        Explicit Python resources or one prepared instantiation directory.
    agents
        Logical worker IDs from the verified roster.
    run
        Run directory excluded from project ownership.

    Returns
    -------
    PythonBindings or None
        Validated selections, or no bindings for a service-only deployment.
    """
    if not agents:
        return None
    if "instantiation" in runtime:
        path = Path(runtime["instantiation"])
        if (
            not path.is_absolute()
            or path.resolve() != path
            or any(
                key in runtime
                for key in (
                    "python_projects",
                    "python_environments",
                    "python_environment",
                    "python_overrides",
                )
            )
        ):
            raise ValueError("ambiguous or redirected Python instantiation")
        result = _prepared(path, runtime, agents)
    else:
        result = _resolve(
            runtime,
            runtime["fleet_id"],
            runtime.get("run_id", ""),
            Path(runtime["workspace_root"]) if runtime.get("workspace_root") else None,
            runtime.get("python_environment"),
            runtime.get("python_overrides", {}),
            agents,
            run.resolve(),
        )
    if result and any(
        p.root.is_relative_to(run.resolve()) for p in result.projects.values()
    ):
        raise ValueError("Python project overlaps private run directory")
    if result and _is_deployment(run):
        result.check_run(runtime["run_id"], None, run)
    return result


def _declared(project: PythonProject) -> set[str]:
    """Read a bounded regular manifest without evaluating project tasks."""
    path = project.manifest
    if path.parent.resolve(strict=True) != path.parent:
        raise ValueError("redirected project")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        limit = 2**20
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError("unsafe manifest")
        contents = stream.read(limit + 1)
        after = path.lstat()
        if (
            not os.path.samestat(before, after)
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
            or len(contents) != before.st_size
        ):
            raise ValueError("manifest changed")
    doc = tomllib.loads(contents.decode())
    table = doc.get("environments", {})
    if not isinstance(doc.get("workspace", doc.get("project")), dict) or not isinstance(
        table, dict
    ):
        raise TypeError("invalid project")
    return {
        "default",
        *(e for e in table if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,127}", e)),
    }


def _prefix(project: PythonProject, name: str) -> Path:
    return project.root / ".pixi" / "envs" / name


def _installed(prefix: Path, command: str) -> bool:
    try:
        if prefix.resolve(strict=True) != prefix:
            return False
        path = (prefix / "bin" / command).resolve(strict=True)
        return (
            path.is_relative_to(prefix) and path.is_file() and os.access(path, os.X_OK)
        )
    except (ValueError, OSError, RuntimeError):
        return False


def _entry(key: str, project: PythonProject, name: str, names: set[str] | None) -> Row:
    prefix = _prefix(project, name)
    reason = None
    if names is None:
        reason = "unreadable_project"
    elif name not in names:
        reason = "unknown_environment"
    elif not _installed(prefix, "python"):
        reason = "missing_interpreter"
    argv = [
        "pixi",
        "run",
        "--as-is",
        "--manifest-path",
        str(project.manifest),
        "--environment",
        name,
    ]
    return {
        "project": key,
        "scope": project.scope,
        "environment": name,
        "available": reason is None,
        "manifest": str(project.manifest),
        "interpreter": str(prefix / "bin/python"),
        "python_argv": argv + ["python"] if reason is None else [],
        "reason": reason,
        "observed_at": time.time(),
    }


def _names(project: PythonProject) -> set[str] | None:
    try:
        return _declared(project)
    except (ValueError, TypeError, OSError, RuntimeError, OverflowError):
        return None


def inventory(bindings: PythonBindings) -> list[Row]:
    """List declared environments and status without running project code.

    Parameters
    ----------
    bindings
        Prepared projects for this run.

    Returns
    -------
    list of dict
        Public observations. An unreadable project gets one diagnostic row.
    """
    rows = []
    for key, project in sorted(bindings.projects.items()):
        names = _names(project)
        for name in sorted(names or {"default"}):
            rows.append(_entry(key, project, name, names))
    return rows


def observe(bindings: PythonBindings, pair: PythonPair) -> Row:
    """Inspect the selected Python environment without executing project code.

    Parameters
    ----------
    bindings, pair
        Verified project set and effective choice.

    Returns
    -------
    dict
        Visible paths, availability and argument vectors, with no shell execution.
    """
    project = bindings.projects[pair.project]
    return _entry(pair.project, project, pair.environment, _names(project))
