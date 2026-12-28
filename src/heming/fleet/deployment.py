"""Resolve a validated Heming fleet binding without host or provider side effects."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from heming.service_bindings import ServiceBindings

from .binding import Row, Rows, verified_binding
from .common import canonical_revision


@dataclass(frozen=True, slots=True)
class FleetDeployment:
    """Keep effective fleet materials and provider scope distinct.

    Attributes
    ----------
    fleet, docs
        Validated frozen specification and current instantiation documents.
    assignment, assignment_revision
        Private logical worker assignments and their resource-bound revision.
    resources, resource_revision
        Provider-facing choices before target-specific pins and grant issuance.
    guidance_binding_sha256
        Integrity reference for the operator's private composition, if selected.
    """

    fleet: Row
    docs: Rows
    assignment: Row
    assignment_revision: str
    resources: Row
    resource_revision: str
    guidance_binding_sha256: str | None = None


def _without_extensions(records: Rows) -> Rows:
    return {
        name: {key: value for key, value in record.items() if key != "extra"}
        for name, record in records.items()
    }


def _resources(fleet: Row, docs: Rows, identity: Row) -> Row:
    config = docs["config"]
    bindings = ServiceBindings.from_documents(docs["resources"], config)
    routes = {service.provider for service in bindings.services.values()}
    git = config["git"]
    result: Row = {
        **identity,
        "task_runtime": config["task_runtime"],
        "task_revision": config["task_revision"],
        "service_bindings_version": bindings.schema_version,
        "services": {
            name: binding.model_dump(mode="json", exclude_none=True)
            for name, binding in bindings.services.items()
        },
        "service_providers": {
            name: bindings.service_providers[name].model_dump(
                mode="json", exclude={"extra"}, exclude_none=True
            )
            for name in sorted(routes)
        },
        "git": {
            **git,
            "default_branch": fleet["services"]["git"]["repositories"][
                git["repository"]
            ]["default_branch"],
            "protected_branches": sorted(git["protected_branches"]),
            "branches": {aid: row["git_branch"] for aid, row in docs["agents"].items()},
        },
    }
    if chat := config.get("chat"):
        result["chat"] = {
            **chat,
            "groups": {
                key: {**group, "members": sorted(group["members"])}
                for key, group in chat["groups"].items()
            },
        }
    if mail := config.get("email"):
        result["email"] = mail
    if observer := config.get("model_observer"):
        result["model_observer"] = {**observer, "members": sorted(observer["members"])}
    if extra_services := config.get("extra_services"):
        result["extra_services"] = extra_services
    if task_binding := config.get("task_binding"):
        result["task_binding"] = task_binding
    if run_policy := config.get("run_policy"):
        result["run_policy"] = run_policy
    return result


def resolve_deployment(
    root: Path, *, expected_registration: str | None = None
) -> FleetDeployment:
    """Resolve the current run and compute its two independent identities.

    Parameters
    ----------
    root : Path
        Effective instantiation directory adjacent to the frozen inputs.
    expected_registration : str or None, optional
        Existing host identity to require on replay, if available.

    Returns
    -------
    FleetDeployment
        Current documents and canonical resource and assignment records. No
        native object is created and no contact or grant is issued.
    """
    fleet, docs, guidance = verified_binding(root)
    config = docs["config"]
    identity = {key: config[key] for key in ("fleet_id", "run_id", "registration")}
    if (
        expected_registration is not None
        and identity["registration"] != expected_registration
    ):
        raise ValueError("config.registration conflicts with the staged run")
    resources = _resources(fleet, docs, identity)
    resource_revision = canonical_revision(resources)
    assignment: Row = {
        **identity,
        "task": {**fleet["task"], "guidance_sha256": guidance.seed_sha256},
        "agents": _without_extensions(docs["agents"]),
        "teams": _without_extensions(docs["teams"]["teams"]),
        "handoffs": docs["teams"].get("handoffs", []),
        "resource_revision": resource_revision,
    }
    if communication := docs["teams"].get("communication"):
        assignment["communication"] = communication
    return FleetDeployment(
        fleet=fleet,
        docs=docs,
        resources=resources,
        resource_revision=resource_revision,
        assignment=assignment,
        assignment_revision=canonical_revision(assignment),
        guidance_binding_sha256=guidance.binding_sha256,
    )
