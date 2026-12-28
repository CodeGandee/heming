"""Unit tests for Heming fleet authoring, personas, self-organization, and plugins."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from heming.fleet import binding, deployment, materials, scaffold
from heming.fleet.binding_models import Bindings, RunPolicy, starter_bindings
from heming.fleet.common import read_yaml, write_yaml, yaml_bytes
from heming.fleet.material_models import (
    FleetCommunication,
    FleetSpec,
    Team,
    TeamCharter,
)
from heming.fleet.system_skills import (
    HARNESS,
    augment_harness_bundle,
)
from heming.plugins import (
    BaseFacilityPlugin,
    BaseServiceProviderPlugin,
    BaseTaskPlugin,
    FacilityTopic,
    PluginRegistry,
    ServiceKindSpec,
    SkillFragment,
    reset_registry,
    set_registry,
)
from heming_fleet_mgr.catalog import installed_catalog


class _DebateTaskPlugin(BaseTaskPlugin):
    """Test TaskPlugin validating structured debate specs and policy extensions."""

    def __init__(self) -> None:
        super().__init__(kind="structured-debate", policy_section="debate_limits")

    def validate_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        services: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        del services
        rounds = task_spec.get("max_rounds")
        if type(rounds) is not int or rounds < 1:
            raise ValueError("structured-debate requires positive integer max_rounds")
        return {"max_rounds": rounds, "topic": str(task_spec.get("topic", "general"))}

    def freeze_task(
        self,
        task_spec: Mapping[str, Any],
        *,
        source_root: Path | None = None,
        files: Mapping[str, bytes] | None = None,
    ) -> dict[str, Any]:
        del source_root, files
        normalized = self.validate_task(task_spec)
        return {**normalized, "frozen": True}

    def bind_task(
        self,
        frozen_spec: Mapping[str, Any],
        *,
        bindings: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        del bindings
        return {
            "kind": self.kind,
            "max_rounds": frozen_spec["max_rounds"],
            "bound": True,
        }

    def validate_policy(self, policy: Mapping[str, Any]) -> dict[str, Any]:
        budget = policy.get("max_messages_per_round")
        if type(budget) is not int or budget < 1:
            raise ValueError("debate_limits.max_messages_per_round must be positive")
        return {"max_messages_per_round": budget}


class _ArtifactStorePlugin(BaseServiceProviderPlugin):
    """Test ServiceProviderPlugin for custom extra_services."""

    def __init__(self) -> None:
        super().__init__(
            ServiceKindSpec(
                kind="artifact-store",
                service_names=("artifacts",),
                allowed_schemes=frozenset({"https"}),
            )
        )


class _ExtraFacilityPlugin(BaseFacilityPlugin):
    """Test FacilityPlugin contributing a custom facility page to the harness."""

    def __init__(self) -> None:
        super().__init__("sandbox-facility")

    def topics(self) -> Sequence[FacilityTopic]:
        return (
            FacilityTopic(
                name="sandbox",
                title="Sandbox runner",
                summary="Run isolated checks in the workspace sandbox",
            ),
        )

    def skill_fragments(self) -> Sequence[SkillFragment]:
        return (
            SkillFragment(
                relative_path="facilities/sandbox.md",
                content=(
                    b"# Sandbox runner\n\n"
                    b"1. Run `heming-run-mgr agent how sandbox` for current limits.\n\n"
                    b"- Recovery: inspect the job status before retrying.\n"
                ),
                facility_summary="How can I run an isolated sandbox check?",
            ),
        )


@pytest.fixture(autouse=True)
def _clean_registry() -> Any:
    reset_registry()
    yield
    reset_registry()


def test_multi_worker_team_does_not_require_handoffs() -> None:
    """Teams with >1 worker self-organize freely without static handoffs."""
    team = Team.model_validate(
        {
            "charter": {
                "mission": "Investigate and verify design hypotheses collaboratively.",
                "norms": ["Share counterexamples early.", "Cite commit hashes."],
                "decision_making": "Rough consensus backed by reproducible tests.",
            },
            "roles": {
                "builder": {"class": "researcher", "count": 2},
                "critic": {"class": "researcher", "count": 1},
            },
        }
    )
    assert isinstance(team.charter, TeamCharter)
    assert team.handoffs == []
    assert sum(role.count for role in team.roles.values()) == 3

    # String charter is also accepted, and optional advisory handoffs validate role names.
    with_handoff = Team.model_validate(
        {
            "charter": "Explore options and review each proposal before merging.",
            "roles": {
                "builder": {"class": "researcher", "count": 2},
                "critic": {"class": "researcher", "count": 1},
            },
            "handoffs": [
                {
                    "from": "builder",
                    "to": "critic",
                    "event": "ready_for_review",
                    "channel": "chat",
                }
            ],
        }
    )
    assert len(with_handoff.handoffs) == 1

    with pytest.raises(ValidationError):
        Team.model_validate(
            {
                "roles": {"builder": {"class": "researcher", "count": 2}},
                "handoffs": [
                    {
                        "from": "builder",
                        "to": "missing",
                        "event": "review",
                        "channel": "chat",
                    }
                ],
            }
        )


def test_communication_topology_validation() -> None:
    """Validate all four communication topologies and cross-team constraints."""
    team_only = FleetCommunication.model_validate({"topology": "team-only"})
    assert team_only.cross_team is not None and not team_only.cross_team.enabled

    with pytest.raises(ValidationError):
        FleetCommunication.model_validate(
            {
                "topology": "team-only",
                "cross_team": {"enabled": True, "discovery": "summary"},
            }
        )

    cross_team = FleetCommunication.model_validate(
        {
            "topology": "cross-team",
            "cross_team": {
                "enabled": True,
                "discovery": "summary",
                "channels": ["chat"],
                "allowed_pairs": [["alpha", "beta"]],
                "liaison_roles": [
                    {"team": "alpha", "role": "lead"},
                    {"team": "beta", "role": "lead"},
                ],
            },
        }
    )
    assert cross_team.cross_team is not None and cross_team.cross_team.enabled

    open_fleet = FleetCommunication.model_validate({"topology": "open-fleet"})
    assert (
        open_fleet.cross_team is not None and open_fleet.cross_team.discovery == "full"
    )

    with pytest.raises(ValidationError):
        FleetCommunication.model_validate({"topology": "channel-groups"})

    groups = FleetCommunication.model_validate(
        {
            "topology": "channel-groups",
            "channel_groups": {
                "design-council": {
                    "members": {
                        "teams": ["alpha"],
                        "roles": [{"team": "beta", "role": "lead"}],
                    },
                    "channels": ["chat"],
                    "description": "Cross-team design sync",
                }
            },
        }
    )
    assert "design-council" in groups.channel_groups


def test_persona_composition_freeze_bind_and_peer_directory(tmp_path: Path) -> None:
    """Exercise Persona x Role/Class x ExecutionProfile across all authoring stages."""
    templates = tmp_path / "templates"
    scaffold.scaffold("template", templates)

    # Add two distinct reusable personas and a two-team template with cross-team topology.
    (templates / "personas/skeptic.yaml").write_bytes(
        yaml_bytes(
            {
                "name": "Skeptic",
                "summary": "Challenges assumptions and hunts for edge cases.",
                "occupation": {"title": "Adversarial verifier"},
                "skills": ["Edge-case analysis", "Fuzzing"],
                "behaviors": {"general": ["Never trust unverified benchmarks."]},
                "style": "Direct and questioning.",
                "communication_norms": ["Always include a minimal reproducer."],
            }
        )
    )
    (templates / "personas/synthesizer.yaml").write_bytes(
        yaml_bytes(
            {
                "name": "Synthesizer",
                "summary": "Integrates findings across sub-teams into coherent plans.",
                "occupation": {"title": "Research integrator"},
                "skills": ["Technical writing", "Trade-off synthesis"],
                "style": "Calm and structured.",
                "communication_norms": [
                    "Summarize open disagreements before concluding."
                ],
            }
        )
    )
    (templates / "teams/review").mkdir(parents=True, exist_ok=True)
    (templates / "teams/review/team.yaml").write_bytes(
        yaml_bytes(
            {
                "charter": {
                    "mission": "Critique and synthesize proposals from the core team.",
                    "norms": ["Focus on falsifiable claims."],
                },
                "roles": {
                    "critic": {
                        "agent": "../../agents/researcher.yaml",
                        "count": 1,
                        "persona": "../../personas/skeptic.yaml",
                    },
                    "editor": {
                        "agent": "../../agents/researcher.yaml",
                        "count": 1,
                        "persona": "../../personas/synthesizer.yaml",
                    },
                },
            }
        )
    )

    args = read_yaml(templates / "specialization-args.yaml")
    args["teams"]["core"]["role_counts"] = {"researcher": 2}
    args["teams"]["review"] = {
        "template": "review",
        "count": 1,
        "roles": {"critic": "researcher", "editor": "researcher"},
    }
    args["communication"] = {
        "topology": "cross-team",
        "cross_team": {
            "enabled": True,
            "discovery": "summary",
            "channels": ["chat"],
            "allowed_pairs": [["core", "review"]],
        },
    }

    spec_dir = tmp_path / "specialization"
    materials.specialize(templates, spec_dir, args, catalog=installed_catalog())
    inspected = materials.validate_specialization(spec_dir)
    assert inspected["communication"]["topology"] == "cross-team"

    run_dir = tmp_path / "runs/run-01"
    inputs_dir = run_dir / "inputs"
    materials.freeze(spec_dir, inputs_dir)

    bind_args = starter_bindings()
    bind_args["space"] = str(tmp_path / "space")
    bind_args["run_id"] = "run-01"
    # Give core-001-researcher-002 a distinct persona at bind time and a private override.
    bind_args["assignments"]["by_instance"] = {
        "core-001-researcher-002": {"persona": "synthesizer"}
    }
    bind_args["persona_overrides"] = {
        "core-001-researcher-001": {
            "behaviors": {
                "general": ["Private operator note: prioritize latency traces."]
            }
        }
    }

    bound_dir = run_dir / "instantiation"
    binding.bind(inputs_dir, bound_dir, bind_args)

    bound = binding.validate_bindings(bound_dir)
    agents = bound["agents"]
    teams = bound["teams"]

    # Check Persona x Role/Class x ExecutionProfile bindings.
    assert (
        agents["core-001-researcher-001"]["persona"]
        == "inputs/personas/researcher.yaml"
    )
    assert (
        agents["core-001-researcher-002"]["persona"]
        == "inputs/personas/synthesizer.yaml"
    )
    assert agents["review-001-critic-001"]["persona"] == "inputs/personas/skeptic.yaml"
    assert (
        agents["review-001-editor-001"]["persona"] == "inputs/personas/synthesizer.yaml"
    )

    # Private persona overrides appear in instructions/<id>/persona.md, NOT public agents.yaml or provenance.
    persona_md = (
        bound_dir / "instructions/core-001-researcher-001/persona.md"
    ).read_text()
    assert "Private operator note: prioritize latency traces." in persona_md
    assert (
        "Private operator note"
        not in (bound_dir / "run-service/agents.yaml").read_text()
    )
    assert (
        "Private operator note"
        not in (bound_dir / "provenance/manifest.yaml").read_text()
    )

    # Team charter and communication reachability are bound cleanly without handoffs.
    assert teams["handoffs"] == []
    assert teams["teams"]["review-001"]["charter"]["mission"].startswith("Critique")
    comm = teams["communication"]
    assert comm["topology"] == "cross-team"
    assert set(comm["reachable_peers"]["core-001-researcher-001"]) == {
        "core-001-researcher-002",
        "review-001-critic-001",
        "review-001-editor-001",
    }

    # Peer directory renders full card for same-team peer, summary card for cross-team peers.
    peers_md = (bound_dir / "instructions/core-001-researcher-001/peers.md").read_text()
    assert "### core-001-researcher-002 (Synthesizer)" in peers_md
    assert "### review-001-critic-001 (Skeptic)" in peers_md
    assert "Challenges assumptions and hunts for edge cases." in peers_md
    # Cross-team discovery is "summary", so critic's detailed skills/norms are omitted from core's view.
    assert "Always include a minimal reproducer." not in peers_md
    # Same-team peer (synthesizer) gets full card including norms.
    assert "Summarize open disagreements before concluding." in peers_md

    # Deployment resolution succeeds cleanly with communication included.
    resolved = deployment.resolve_deployment(bound_dir)
    assert resolved.assignment["communication"]["topology"] == "cross-team"
    assert len(resolved.assignment_revision) == 64
    assert len(resolved.resource_revision) == 64


def test_team_only_and_channel_groups_isolation(tmp_path: Path) -> None:
    """Verify team-only hides cross-team peers and channel-groups isolates by group."""
    spec_dir = tmp_path / "spec"
    scaffold.scaffold("specialization", spec_dir, catalog=installed_catalog())
    fleet_path = spec_dir / "fleet-spec.yaml"
    fleet = read_yaml(fleet_path)
    fleet["teams"]["core"]["count"] = 2
    fleet["communication"] = {"topology": "team-only"}
    write_yaml(fleet_path, fleet)
    team_path = spec_dir / "teams/core/team.yaml"
    team = read_yaml(team_path)
    team["roles"]["researcher"]["count"] = 2
    write_yaml(team_path, team)

    run_dir = tmp_path / "runs/iso"
    materials.freeze(spec_dir, run_dir / "inputs")
    bind_args = starter_bindings()
    bind_args["space"] = str(tmp_path / "space")
    bind_args["run_id"] = "iso"
    binding.bind(run_dir / "inputs", run_dir / "instantiation", bind_args)

    bound = binding.validate_bindings(run_dir / "instantiation")
    peers = bound["teams"]["communication"]["reachable_peers"]
    assert peers["core-001-researcher-001"] == ["core-001-researcher-002"]
    assert peers["core-002-researcher-001"] == ["core-002-researcher-002"]

    # Now switch to explicit channel-groups topology with a subset group.
    fleet["communication"] = {
        "topology": "channel-groups",
        "channel_groups": {
            "all-researchers": {
                "members": {"classes": ["researcher"]},
                "channels": ["chat"],
                "description": "Shared research channel",
            }
        },
    }
    write_yaml(fleet_path, fleet)
    run2 = tmp_path / "runs/groups"
    materials.freeze(spec_dir, run2 / "inputs")
    bind_args["run_id"] = "groups"
    binding.bind(run2 / "inputs", run2 / "instantiation", bind_args)
    bound2 = binding.validate_bindings(run2 / "instantiation")
    comm2 = bound2["teams"]["communication"]
    assert comm2["topology"] == "channel-groups"
    assert len(comm2["channel_groups"]["all-researchers"]["members"]) == 4
    assert len(comm2["reachable_peers"]["core-001-researcher-001"]) == 3


def test_task_plugin_extra_service_and_run_policy_extensions(tmp_path: Path) -> None:
    """Delegate task validation/freeze/bind, extra_services, and RunPolicy to plugins."""
    registry = PluginRegistry(include_builtins=True)
    registry.register_task(_DebateTaskPlugin())
    registry.register_service_provider(_ArtifactStorePlugin())
    set_registry(registry)

    spec_dir = tmp_path / "spec"
    scaffold.scaffold("specialization", spec_dir, catalog=installed_catalog())
    fleet_path = spec_dir / "fleet-spec.yaml"
    fleet = read_yaml(fleet_path)
    fleet["task"] = {
        "kind": "structured-debate",
        "task_id": "debate-01",
        "guidance": "guidance.yaml",
        "spec": {"max_rounds": 3, "topic": "memory-models"},
    }
    fleet["services"]["extra_services"] = {
        "artifacts": {"provider": "artifact-store", "retention_days": 7}
    }
    write_yaml(fleet_path, fleet)

    # Verify invalid task.spec is rejected by the TaskPlugin.
    bad_fleet = read_yaml(fleet_path)
    bad_fleet["task"]["spec"]["max_rounds"] = 0
    write_yaml(fleet_path, bad_fleet)
    with pytest.raises(ValueError, match="positive integer max_rounds"):
        materials.validate_specialization(spec_dir)

    write_yaml(fleet_path, fleet)
    run_dir = tmp_path / "runs/plugin-run"
    materials.freeze(spec_dir, run_dir / "inputs")
    frozen = read_yaml(run_dir / "inputs/fleet-spec.yaml")
    assert frozen["task"]["kind"] == "structured-debate"
    assert frozen["task"]["spec"] == {
        "max_rounds": 3,
        "topic": "memory-models",
        "frozen": True,
    }

    bind_args = starter_bindings()
    bind_args["space"] = str(tmp_path / "space")
    bind_args["run_id"] = "plugin-run"
    bind_args["resources"]["service_providers"]["store"] = {
        "kind": "artifact-store",
        "endpoint": "https://artifacts.example.invalid/v1",
    }
    bind_args["services"]["artifacts"] = {
        "provider": "store",
        "provisioning": "managed",
    }
    bind_args["run_policy"] = {
        "extensions": {"debate_limits": {"max_messages_per_round": 5}}
    }
    binding.bind(run_dir / "inputs", run_dir / "instantiation", bind_args)

    bound = binding.validate_bindings(run_dir / "instantiation")
    assert bound["config"]["task_binding"] == {
        "kind": "structured-debate",
        "max_rounds": 3,
        "bound": True,
    }
    assert bound["config"]["extra_services"]["artifacts"]["retention_days"] == 7
    assert bound["config"]["run_policy"]["extensions"]["debate_limits"] == {
        "max_messages_per_round": 5
    }

    # Unknown RunPolicy extension section fails closed.
    bind_args["run_policy"] = {"extensions": {"unknown_section": {"k": 1}}}
    with pytest.raises(ValueError, match="unknown run_policy extension section"):
        binding.bind(
            run_dir / "inputs",
            run_dir / "instantiation-bad",
            bind_args,
        )


def test_unknown_task_kind_rejected(tmp_path: Path) -> None:
    """Unknown task kinds fail closed when no matching TaskPlugin is registered."""
    spec_dir = tmp_path / "spec"
    scaffold.scaffold("specialization", spec_dir, catalog=installed_catalog())
    fleet_path = spec_dir / "fleet-spec.yaml"
    fleet = read_yaml(fleet_path)
    fleet["task"]["kind"] = "nonexistent-domain"
    write_yaml(fleet_path, fleet)
    with pytest.raises(ValueError, match="Unknown task kind"):
        materials.validate_specialization(spec_dir)


def test_facility_plugin_augments_harness_bundle() -> None:
    """FacilityPlugin fragments integrate cleanly into heming-agent-harness."""
    base = installed_catalog(include_plugins=False)[HARNESS]
    assert "references/facilities/sandbox.md" not in base.files

    registry = PluginRegistry(include_builtins=True)
    registry.register_facility(_ExtraFacilityPlugin())
    augmented = augment_harness_bundle(base, registry=registry)

    assert augmented.digest != base.digest
    assert "references/facilities/sandbox.md" in augmented.files
    index_text = augmented.files["references/facilities.md"].decode("utf-8")
    assert (
        "| `sandbox` | How can I run an isolated sandbox check? | [Sandbox runner](facilities/sandbox.md) |"
        in index_text
    )


def test_run_policy_and_bindings_have_no_domain_hardcoding() -> None:
    """Core models expose generic extensions without domain-specific fields."""
    policy = RunPolicy()
    assert policy.extensions == {}
    with pytest.raises(ValidationError):
        RunPolicy.model_validate({"unknown_field": {}})
    schema = FleetSpec.model_json_schema(by_alias=True)
    schema_text = str(schema)
    assert "competition_id" not in schema_text
    assert "scoring" not in schema_text
    assert "Bindings" in str(Bindings.model_json_schema())


def test_final_roster_controls_grants_and_binding_revision(tmp_path: Path) -> None:
    from shutil import copytree

    from heming.plugins import TaskBindingContext, TaskRuntimeSpec

    class Reports(BaseTaskPlugin):
        def declare_runtime(self, context: TaskBindingContext) -> TaskRuntimeSpec:
            schema = {"type": "object", "additionalProperties": False}
            assert context.services["chat"]["kind"] == "cccc"
            return TaskRuntimeSpec.model_validate(
                {
                    "services": [
                        {
                            "role": "report",
                            "image_key": "reports",
                            "protocol": "v1",
                            "private_port": 445,
                        }
                    ],
                    "resources": [
                        {
                            "role": "report",
                            "kind": "slot",
                            "purpose": "issue",
                            "quantity": 1,
                        }
                    ],
                    "operations": [
                        {
                            "name": "report.publish",
                            "service": "report",
                            "action": "publish",
                            "targets": {
                                mid: [row.team]
                                for mid, row in context.members.items()
                                if row.role == "synthesizer"
                            },
                            "access": "mediated",
                            "mutating": True,
                            "input_schema": schema,
                            "result_schema": schema,
                        }
                    ],
                }
            )

    registry = PluginRegistry()
    registry.register_task(Reports("reports"))
    set_registry(registry)
    src = copytree(Path("examples/research-debate-fleet"), tmp_path / "source")
    spec = read_yaml(src / "fleet-spec.yaml")
    spec["task"]["kind"] = "reports"
    spec["teams"]["critique"]["count"] = 2
    write_yaml(src / "fleet-spec.yaml", spec)
    materials.freeze(src, tmp_path / "inputs")
    root = tmp_path / "instantiation"
    binding.bind(tmp_path / "inputs", root, read_yaml(src / "bindings.yaml"))
    config = root / "run-service/config.yaml"
    original = read_yaml(config)
    runtime = original["task_runtime"]
    assert runtime["operations"][0]["targets"] == {
        f"critique-00{i}-synthesizer-001": [f"critique-00{i}"] for i in (1, 2)
    }
    assert runtime["resources"] == [
        {"role": "report", "kind": "slot", "quantity": 1, "purpose": "issue"}
    ]
    spec["task"]["kind"] = "general"
    write_yaml(src / "fleet-spec.yaml", spec)
    resolved = deployment.resolve_deployment(root)
    assert not resolved.assignment["handoffs"]
    assert resolved.resources["task_runtime"] == runtime
    for key in ("task_binding", "grant", "role"):
        edited = read_yaml(config)
        if key == "task_binding":
            edited[key]["forged"] = True
        elif key == "grant":
            edited["task_runtime"]["operations"][0]["targets"][
                "critique-001-skeptic-001"
            ] = ["critique-001"]
        else:
            edited["task_runtime"]["services"][0]["role"] = "other"
        write_yaml(config, edited)
        with pytest.raises(ValueError, match="task binding"):
            binding.validate_bindings(root)
        write_yaml(config, original)
    resources = root / "resources.yaml"
    data = read_yaml(resources)
    data["service_providers"]["debate-chat"]["endpoint"] = "https://other.invalid"
    write_yaml(resources, data)
    with pytest.raises(ValueError, match="task binding"):
        deployment.resolve_deployment(root)


def test_nested_provider_view_checked_offline() -> None:
    from heming.service_bindings import ServiceBindings

    class Strict(_ArtifactStorePlugin):
        def validate_consumer_view(
            self, service_name, assignment, view, *, effective_endpoint
        ):
            if view.get("retention_days") != 7:
                raise ValueError("invalid retention")

    reg = PluginRegistry()
    reg.register_service_provider(Strict())
    set_registry(reg)
    catalog = {
        "service_providers": {
            "store": {"kind": "artifact-store", "endpoint": "https://example.org"}
        }
    }
    cfg = {"services": {"artifacts": {"provider": "store", "provisioning": "managed"}}}

    def check(**params):
        return ServiceBindings.from_documents(
            catalog, {**cfg, "extra_services": {"artifacts": params}}
        )

    assert check(retention_days=7).provider("artifacts").kind == "artifact-store"
    for params in (
        {"provider": "other"},
        {"endpoint": "https://other.org"},
        {"retention_days": 6},
    ):
        with pytest.raises(ValueError):
            check(**params)
    with pytest.raises(ValueError):
        ServiceBindings.from_documents({"service_providers": {}}, cfg)
