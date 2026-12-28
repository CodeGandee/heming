"""Unit tests for Heming support contracts, rich peer discovery, and plugin extensibility."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from pydantic import ValidationError

from heming.plugins import (
    BaseServiceProviderPlugin,
    PluginRegistry,
    ServiceKindSpec,
    get_registry,
    reset_registry,
    set_registry,
)
from heming.support import (
    CLIENT_PORTS,
    CONFIGURED,
    OPERATOR,
    PORTS,
    REFERENCE_BRANCH,
    TEST_ACCOUNT,
    Agent,
    ExportFile,
    ExportIndex,
    Request,
    Resource,
    Service,
    bundled_origin,
    configured_services,
    postgres_dependent_services,
    revision_for,
    support_client_ports,
    support_ports,
)
from heming.support_installation import installation_alias


@pytest.fixture(autouse=True)
def _clean_registry() -> Iterator[None]:
    """Keep plugin registry isolated between tests."""
    reset_registry()
    set_registry(PluginRegistry(include_builtins=True))
    yield
    reset_registry()


def _base_request(**overrides: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "schema_version": 2,
        "fleet_id": "research-fleet",
        "run_id": "run-1",
        "registration_id": "a" * 24,
        "services": {
            "forgejo": {
                "mode": "provision",
                "owner": "run",
                "endpoint": "http://support:3000",
                "repository": "project",
            },
            "cccc": {
                "mode": "provision",
                "owner": "run",
                "endpoint": "http://127.0.0.1:8849",
                "groups": {"alpha": "alpha-chat"},
            },
        },
        "agents": [
            {
                "agent_id": "ada",
                "worker_dir": "/work/ada",
                "chat_group": "alpha",
                "git_account": "ada",
                "branch": "agents/ada",
                "persona_name": "Ada",
                "persona_summary": "Explores novel algorithmic hypotheses.",
                "role": "researcher",
                "team": "alpha",
                "skills": ["algorithms", "analysis"],
                "communication_norms": ["Share counterexamples early."],
            },
            {
                "agent_id": "grace",
                "worker_dir": "/work/grace",
                "chat_group": "alpha",
                "git_account": "grace",
                "branch": "agents/grace",
                "persona_name": "Grace",
                "persona_summary": "Verifies correctness and edge cases.",
                "role": "reviewer",
                "team": "alpha",
                "skills": ["verification", "testing"],
            },
        ],
        "seed": {
            "path": "/etc/heming/config/seed.bundle",
            "commit": "1" * 40,
            "sha256": "2" * 64,
        },
    }
    raw.update(overrides)
    raw["revision"] = revision_for(raw)
    return raw


def test_core_builtin_constants_are_domain_free() -> None:
    """Core built-in support constants contain only generic collaboration providers."""
    assert set(PORTS) == {"forgejo", "stalwart", "cccc", "observer"}
    assert set(CLIENT_PORTS) == {"forgejo", "stalwart", "cccc", "observer"}
    assert CONFIGURED == ("observer",)
    assert TEST_ACCOUNT == "heming-test"
    assert OPERATOR == "admin-operator"
    assert REFERENCE_BRANCH == "heming-tests/reference"
    assert bundled_origin("forgejo") == "http://support:3000"
    assert bundled_origin("cccc") == "http://127.0.0.1:8849"
    assert bundled_origin("stalwart") == "http://support:8080"
    assert bundled_origin("observer") == "http://support:8002"
    assert postgres_dependent_services() == frozenset({"forgejo", "stalwart"})


def test_request_and_extensions_roundtrip() -> None:
    """Request, Service, and Agent carry optional extension payloads under canonical revision."""
    raw = _base_request(
        extensions={"task_kind": "general", "custom_flag": True},
    )
    raw["services"]["forgejo"]["extensions"] = {"enable_mirror": True}
    raw["agents"][0]["extensions"] = {"budget_tier": "standard"}
    raw["revision"] = revision_for(raw)

    req = Request.model_validate(raw)
    assert req.extensions == {"task_kind": "general", "custom_flag": True}
    assert req.services["forgejo"].extensions == {"enable_mirror": True}
    assert req.agents[0].extensions == {"budget_tier": "standard"}
    assert req.agents[0].test_ref == "heming-tests/participants/ada"

    tampered = dict(raw)
    tampered["run_id"] = "run-2"
    with pytest.raises(ValidationError):
        Request.model_validate(tampered)


def test_plugin_service_provider_extends_ports_and_validation() -> None:
    """Registered ServiceProviderPlugin entries seamlessly extend support contracts."""

    class ArtifactStorePlugin(BaseServiceProviderPlugin):
        def __init__(self) -> None:
            super().__init__(
                ServiceKindSpec(
                    kind="artifact_store",
                    service_names=("artifacts",),
                    allowed_schemes=frozenset({"http", "https"}),
                    support_service_name="artifacts",
                    internal_port=18900,
                    client_port=8900,
                    configured=True,
                    requires_postgres=True,
                    worker_route_names=("artifacts",),
                )
            )

    get_registry(load_entrypoints=False).register_service_provider(
        ArtifactStorePlugin()
    )

    assert support_ports()["artifacts"] == 18900
    assert support_client_ports()["artifacts"] == 8900
    assert "artifacts" in configured_services()
    assert "artifacts" in postgres_dependent_services()
    assert bundled_origin("artifacts") == "http://support:8900"

    raw = _base_request()
    raw["services"]["artifacts"] = {
        "mode": "provision",
        "owner": "run",
        "endpoint": "http://support:8900",
        "extensions": {"retention_days": 7},
    }
    raw["revision"] = revision_for(raw)
    req = Request.model_validate(raw)
    assert req.services["artifacts"].extensions == {"retention_days": 7}

    # Installation-scoped origin uses heming-<hash> alias.
    raw["services"]["artifacts"]["installation_id"] = "lab-1"
    raw["services"]["artifacts"]["endpoint"] = (
        f"http://{installation_alias('lab-1')}:8900"
    )
    raw["revision"] = revision_for(raw)
    req2 = Request.model_validate(raw)
    assert req2.services["artifacts"].installation_id == "lab-1"

    # Resource validation delegates to the plugin's endpoint validator.
    res = Resource(
        service="artifacts",
        key="bucket/run",
        native_id="bucket-1",
        owner="run",
        endpoint="https://artifacts.example.test/runs",
    )
    assert res.service == "artifacts"


def test_run_local_plugin_service_without_internal_port() -> None:
    """Run-local plugin services with no internal support port validate cleanly."""

    class LocalRunnerPlugin(BaseServiceProviderPlugin):
        def __init__(self) -> None:
            super().__init__(
                ServiceKindSpec(
                    kind="local_runner",
                    service_names=("runner",),
                    allowed_schemes=frozenset({"http", "https"}),
                    support_service_name="runner",
                    internal_port=None,
                    client_port=8950,
                    configured=True,
                )
            )

    get_registry(load_entrypoints=False).register_service_provider(LocalRunnerPlugin())
    raw = _base_request()
    raw["services"]["runner"] = {
        "mode": "provision",
        "owner": "run",
        "endpoint": "http://support:8950",
    }
    raw["revision"] = revision_for(raw)
    req = Request.model_validate(raw)
    assert "runner" in req.services


def test_rich_peer_discovery_and_cross_team_channels() -> None:
    """Peer discovery exposes persona, role, team, and cross-team reachability."""
    raw = _base_request(
        services={
            "cccc": {
                "mode": "provision",
                "owner": "run",
                "endpoint": "http://127.0.0.1:8849",
                "groups": {
                    "alpha": "alpha-chat",
                    "beta": "beta-chat",
                    "commons": "fleet-commons",
                },
            },
            "stalwart": {
                "mode": "provision",
                "owner": "run",
                "endpoint": "http://support:8080",
            },
        },
        operator_mail_address="admin-operator@fleet.test",
        seed=None,
        agents=[
            {
                "agent_id": "ada",
                "worker_dir": "/work/ada",
                "chat_group": "alpha",
                "mail": "stalwart",
                "mail_address": "ada@fleet.test",
                "persona_name": "Ada",
                "persona_summary": "Algorithmic explorer",
                "role": "researcher",
                "team": "alpha",
                "skills": ["optimization", "proofs"],
                "communication_norms": ["Post early sketches."],
                "allowed_cross_team_channels": ["commons"],
            },
            {
                "agent_id": "lin",
                "worker_dir": "/work/lin",
                "chat_group": "beta",
                "mail": "stalwart",
                "mail_address": "lin@fleet.test",
                "persona_name": "Lin",
                "persona_summary": "Systems reviewer",
                "role": "auditor",
                "team": "beta",
                "skills": ["systems", "benchmarks"],
                "allowed_cross_team_channels": ["commons"],
            },
            {
                "agent_id": "noah",
                "worker_dir": "/work/noah",
                "chat_group": "beta",
                "mail": "disabled",
                "persona_name": "Noah",
                "role": "builder",
                "team": "beta",
            },
        ],
    )
    req = Request.model_validate(raw)
    ada, lin, _noah = req.agents

    # Ada and Lin are in different teams and primary groups, yet share commons + stalwart.
    assert req.peers_for(ada) == ["lin"]
    assert req.peers_for(ada, "cccc") == ["lin"]
    assert req.peers_for(ada, "commons") == ["lin"]
    assert req.peers_for(ada, "stalwart") == ["lin"]
    assert req.peers_for(ada, "mail") == ["lin"]

    # Lin reaches Ada cross-team AND Noah same-team.
    assert req.peers_for(lin) == ["ada", "noah"]
    directory = req.peer_directory_for(lin)
    assert [card.agent_id for card in directory] == ["ada", "noah"]

    ada_card, noah_card = directory
    assert ada_card.persona_name == "Ada"
    assert ada_card.persona_summary == "Algorithmic explorer"
    assert ada_card.role == "researcher"
    assert ada_card.team == "alpha"
    assert ada_card.same_team is False
    assert ada_card.shared_groups == ["commons"]
    assert set(ada_card.channels) == {"cccc", "stalwart", "commons"}
    assert ada_card.mail_address == "ada@fleet.test"
    assert ada_card.skills == ["optimization", "proofs"]
    assert ada_card.communication_norms == ["Post early sketches."]

    assert noah_card.same_team is True
    assert noah_card.shared_groups == ["beta"]
    assert noah_card.channels == ["cccc"]
    assert noah_card.mail_address is None

    # Exclusion filters out withdrawn members.
    assert [c.agent_id for c in req.peer_directory_for(lin, exclude={"ada"})] == [
        "noah"
    ]


def test_cross_team_custom_channel_without_cccc() -> None:
    """Named cross-team channels enable discovery even without shared CCCC groups."""
    raw = _base_request(
        services={},
        seed=None,
        agents=[
            {
                "agent_id": "a",
                "worker_dir": "/work/a",
                "team": "team-1",
                "allowed_cross_team_channels": ["design-council"],
            },
            {
                "agent_id": "b",
                "worker_dir": "/work/b",
                "team": "team-2",
                "allowed_cross_team_channels": ["design-council"],
            },
            {
                "agent_id": "c",
                "worker_dir": "/work/c",
                "team": "team-2",
            },
        ],
    )
    req = Request.model_validate(raw)
    assert req.peers_for(req.agents[0]) == ["b"]
    assert req.peers_for(req.agents[0], "design-council") == ["b"]
    assert req.peers_for(req.agents[2]) == []


@pytest.mark.parametrize(
    ("mutator", "expected_fragment"),
    [
        (
            lambda d: d["services"].update(
                websearch={
                    "mode": "attach",
                    "owner": "ops",
                    "native_id": "ws",
                    "endpoint": "https://search.example.test",
                }
            ),
            "websearch_belongs_to_run_manager",
        ),
        (
            lambda d: d["services"].update(
                unknown_svc={
                    "mode": "provision",
                    "owner": "run",
                    "endpoint": "http://support:9999",
                }
            ),
            "unknown_provider",
        ),
        (
            lambda d: d["agents"][0].update(agent_id="heming-test"),
            "reserved_test_scope",
        ),
        (
            lambda d: d["agents"][0].update(agent_id="admin-operator"),
            "reserved_operator",
        ),
        (
            lambda d: d["agents"][0].update(branch="heming-tests/reference"),
            "reserved_test_scope",
        ),
        (
            lambda d: d["seed"].update(path="/etc/other/config/seed.bundle"),
            "invalid_seed_path",
        ),
        (
            lambda d: d["services"]["forgejo"].update(
                credential_ref="/etc/other/secrets/git"
            ),
            "invalid_credential_ref",
        ),
        (
            lambda d: d["agents"][0].update(
                allowed_cross_team_channels=["commons", "commons"]
            ),
            "duplicate_cross_team_channel",
        ),
        (
            lambda d: d.update(scoring={"task_id": "forbidden"}),
            "Extra inputs are not permitted",
        ),
    ],
)
def test_invalid_contracts_rejected(mutator: Any, expected_fragment: str) -> None:
    """Reserved names, foreign paths, unknown providers, and legacy fields fail validation."""
    raw = _base_request()
    mutator(raw)
    raw["revision"] = revision_for(raw)
    with pytest.raises(ValidationError, match=expected_fragment):
        Request.model_validate(raw)


def test_export_file_requires_heming_dotdir() -> None:
    """ExportFile enforces worker targets inside ``.heming/``."""
    valid = ExportFile(
        agent_id="ada",
        path="agents/ada/peers.json",
        target="/work/ada/.heming/peers.json",
        sha256="a" * 64,
    )
    index = ExportIndex(
        registration_id="a" * 24,
        fleet_id="fleet-1",
        run_id="run-1",
        revision="b" * 64,
        scope="run",
        agents=["ada"],
        files=[valid],
    )
    assert index.agents == ["ada"]

    with pytest.raises(ValidationError, match="invalid_export_path"):
        ExportFile(
            agent_id="ada",
            path="agents/ada/peers.json",
            target="/work/ada/.other/peers.json",
            sha256="a" * 64,
        )


def test_service_chat_relay_validation() -> None:
    """Service validates loopback CCCC relays and rejects non-loopback listeners."""
    svc = Service(
        mode="attach",
        owner="ops",
        native_id="chat-1",
        endpoint="http://127.0.0.1:18888/tenant",
        relay_upstream="https://chat.example.test:8849/tenant",
        trust_ref="chat-ca",
        credential_ref="/etc/heming/secrets/chat",
    )
    assert svc.chat_relay() == {
        "endpoint": "http://127.0.0.1:18888/tenant",
        "upstream": "https://chat.example.test:8849/tenant",
        "trust_ref": "chat-ca",
    }

    with pytest.raises(ValidationError):
        Service(
            mode="attach",
            owner="ops",
            native_id="chat-1",
            endpoint="http://10.0.0.5:18888/tenant",
            relay_upstream="https://chat.example.test:8849/tenant",
        )


def test_agent_test_account_ref() -> None:
    """Test account uses the Heming reference branch name."""
    ref_agent = Agent(agent_id=TEST_ACCOUNT, worker_dir="/tmp/ref")
    assert ref_agent.test_ref == REFERENCE_BRANCH
