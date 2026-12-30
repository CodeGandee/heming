# Heming Plugin SPI Reference

`heming` discovers extensions through standard Python `importlib.metadata.entry_points` groups and exposes six typed Service Provider Interfaces (SPIs) under `heming.plugins`. Core `heming` operates cleanly with zero external plugins installed by pre-registering the built-in `general` task plugin and the five built-in service providers (`git`, `cccc`, `jmap`, `observer`, and `postgresql`).

## Entry-Point Groups

External packages advertise plugins in their `pyproject.toml` under `[project.entry-points."<group>"]`. Each entry point may reference either a concrete plugin instance, a plugin class with a zero-argument constructor, or a zero-argument factory callable returning a plugin instance.

| SPI Protocol | Entry-Point Group | Constant | Purpose |
| --- | --- | --- | --- |
| `TaskPlugin` | `heming.tasks` | `EP_TASKS` | Task kind validation, freeze/bind transforms, and `RunPolicy.extensions` validation |
| `ServiceProviderPlugin` | `heming.providers` | `EP_PROVIDERS` | Service kind endpoint/assignment validation, support metadata, and provider lifecycle |
| `FacilityPlugin` | `heming.facilities` | `EP_FACILITIES` | Worker guidance topics, command catalog templates, and `heming-agent-harness` fragments |
| `ResourceBackendPlugin` | `heming.resources` | `EP_RESOURCES` | Pluggable exclusive hardware/resource leases and custom lease priority roles |
| `CliPlugin` | `heming.cli.fleet`, `heming.cli.run`, `heming.cli.host`, `heming.cli.support` | `EP_CLI_FLEET`, `EP_CLI_RUN`, `EP_CLI_HOST`, `EP_CLI_SUPPORT` | Click command/subgroup registration and public error diagnostics |
| `MgrRoutePlugin` | `heming.mgr.routes` | `EP_MGR_ROUTES` | Scoped HTTP-over-UDS routes mounted on the `heming-run-mgr` daemon |
| `LifecycleAuditHook` | `heming.hooks` | `EP_HOOKS` | Domain qualification, canary, release-gate, and closeout audit hooks |

## Registry Lifecycle

```text
  get_registry(load_entrypoints=True)
        |
        +--> Creates PluginRegistry(include_builtins=True)
        |      - Registers GeneralTaskPlugin(kind="general")
        |      - Registers Git, Cccc, Jmap, Observer, Postgresql providers
        |
        +--> Scans importlib.metadata.entry_points(group=...)
               - Sorted deterministically by entry-point name
               - Instantiates class/factory or uses instance directly
               - Runtime-checks Protocol compliance (PluginLoadError on mismatch)
               - Rejects duplicate keys (PluginConflictError unless replace=True)
```

Key helpers in `heming.plugins`:

- `get_registry(*, load_entrypoints: bool = True) -> PluginRegistry`: Returns the process-wide singleton registry.
- `load_plugins(groups: Iterable[str] | None = None, *, replace: bool = False) -> PluginRegistry`: Loads a specific subset of entry-point groups into the global registry.
- `set_registry(registry: PluginRegistry) -> None` and `reset_registry() -> None`: Support isolated dependency injection in unit and integration tests.

---

## SPI 1: `TaskPlugin` (`heming.tasks`)

`TaskPlugin` allows domain extensions to introduce new `FleetSpec.task.kind` values and corresponding `RunPolicy.extensions` sections without modifying core fleet schemas.

- **Protocol**: `heming.plugins.TaskPlugin` (convenience base: `BaseTaskPlugin`)
- **Built-in**: `GeneralTaskPlugin` (`kind = "general"`, `policy_section = None`)
- **Properties**:
  - `kind: str` — unique task kind identifier.
  - `policy_section: str | None` — optional key owned under `RunPolicy.extensions`.
- **Methods**:
  - `validate_task(task_spec, *, services=None) -> dict[str, Any]` — validate editable `task.spec` fields and optionally cross-check declared fleet services.
  - `freeze_task(task_spec, *, source_root=None, files=None) -> dict[str, Any]` — convert editable task data into an immutable frozen specification (for example pinning digests or stripping operator-local paths).
  - `bind_task(frozen_spec, *, bindings=None) -> dict[str, Any]` — validate and produce bound task metadata for `run-service/config.yaml`.
  - `validate_policy(policy) -> dict[str, Any]` — validate `RunPolicy.extensions[policy_section]`.
  - `policy_schema() -> dict[str, Any] | None` — optional JSON Schema fragment for tooling and documentation.

---

## SPI 2: `ServiceProviderPlugin` (`heming.providers`)

`ServiceProviderPlugin` governs both offline service-binding validation (`heming.service_bindings`) and online provider reconciliation (`heming.providers`, `heming.support`, and `heming.support_installation`).

- **Protocol**: `heming.plugins.ServiceProviderPlugin` (convenience base: `BaseServiceProviderPlugin`)
- **Built-ins** (auto-registered in `PluginRegistry`):
  - `GitProviderPlugin` (`kind="git"`, logical names `("git", "forgejo")`, internal port `13000`, client port `3000`)
  - `CcccProviderPlugin` (`kind="cccc"`, logical names `("chat", "cccc")`, internal port `18849`, client port `8849`, HTTPS + loopback relay)
  - `JmapProviderPlugin` (`kind="jmap"`, logical names `("email", "stalwart")`, internal port `10080`, client port `8080`)
  - `ObserverProviderPlugin` (`kind="observer"`, logical names `("model_observer", "observer")`, internal port `18002`, client port `8002`, `configured=True`)
  - `PostgresqlProviderPlugin` (`kind="postgresql"`, logical names `("database", "postgres", "postgresql")`, supports `socket_dir` and `database`/`credential_ref`)
- **Static Specification (`ServiceKindSpec`)**: Declares `kind`, `service_names`, `allowed_schemes`, `allows_socket_dir`, `requires_https`, `supports_relay`, `supports_repository`, `supports_groups`, `supports_database`, `support_service_name`, `internal_port`, `client_port`, `configured`, `requires_postgres`, and `worker_route_names`.
- **Methods**:
  - `validate_endpoint(url) -> str` — validate a credential-free URL (may delegate to `validate_basic_endpoint`).
  - `validate_provider_config(provider) -> None` — validate `ServiceProvider` fields (`endpoint`, `socket_dir`, `trust_ref`, `relay`, `extra`).
  - `validate_assignment(service_name, assignment, provider) -> None` — validate `ServiceAssignment` rules.
  - `validate_consumer_view(service_name, assignment, view, *, effective_endpoint) -> None` — validate derived consumer blocks in `run-service/config.yaml`.
  - `preflight(session, agents) -> None`, `reconcile(session, agents, files) -> None`, `verify(session, agents, files) -> None`, `export(session, agents, files) -> dict[str, Any]`, `retire(session, agent=None) -> None` — provider lifecycle hooks invoked by `heming-support-mgr`.

For managed services, `retire(session, agent)` revokes only the selected member's access. Run retirement handles each remaining member before calling `retire(session, None)` for run-wide cleanup. Make both operations idempotent so interrupted cleanup can resume safely.

---

## SPI 3: `FacilityPlugin` (`heming.facilities`)

`FacilityPlugin` dynamically extends worker discovery topics, command catalog templates, and `heming-agent-harness` system-skill pages. Core ships built-in collaboration and research facilities (`controls`, `python`, `git`, `communicate`, `research`); plugins contribute specialized facilities such as hardware execution, profiling, or domain submission.

- **Protocol**: `heming.plugins.FacilityPlugin` (convenience base: `BaseFacilityPlugin`)
- **Models**:
  - `FacilityTopic(name, title, summary, required_origins=(), requires_branch=False, requires_channels=False)`
  - `SkillFragment(relative_path, content, facility_summary="")`
- **Methods**:
  - `topics() -> Sequence[FacilityTopic]` — topics added to worker guidance validation and rendering.
  - `command_templates() -> Mapping[str, list[str]]` — argv templates merged into the run manager command catalog.
  - `skill_fragments() -> Sequence[SkillFragment]` — Markdown files merged into `heming-agent-harness`.
  - `validate_member_fields(member, *, phase) -> None` — validate plugin-specific extension keys in published member guidance.
  - `render_topic(topic, context) -> str | None` — optional custom Markdown renderer for a contributed topic.

---

## SPI 4: `ResourceBackendPlugin` (`heming.resources`)

`ResourceBackendPlugin` connects exclusive hardware or compute pools (such as accelerators or dedicated execution nodes) to the `heming-run-mgr` lease scheduler without putting hardware-specific code into Layer 1.

- **Protocol**: `heming.plugins.ResourceBackendPlugin` (convenience base: `BaseResourceBackendPlugin`)
- **Core Role Priority Defaults (`DEFAULT_ROLE_PRIORITIES`)**: `{"admin": 100, "service": 80, "worker": 50, "agent": 50}`. Plugins add specialized roles via `role_priorities()`, and operator configuration overrides take highest precedence via `PluginRegistry.role_priorities(overrides=...)`.
- **Models**:
  - `ResourceUnit(unit_id, kind, index=None, status="IDLE", lease_id=None, holder=None, role=None, fences={}, metadata={})`
  - `ResourceClaimSpec(lease_id, holder, role, count=0, requested_ids=(), eligible_ids=None, exclude_ids=frozenset(), options={})`
  - `ResourceAllocation(kind, unit_ids, env_vars={}, metadata={})` — `env_vars` are injected into supervised child workloads.
- **Methods**:
  - `role_priorities() -> Mapping[str, int]`
  - `discover() -> Sequence[ResourceUnit]`
  - `claim(request) -> ResourceAllocation`
  - `release(lease_id, allocation, *, reason="released") -> dict[str, Any]`
  - `fence(unit_id, owner, reason) -> None` and `unfence(unit_id, owner) -> None`
  - `status() -> dict[str, Any]`
  - `on_deadline(lease_id, allocation) -> dict[str, Any]` — backend settlement hook invoked on lease or window deadline expiry.
  - `close() -> None`

The manager passes all permitted, locally available candidates in `requested_ids`, in order. The backend checks live availability and returns exactly `count` distinct IDs from those candidates. A failed claim must leave no units allocated. Raise `heming.plugins.ResourceBusyError` for temporary contention. Waiting requests can then retry, while nonblocking requests receive HTTP 409 `busy` and leave the queue. Other exceptions terminate the claim with `resource_backend_error`.

---

## SPI 5: `CliPlugin` (`heming.cli.*`) & `MgrRoutePlugin` (`heming.mgr.routes`)

### `CliPlugin`

Mounts Click commands and subgroups onto `heming-fleet-mgr`, `heming-run-mgr`, `heming-host-mgr`, or `heming-support-mgr`, and registers sanitized public error explanations for `heming.commands.ManagerGroup`.

- **Protocol**: `heming.plugins.CliPlugin` (convenience base: `BaseCliPlugin`)
- **Properties**: `name: str`, `target: Literal["fleet", "run", "host", "support"]`
- **Methods**:
  - `register(group: click.Group) -> None` — attach Click commands to the manager root group.
  - `error_diagnostics() -> Mapping[str, str]` — map public error codes to safe remediation hints.
- **Mounting**: Manager CLIs invoke `heming.commands.mount_cli_plugins(group, target)`.

### `MgrRoutePlugin`

Mounts HTTP-over-UDS endpoints onto `heming-run-mgr serve` while preserving strict `agent.sock` vs `admin.sock` isolation.

- **Protocol**: `heming.plugins.MgrRoutePlugin`
- **Models**:
  - `MgrRoute(method, path_pattern, scopes, handler, strict_json=False)` — `scopes` must be a non-empty subset of `{"agent", "admin"}`.
  - `RouteContext(method, path, query, params, scope, caller, headers, body, service)`
  - `RouteResponse(status_code=200, payload={}, retry_after=None)`
- **Dispatch Helpers**:
  - `match_route(routes, method, path) -> tuple[MgrRoute, dict[str, str]] | None` — matches exact paths and `{param}` segments while rejecting `.`, `..`, or encoded slashes.
  - `dispatch_route(route, context) -> RouteResponse` — checks `context.scope in route.scopes` fail-closed (raising `RoutePermissionError` otherwise) before calling `route.handler(context)`.

---

## SPI 6: `LifecycleAuditHook` (`heming.hooks`)

`LifecycleAuditHook` integrates domain verification into the four operational lifecycle checkpoints: `qualification`, `canary`, `release_gate`, and `closeout`.

- **Protocol**: `heming.plugins.LifecycleAuditHook` (convenience base: `BaseLifecycleAuditHook`)
- **Models**:
  - `AuditCheckSpec(check_id, guide, section, description, required=True)` — stable semantic release-gate check definitions merged into `heming.campaign.release_gate`.
  - `AuditFinding(hook_name, stage, check_id, passed, detail, data={})` — JSON-serializable stage verdict.
- **Methods**:
  - `release_gate_checks() -> Sequence[AuditCheckSpec]`
  - `run_qualification(context) -> Sequence[AuditFinding]`
  - `run_canary(context) -> Sequence[AuditFinding]`
  - `run_release_gate(context) -> Sequence[AuditFinding]`
  - `run_closeout(context) -> Sequence[AuditFinding]`

---

## Packaging an External Plugin

An external Layer 2 or Layer 3 distribution declares its entry points in `pyproject.toml`:

```toml
[project]
name = "heming-example-extension"
version = "0.1.0"
dependencies = ["heming>=0.1.0,<0.2"]

[project.entry-points."heming.tasks"]
benchmark = "heming_example.task:BenchmarkTaskPlugin"

[project.entry-points."heming.providers"]
scoring_api = "heming_example.provider:ScoringApiProviderPlugin"

[project.entry-points."heming.facilities"]
benchmark = "heming_example.facility:BenchmarkFacilityPlugin"

[project.entry-points."heming.resources"]
accelerator = "heming_example.resource:AcceleratorBackendPlugin"

[project.entry-points."heming.cli.run"]
benchmark = "heming_example.cli:BenchmarkRunCliPlugin"

[project.entry-points."heming.mgr.routes"]
accelerator = "heming_example.routes:AcceleratorRoutePlugin"

[project.entry-points."heming.hooks"]
benchmark = "heming_example.hooks:BenchmarkAuditHook"
```

When installed into the same Python environment as `heming`, `get_registry()` discovers and validates each plugin automatically without requiring any edits to core `heming` source code.

## Bind a task to an organization

A task owns rules and results. Organizational assignments give people permission to request actions. Optionally implement `declare_runtime(context: TaskBindingContext) -> TaskRuntimeSpec` on the selected task plugin. The hook runs offline after expansion. Its input contains the public frozen task, registration, final members keyed by instance, validated service views and active policy. An existing plugin without the hook declares zero roles and operations.

For example, build `targets = {key: [row.team] for key, row in context.members.items() if row.role == "synthesizer"}`. This distinguishes two reviewers in the same class. Use those explicit grants on a mediated `OperationSpec` for a task service. Declare closed JSON input and result objects, a logical image key, protocol and dependencies. A shared objective uses `target_type="shared"` and a common target ID. A `ResourceNeed` supplies a kind, consuming role, purpose and count. The deployment operator selects actual pools, limits, credentials and image digests.

Heming replays the declaration and legacy binding hook against public inputs at validation and deployment. Keep both deterministic and free of network calls. A modified grant, provider or roster invalidates the saved task revision. Editing a reusable source has no effect on a frozen run.

Run the offline CLI example and negative binding checks from the project root.

```bash
pixi run --locked pytest -q tests/unit/test_example_research_debate_fleet.py tests/unit/test_fleet_authoring.py
```

## Approve a managed inventory

The wheel publisher writes `extensions` in `release.json` from the wheels' entry-point metadata. Each record identifies a distribution, version, group and name. Review each entry in the consuming environment. For a managed fleet, copy the selected entries into the protected target's `approved_extensions`. The task's runtime declaration must match, including any explicit `members` restriction. Installed code in each manager process is trusted. Loading arbitrary task implementations in the manager would expose that process's privileges. Deploy the task server in a separate role and give it a limited client protocol.

The operator uses the task and provider entry points to check a binding. The host checks the protected selection and uses only approved facilities and lifecycle hooks. For a managed release assessment pass the v2 role plan to `heming-host-mgr run release-gate --plan PLAN`. For isolated manager installations an operator can supply a read-only `/etc/heming/extensions.json` with the applicable `extensions` list. The run image receives its selection through the protected `/opt/heming/config/capabilities.json`. Offline authoring can still enumerate installed plugins. A process hosting several runs can scope nested calls with `using_registry(managed_registry(refs))`. An empty list selects built-ins alone.

The run facade selects worker routes from the authenticated member's inventory and checks the active work window. Managed worker plugin routes are observational GETs without raw headers or a manager handle. Use the operation contract for protected effects. Facility topics, command templates and skill fragments come from that same projection. With a shared Linux UID, use the authenticated facade for member-specific commands. UID-only discovery cannot distinguish those members.

Pin each service's protocol independently of its image. The protected `worker_clients` must cover every client version requested by the task. The [report example](../../examples/report-debate/README.md) uses the generic v1 operation client, so the same base agent image also works for the general task.

## Placement-sized role resources

Declare a portable minimum through `ResourceNeed.quantity`. Fixed needs retain their original behavior. Set `sizing` to `placement` for host-derived capacity or `optional-placement` when the role can operate without that resource. The protected `resource_placements` map carries a version 1 projection per role with kind and quantity. Each operator ceiling must cover the projected width. Omit the optional projection and its limits together to leave the role without a socket.

Only the agent role can receive a nonempty `device_ids` list. The role must select an approved resource entry point matching the kind. Its `device_projection_v1` supplies creation arguments, the exact Docker request and a visibility probe executed as each worker before attachment and during recovery. The run manager opens the backend's `worker_adapter_v1` with the scoped host connection, generation, placement permissions and guidance service. An active managed worker claim blocks new mediated task work until return. The host owns physical arbitration and pending claims across service retries.

## Independent task deployments

A task plugin can declare a service before any fleet exists. Pass `ServiceDefinition(kind="trial", spec={})` to `service_declaration(plugin, definition)`. The optional `declare_service` hook returns a `ServiceContract` with an admission role, service graph, approved extensions, logical provider and resource needs, client versions and operation schemas. A minimal service with no participant actions can declare its role as follows.

```python
from heming.plugins import ServiceContract, ServiceDefinition, TaskServiceSpec

def declare_service(definition: ServiceDefinition) -> ServiceContract:
    return ServiceContract(
        admission="board",
        services=[TaskServiceSpec(role="board", image_key="board", protocol="v1")],
        operations=[],
    )
```

The revision covers normalized inputs, provider kinds, service policy and the entire contract. Instance, placement and participant identities are resolved separately. Existing tasks can omit this hook.

Set `task.external.reference` in a fleet and optionally set `task.external.providers` and `task.external.policy`. In `declare_runtime` supply `ExternalService.resolve(self, context.task)` as the runtime's `external` field. Return only consumer extensions, worker resource needs, compatible clients and operation grants for expanded members. Use the service's operation schemas unchanged. The run revision covers this binding and roster. Service roles and host requests belong to the service plan.

The admission role runs the [durable service protocol](../../src/heming/service_state.py). Implement `Driver.prepare(operation, participant, actor, target, data)` to check the authenticated enrollment, source and immutable content. Two organizations can have actors with the same name. Use the provided enrollment when checking source ownership. Return a private JSON snapshot or a durable immutable reference. Admission checks run again after preparation. Leave billing and execution until after acceptance.

Implement `Driver.settle(job, recover=...)` to submit or reconcile work under the original handle, participant and deadline. Return a schema-checked public result on completion or `None` while pending. A lost reply can cause a repeat with `recover=True`. Look up the effect by handle before any retry. The [report driver](../../plugins/heming-task-report/src/heming_task_report/independent.py) stores its publication and outcome together. A remote evaluator needs equivalent deduplication in its own durable store.
