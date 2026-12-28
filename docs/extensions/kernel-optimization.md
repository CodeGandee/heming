# Extension Blueprint: Kernel Optimization (`heming-task-kernel-opt`)

This document specifies how an external domain repository (such as `rsi-kernel-study`) builds a Layer 3 domain extension package (`heming-task-kernel-opt`) on top of Layer 1 (`heming` core + managers) and Layer 2 (`heming-resource-gpu`) without modifying core `heming` code or leaking GPU, CUDA, SOL, KernelBot, or Online Judge (OJ) coupling into Layer 1.

## Layered Dependency Stack

```text
+=============================================================================+
| Layer 3: heming-task-kernel-opt (lives in external domain repo)             |
|                                                                             |
|  - SOL benchmark evaluator, KernelBot judge client, competition bundles     |
|  - Entry points implementing all 6 Heming SPIs:                             |
|      heming.tasks      -> KernelOptTaskPlugin (kind="kernel-opt")           |
|      heming.providers  -> KernelJudgeProviderPlugin (kind="kernel-judge")   |
|      heming.facilities -> KernelEvalFacilityPlugin (evaluate/submit topics) |
|      heming.cli.*      -> KernelRunCliPlugin / KernelFleetCliPlugin / ...   |
|      heming.mgr.routes -> KernelJudgeRoutePlugin (/v1/kernel/...)           |
|      heming.hooks      -> KernelEligibilityAuditHook (qual/canary/gate/end) |
+=====================================+=======================================+
                                      | depends on heming>=0.1.0 +
                                      |            heming-resource-gpu>=0.1.0
                                      v
+=============================================================================+
| Layer 2: heming-resource-gpu (optional capability plugin)                   |
|                                                                             |
|  - Physical GPU pool authority, exclusive GPU leases, CUDA watchdog/repair  |
|  - Contributes: ResourceBackendPlugin("gpu"), FacilityPlugin("gpu"),        |
|    MgrRoutePlugin("/v1/gpus/..."), CliPlugin("gpu"/"watchdog")              |
+=====================================+=======================================+
                                      | depends on heming>=0.1.0
                                      v
+=============================================================================+
| Layer 1: heming Core + Managers (domain-neutral, zero GPU/CUDA deps)        |
|                                                                             |
|  - Persona x Role/Class x ExecutionProfile -> Team -> Fleet                 |
|  - Federated Forgejo/Git, CCCC, Stalwart JMAP, Observer, PostgreSQL         |
|  - Dual-socket UDS daemon, slot leases, managed websearch, generic campaign |
+=============================================================================+
```

## Entry-Point Packaging (`pyproject.toml`)

`heming-task-kernel-opt` is packaged as a standalone Python distribution in the external domain repository and registers its extensions through standard `importlib.metadata.entry_points`:

```toml
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "heming-task-kernel-opt"
version = "0.1.0"
requires-python = ">=3.12,<3.13"
dependencies = [
    "heming>=0.1.0,<0.2",
    "heming-resource-gpu>=0.1.0,<0.2",
]

[project.entry-points."heming.tasks"]
kernel-opt = "heming_task_kernel_opt.task:KernelOptTaskPlugin"

[project.entry-points."heming.providers"]
kernel-judge = "heming_task_kernel_opt.provider:KernelJudgeProviderPlugin"

[project.entry-points."heming.facilities"]
kernel-eval = "heming_task_kernel_opt.facility:KernelEvalFacilityPlugin"

[project.entry-points."heming.cli.fleet"]
kernel-opt = "heming_task_kernel_opt.cli:KernelFleetCliPlugin"

[project.entry-points."heming.cli.run"]
kernel-opt = "heming_task_kernel_opt.cli:KernelRunCliPlugin"

[project.entry-points."heming.cli.host"]
kernel-opt = "heming_task_kernel_opt.cli:KernelHostCliPlugin"

[project.entry-points."heming.mgr.routes"]
kernel-judge = "heming_task_kernel_opt.routes:KernelJudgeRoutePlugin"

[project.entry-points."heming.hooks"]
kernel-eligibility = "heming_task_kernel_opt.hooks:KernelEligibilityAuditHook"
```

When installed alongside `heming` (via `scripts/release/deploy_wheels.py --plugin ...` or an external wheelhouse), `heming.plugins.get_registry()` discovers every extension automatically.

## Mapping Domain Capabilities Across the 6 SPIs

### 1. `TaskPlugin` (`heming.tasks`)

`KernelOptTaskPlugin` subclasses `heming.plugins.BaseTaskPlugin` with `kind = "kernel-opt"` and `policy_section = "kernel_opt"`.

- **`validate_task(task_spec, *, services=None)`**: Validates `competition_id` (matching `^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`), target benchmark metadata, and cross-checks that a scoring service (`services.scoring`) is declared when competitive submission is enabled.
- **`freeze_task(task_spec, *, source_root=None, files=None)`**: Pins immutable competition identifiers and SHA-256 digests of public task assets while stripping any operator-local authoring paths.
- **`bind_task(frozen_spec, *, bindings=None)`**: Emits bound judge metadata (board name, visibility scope, submitter roster, and closed admission status) into `run-service/config.yaml` under `task_binding`.
- **`validate_policy(policy)` & `policy_schema()`**: Validates `RunPolicy.extensions["kernel_opt"]`, owning per-participant pending submission limits, official execution timeouts, and accepted-submission budgets (keeping core `RunPolicy` completely domain-free).

### 2. `ServiceProviderPlugin` (`heming.providers`)

`KernelJudgeProviderPlugin` subclasses `heming.plugins.BaseServiceProviderPlugin` with a `ServiceKindSpec`:

- **`spec`**: Sets `kind = "kernel-judge"`, `service_names = ("scoring", "kernelbot")`, `allowed_schemes = frozenset({"http", "https"})`, `support_service_name = "kernelbot"`, `internal_port = 18000`, `client_port = 8000`, `configured = True`, `requires_postgres = True`, and `worker_route_names = ("kernelbot",)`.
- **`validate_assignment` & `validate_consumer_view`**: Validates submitter class visibility, database/credential references, and derived `scoring` consumer config without reintroducing hardcoded `scoring` or `judge_database` logic into `heming.service_bindings`.
- **`preflight`, `reconcile`, `verify`, `export`, `retire`**: Manages the dedicated evaluation test account (`heming-test`), reference branch verification, judge-database schema checks, and per-worker judge tokens inside `heming-support-mgr`.

For the judge PostgreSQL database, fleets declare a standard `postgresql` provider under `service_providers` and bind a domain-named service (for example `services.judge_db`), which core's built-in `PostgresqlProviderPlugin` validates automatically.

### 3. `FacilityPlugin` (`heming.facilities`)

`KernelEvalFacilityPlugin` subclasses `heming.plugins.BaseFacilityPlugin` (`name = "kernel-eval"`):

- **`topics()`**: Registers `FacilityTopic("evaluate", title="Local Kernel Evaluation", summary="Verify candidate kernels locally against public workloads.")` and `FacilityTopic("submit", title="Official Benchmark Submission", summary="Submit verified commits to the official judge.", required_origins=("submit",), requires_branch=True)`.
- **`command_templates()`**: Contributes argv templates for `evaluate`, `describe`, `download`, `board`, `submit`, `remeasure`, `status`, `result`, `job_status`, and `job_result` (composed cleanly with Layer 2's GPU lease wrapper from `heming-resource-gpu`).
- **`skill_fragments()`**: Supplies `facilities/evaluate.md` and `facilities/submit.md` so `heming-fleet-mgr` bundles domain facility guides into `heming-agent-harness` at specialization time.
- **`validate_member_fields` & `render_topic`**: Validates optional `local_checks` (`"cpu"` vs `"sol"`) under `member["extensions"]["kernel-eval"]` and renders formatted worker instructions.

### 4. `ResourceBackendPlugin` (`heming.resources`) Composition

`heming-task-kernel-opt` does not reimplement GPU leasing—it relies directly on Layer 2's `heming-resource-gpu` (`ResourceBackendPlugin` with `kind = "gpu"`). To give official judge evaluations preemption priority over exploratory worker runs, the operator sets role priority overrides in the run manager config (or `heming-task-kernel-opt` configures the reserved high-priority role via `ResourceBackendPlugin.role_priorities()`):

```text
  PluginRegistry.role_priorities(overrides={"judge": 100})
    -> {"admin": 100, "judge": 100, "service": 80, "worker": 50, "agent": 50}
```

When a wave deadline expires, `heming-run-mgr` invokes `ResourceBackendPlugin.on_deadline(lease_id, allocation)` and any domain closeout hooks rather than executing hardcoded judge handoff logic inside core `heming.mgr.deadline`.

### 5. `CliPlugin` (`heming.cli.*`) & `MgrRoutePlugin` (`heming.mgr.routes`)

- **`KernelRunCliPlugin` (`target = "run"`)**: Mounts `eval` (local SOL check, candidate packaging) and `judge` (`describe`, `download`, `board`, `submit`, `status`, `result`) command groups onto `heming-run-mgr`, and registers domain error diagnostics via `error_diagnostics()` so `ManagerGroup --json` redacts failures safely.
- **`KernelFleetCliPlugin` (`target = "fleet"`)**: Mounts competition-aware authoring helpers onto `heming-fleet-mgr`.
- **`KernelHostCliPlugin` (`target = "host"`)**: Mounts host OJ qualification, publisher-bundle verification, and private-pass staging commands onto `heming-host-mgr`.
- **`KernelJudgeRoutePlugin` (`heming.mgr.routes`)**: Mounts domain UDS endpoints on `heming-run-mgr serve` with explicit socket boundaries:
  - `GET /v1/kernel/competition` with `scopes = frozenset({"agent", "admin"})` for read-only pinned metadata.
  - `POST /v1/kernel/handoff` with `scopes = frozenset({"admin"})` so `dispatch_route` fails closed with HTTP 403 if ever requested over `agent.sock`.

### 6. `LifecycleAuditHook` (`heming.hooks`)

`KernelEligibilityAuditHook` subclasses `heming.plugins.BaseLifecycleAuditHook` across all four stages (`qualification`, `canary`, `release_gate`, `closeout`):

- **`release_gate_checks()`**: Contributes stable semantic check IDs (`eval.contract_and_isolation`, `eval.canary_db_acceptance`, `eval.cleanup_and_fencing`) merged into `heming.campaign.release_gate`.
- **`run_qualification(context)`**: Executes host OJ container qualification and locked-clock verification.
- **`run_canary(context)`**: Runs the 1-worker throwaway reference candidate self-check, official SOL pass, durable judge-DB acceptance check, and `EvaluationReceipt` verification inside the canary run.
- **`run_release_gate(context)`**: Verifies pinned scoring contract SHA-256 and private-pass integrity before wave kickoff.
- **`run_closeout(context)`**: Audits official submission receipts, clock compliance, and post-run GPU cleanup before publishing final campaign results.

## Layered Container Image (`FROM heming-agent-base`)

Core `heming` builds a CPU-only base image (`dockers/heming-agent-base/Dockerfile`) containing Ubuntu 24.04, `uv`, `pixi`, Node.js, DSH/Codex, Houmao, `heming-run-mgr`, `heming-fleet-mgr`, and the `heming-service` / `heming-worker` accounts. The external kernel-optimization repository layers CUDA tooling, `heming-resource-gpu`, and `heming-task-kernel-opt` on top without forking the base image:

```text
  heming-agent-base (CPU core: uv, pixi, houmao, heming-run-mgr, heming-fleet-mgr)
         |
         v  FROM heming-agent-base
  heming-agent-gpu  (adds CUDA toolkit / Nsight profilers + heming-resource-gpu wheel)
         |
         v  FROM heming-agent-gpu
  heming-agent-kernel-opt (adds heming-task-kernel-opt wheel + SOL/KernelBot client)
```

Example downstream `Dockerfile`:

```dockerfile
# syntax=docker/dockerfile:1.7
ARG HEMING_BASE_IMAGE=heming-agent-base:0.1.0
FROM ${HEMING_BASE_IMAGE}

# Install CUDA profiling/runtime tools required by kernel-optimization workers.
USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ninja-build \
    && rm -rf /var/lib/apt/lists/*

# Install Layer 2 (heming-resource-gpu) and Layer 3 (heming-task-kernel-opt)
# into the existing manager tool environments from a verified offline wheelhouse.
RUN --mount=from=ext-release,source=/,target=/opt/ext-release,ro \
    uv pip install --python /opt/uv-tools/heming-run-mgr/bin/python \
        --no-index --find-links /opt/ext-release \
        heming-resource-gpu heming-task-kernel-opt \
    && uv pip install --python /opt/uv-tools/heming-fleet-mgr/bin/python \
        --no-index --find-links /opt/ext-release \
        heming-resource-gpu heming-task-kernel-opt \
    && chmod -R a+rX /opt/uv-tools

# Verify that plugins register cleanly without mutating the base entrypoint.
RUN heming-run-mgr --help >/dev/null \
    && heming-fleet-mgr --help >/dev/null
```

## Operational Separation Guarantees

- **Zero Core Regression**: Uninstalling `heming-task-kernel-opt` and `heming-resource-gpu` leaves core `heming` passing every unit test, authoring pure-CPU fleets, and running dual-socket UDS services cleanly.
- **Independent Release Cadence**: Competition authoring tools and domain evaluator wheels are built and versioned independently of the core `heming` release wheelhouse (`scripts/release/deploy_wheels.py`).
- **Protected Evaluator Boundary**: Protected private workloads, scoring contracts, publisher archives, and judge database credentials remain strictly outside worker container mounts, accessed only by host-side services and authorized admin sockets.
