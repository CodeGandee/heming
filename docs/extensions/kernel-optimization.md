# Extension Blueprint: Kernel Optimization (`heming-task-kernel-opt`)

This document specifies how an external domain repository (such as `rsi-kernel-study`) builds a Layer 3 domain extension package (`heming-task-kernel-opt`) on top of Layer 1 (`heming` core + managers) and Layer 2 (`heming-resource-gpu`) without modifying core `heming` code or leaking GPU, CUDA, SOL, KernelBot, or Online Judge (OJ) coupling into Layer 1.

## Downstream adoption checklist

Heming supplies the independent service lifecycle and an optional GPU provider. The [report service](../../examples/report-debate/README.md) exercises this contract on CPU. KernelBot, scoring and SOL qualification remain downstream work. The following checklist applies when adapting the RSI release.

1. **Declare the competition without a roster.** Implement `declare_service(ServiceDefinition)` with the normalized competition ID, target, metric, public CPU starting implementation, immutable asset digests, operation schemas, client versions, provider kinds, job demand and exact release extensions. Keep publisher paths, credentials, runtime IDs, clocks and private cases in protected operator configuration. Replaying the declaration with no fleet must yield the same revision.
2. **Give the judge its own deployment.** Build a dedicated service image. Stage the judge, board, qualification receipts, approved runtime, exchange, database, queues, submission budgets, job ledger, absolute deadlines, scoring data and result retention under the service registration. Give the service independent Git and database grants. Keep the public task and CPU example readable by participants. Keep the evaluator, private inputs and provider credentials outside agent mounts.
3. **Support the first human entry.** Start with zero organizations, issue a human grant and explicitly open intake. Define a task operation for submitting an immutable revision and content digest from an approved repository or a verified artifact store. Authenticate the participant and validate the exact source, target and budget. Snapshot the candidate into service-owned storage before acceptance. Reject mutable references, arbitrary fetch URLs, path traversal, mismatched bytes and caller-selected execution profiles. Do not require a worker repository, session token, invented run or model.
4. **Make retries safe.** Use the [participant interface](../architecture/task-containers.md#service-deployments-with-no-agent) for request, status and result. Adapt the durable `Driver.prepare` and `Driver.settle` contract in [service_state.py](../../src/heming/service_state.py). Persist a stable mapping from the accepted handle to the judge submission, attempt and host job. Preserve a single charge and the original deadlines through interrupted delivery and replacement. Return scoped diagnostics and measurements. Publish only approved board fields.
5. **Enroll each organization separately.** In `declare_runtime`, resolve `ExternalService.resolve(self, context.task)` and assign the declared operations to members and team targets. Keep all teams of a run behind its coded facade. Select the service by reference, registration, revision and sealed plan digest. Gate submissions on current supervision and the service clock. Check the same member names and Git references in two organizations for isolation.
6. **Exercise the complete competition.** Qualify the approved evaluator on the target hardware. Submit and reconcile a human CPU-baseline candidate before kickoff, attach a fleet, reserve an official job against competing exploratory work, interrupt the client, replace the judge, and retire the fleet with an accepted job outstanding. Confirm the job finishes once and a human can submit again. Check result visibility, clock restoration, host return evidence and independent service retirement. A report publication or a GPU queue test alone cannot qualify a scoring runtime.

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

Use the [independent declaration and enrollment contracts](../architecture/plugin-spi.md) for the competition. `validate_task` and `freeze_task` own the public competition metadata. `validate_policy` checks the declared domain settings. `declare_service` owns the roster-independent operations. `declare_runtime` grants only permitted operations and local worker resources. A fleet's `task.external.reference` selects an existing instance. Its runtime never stages another judge.

### 2. `ServiceProviderPlugin` (`heming.providers`)

Use shared Git and PostgreSQL providers with service-scoped credentials and separate per-organization access. A dedicated provider plugin can provision additional external infrastructure if required. The service's `probe_providers(role, config)` must verify the actual authenticated route to each selected provider. Keep the judge lifecycle independent of the support supervisor and its run reconciler.

### 3. `FacilityPlugin` (`heming.facilities`)

`KernelEvalFacilityPlugin` subclasses `heming.plugins.BaseFacilityPlugin` (`name = "kernel-eval"`):

- **`topics()`**: Registers `FacilityTopic("evaluate", title="Local Kernel Evaluation", summary="Verify candidate kernels locally against public workloads.")` and `FacilityTopic("submit", title="Official Benchmark Submission", summary="Submit verified commits to the official judge.", required_origins=("submit",), requires_branch=True)`.
- **`command_templates()`**: Contributes argv templates for `evaluate`, `describe`, `download`, `board`, `submit`, `remeasure`, `status`, `result`, `job_status`, and `job_result` (composed cleanly with Layer 2's GPU lease wrapper from `heming-resource-gpu`).
- **`skill_fragments()`**: Supplies `facilities/evaluate.md` and `facilities/submit.md` so `heming-fleet-mgr` bundles domain facility guides into `heming-agent-harness` at specialization time.
- **`validate_member_fields` & `render_topic`**: Validates optional `local_checks` (`"cpu"` vs `"sol"`) under `member["extensions"]["kernel-eval"]` and renders formatted worker instructions.

### 4. `ResourceBackendPlugin` (`heming.resources`) Composition

Follow the [allocation and return sequence](../architecture/host-resources.md#independent-ownership-and-delegated-workers). The external host authority owns physical GPU membership and scheduling. Register the service role against a pinned exchange, allocation digest, ordered physical UUIDs and reviewed execution profiles. Bind its reserved capacity to the judge. Where an organization needs GPUs for local checks, explicitly delegate an approved subset of worker-eligible units. A single scheduler arbitrates any overlap. Official work enters through the service role's scoped job interface. No participant can select a host command or change the reservation.

A run cutoff withdraws that organization's worker requests and expires its submission window. An already accepted competition job retains its own service deadline. Retire the allocation only after worker mappings, outstanding jobs and physical cleanup have been reconciled.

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
- `run_closeout(context)` verifies that organization's detachment and worker cleanup. The independent service retains its own results and outstanding work.

## Layered Container Image (`FROM heming-agent-base`)

Core `heming` builds a CPU-only base image (`dockers/heming-agent-base/Dockerfile`) containing Ubuntu 24.04, `uv`, `pixi`, Node.js, DSH/Codex, Houmao, `heming-run-mgr`, `heming-fleet-mgr`, and the `heming-service` / `heming-worker` accounts. The external kernel-optimization repository layers CUDA tooling, `heming-resource-gpu`, and `heming-task-kernel-opt` on top without forking the base image:

```text
  heming-agent-base (CPU core: uv, pixi, houmao, heming-run-mgr, heming-fleet-mgr)
         |
         v  FROM heming-agent-base
  heming-agent-gpu  (adds CUDA toolkit / Nsight profilers + heming-resource-gpu wheel)
         |
         v  FROM heming-agent-gpu
  heming-agent-kernel-opt (adds heming-task-kernel-opt wheel + scoped client)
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
