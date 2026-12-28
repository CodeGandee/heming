# Heming Architecture Overview

`heming` (*"Distinct voices, resonating in harmony"*) is standalone collaboration infrastructure for self-organizing fleets of diverse autonomous agents. It separates general multi-agent fleet orchestration from specialized hardware pools and domain-specific evaluation pipelines through a three-layer architecture and six typed plugin Service Provider Interfaces (SPIs).

## Design Principles

1. **Persona-first diversity**: An agent instance is the composition `Persona x Role/Class x ExecutionProfile`. Personas define perspective, domain expertise, behavioral tendencies, and communication norms as first-class reusable artifacts rather than anonymous prompt strings.
2. **Self-organization over rigid scripts**: Teams organize around a shared charter, rich peer directory cards, and explicit communication topologies (`team-only`, `cross-team`, `open-fleet`, or named channel groups). Directed handoff rules are optional advisory conventions, never mandatory prerequisites for multi-agent teams.
3. **Real collaboration tools in isolated environments**: Agents collaborate through external federated services—Git (Forgejo or existing Git remotes), real-time chat (CCCC), asynchronous email (Stalwart JMAP), managed web search, and model-traffic observation—inside isolated per-run containers under least-privilege Unix accounts (`heming-service` and `heming-worker`).
4. **Domain-neutral core, pluggable extensions**: Core `heming` ships zero GPU/accelerator drivers, zero domain evaluators, and zero hardcoded task roles. Specialized hardware leasing and domain-specific scoring or auditing attach cleanly through Python entry-point plugins.

## Three-Layer Architecture

```text
+===========================================================================+
| Layer 3: External Domain Task Extensions                                  |
| (e.g., kernel optimization, software auditing, research benchmarks)       |
|                                                                           |
|  - Custom TaskPlugin (task kind validation, freeze/bind, policy schema)   |
|  - Custom ServiceProviderPlugin (domain judge / leaderboard / APIs)       |
|  - Custom FacilityPlugin (domain topics, CLI commands, harness pages)     |
|  - Custom LifecycleAuditHook (qualification, canary, release, closeout)   |
|  - Custom CliPlugin / MgrRoutePlugin (domain CLI verbs & UDS endpoints)   |
+====================================+======================================+
                                     | importlib.metadata.entry_points
                                     v
+===========================================================================+
| Layer 2: Optional Reusable Capability Plugins                             |
| (e.g., heming-resource-gpu for physical accelerator pools)                |
|                                                                           |
|  - ResourceBackendPlugin (hardware discovery, leases, fencing, cleanup)   |
|  - FacilityPlugin (hardware execution & profiling topics/skills)          |
|  - MgrRoutePlugin (hardware status/lease/fence endpoints on UDS daemon)   |
|  - CliPlugin (subcommands mounted onto heming-run-mgr / heming-host-mgr)  |
+====================================+======================================+
                                     | importlib.metadata.entry_points
                                     v
+===========================================================================+
| Layer 1: Core heming + Four Operational Managers                          |
| (Zero hardware drivers, zero domain evaluator coupling)                   |
|                                                                           |
|  Shared Product Library (`src/heming/`):                                  |
|   - plugins/            : 6 typed SPIs + entry-point PluginRegistry       |
|   - personas/           : First-class Persona schema, prompts, peer cards |
|   - fleet/              : Templates, specialization, freeze, binding      |
|   - service_bindings.py : Versioned consumer routes & plugin validation   |
|   - python_env.py       : Per-run / shared Pixi binding & inspection      |
|   - worker_guidance.py  : Literal task, constraint & reminder blocks      |
|   - support.py          : Support-container contracts & peer discovery    |
|   - support_installation.py : Support bind allocation & mount verification|
|   - providers/          : Federated Git/CCCC/JMAP/Observer/PG adapters    |
|   - mgr/                : Dual-socket UDS daemon, slot leases, websearch  |
|   - worker/             : Generic worker chat, mail loop, git-cred, tools |
|   - campaign/           : Run manifest, supervisor, canary, release gate  |
|   - lifecycle.py        : Versioned startup, readiness, attempt, kickoff  |
|   - commands.py         : Redacted Click ManagerGroup & CLI plugin loader |
|                                                                           |
|  Operational Manager CLIs (`packages/`):                                  |
|   - heming-fleet-mgr    : Author, specialize, freeze, bind, system skills |
|   - heming-run-mgr      : Run-container UDS daemon + worker/agent CLI     |
|   - heming-support-mgr  : Support-container provider reconciliation       |
|   - heming-host-mgr     : Host operator orchestration (host-side only)    |
+===========================================================================+
```

## Composition Model: Persona, Role, Team, and Fleet

```text
  Persona                    AgentClass / Role            ExecutionProfile
  (identity, traits,         (skills, workspace,          (harness tool, model,
   communication norms,       capabilities, git repo,      reasoning budget,
   public peer summary)       chat/email participation)    Python environment)
           \                         |                         /
            +------------------------+------------------------+
                                     |
                                     v
                              AgentInstance
                       (unique logical member ID)
                                     |
                                     v
                        Team (charter + topology +
                              optional advisory handoffs)
                                     |
                                     v
                        Fleet (teams + cross-team policy +
                               services + task spec)
```

During authoring, `heming-fleet-mgr` separates portable definitions from deployment secrets across four explicit stages:

1. **Specialize**: Renders `Persona`, `AgentTemplate`, and `TeamTemplate` inputs into concrete `AgentClass`, `Team`, and `FleetSpec` materials alongside `heming-agent-harness` system skills.
2. **Freeze**: Pins immutable input digests, task specifications (via `TaskPlugin.freeze_task`), and protected guidance seeds into a tamper-evident snapshot.
3. **Bind**: Resolves host-independent logical identities into target workspace paths, Python environment bindings (`python_env.py`), service endpoints (`service_bindings.py`), and `run-service/` configuration without embedding credentials.
4. **Stage & Run**: Host operators provision isolated containers, attach verified service providers via `heming-support-mgr`, boot the `heming-run-mgr` dual-socket UDS daemon, run qualification/canary checks (including `LifecycleAuditHook` plugins), and open the wave.

## Security & Trust Boundaries

`heming` enforces strict privilege separation between host operators, trusted run services, and autonomous workers:

```text
+---------------------------------------------------------------------------+
| Host Operator (trusted host checkout / heming-host-mgr)                   |
|   - Owns private credentials, protected guidance seeds, admin.token       |
|   - Talks to support installation & admin.sock only                       |
+--------------------+----------------------------------+-------------------+
                     |                                  |
                     v (admin.sock + Bearer token)      v (support admin)
+-----------------------------------------+   +-----------------------------+
| Run Container (`heming-service` /       |   | Support Installation        |
|                `heming-worker`)         |   | (`heming-support-mgr`)      |
|                                         |   |  - Forgejo (Git)            |
|  `heming-run-mgr serve` (heming-service)|   |  - CCCC (Chat)              |
|    - admin.sock (0600, admin bearer)    |   |  - Stalwart (JMAP Email)    |
|    - agent.sock (0660, per-agent token) |   |  - Observer (Model proxy)   |
|    - Slot leases + ResourceBackendPlugin|   |  - PostgreSQL (private)     |
|    - Managed websearch proxy            |   |  - Plugin service providers |
|    - Plugin MgrRoutePlugin dispatch     |   +--------------+--------------+
|                ^                        |                  ^
|                | agent.sock             |                  | worker proxy
|                |                        |                  |
|  Workers (`heming-worker`)              |------------------+
|    - `heming-run-mgr agent ...`         |
|    - Bound per-run Pixi environment     |
|    - No access to admin.sock, secrets,  |
|      other fleets, or host scripts/     |
+-----------------------------------------+
```

- **Dual-socket enforcement**: `admin.sock` requires an owner-only administrator token read via `heming._run_credentials`; `agent.sock` authenticates per-worker tokens and rejects administrative mutations with HTTP 403. Plugin routes registered through `MgrRoutePlugin` declare explicit `scopes` (`{"agent"}`, `{"admin"}`, or both) enforced fail-closed before handler invocation.
- **Credential-free authoring and manifests**: `service_bindings.py` validates endpoints strictly without embedded credentials, queries, or unsafe path traversal, referencing secrets exclusively by logical `grants_ref`, `credential_ref`, or `trust_ref` names.
- **Redacted diagnostics**: `heming.commands.ManagerGroup` intercepts exceptions under `--json` and emits only recognized public error codes and static remediation hints (core codes plus `CliPlugin.error_diagnostics()`), preventing secret paths or server payloads from leaking through parser errors.
- **Standardized runtime paths and environment variables**:
  - Runtime paths: `/etc/heming/`, `/run/heming/`, `/opt/heming/`, `/var/lib/heming/`, `/var/log/heming/`, and `.heming/`.
  - Runtime accounts: `heming-service` (trusted daemon/services) and `heming-worker` (unprivileged agents).
  - Environment variables: `HEMING_*` for operational runtime configuration (`HEMING_INSTALLATION_ID`, `HEMING_PROJECT_NAME`, etc.) and `HEMING_DEV_*` for repository-local development overrides in `env.example`.

## Core Module Dependency Map

Core foundation modules sit at the bottom of the dependency graph so domain packages and plugins depend strictly downward without circular imports:

```text
  heming.plugins           (6 SPI protocols, built-in general task & 5 providers, PluginRegistry)
        ^
        |
  +-----+------------------+------------------------+---------------------+
  |                        |                        |                     |
  heming.commands    heming.service_bindings  heming.support_installation  heming.python_env
  heming.lifecycle   heming.worker_guidance   heming._run_credentials      heming._run_manifest
        ^                  ^                        ^                     ^
        |                  |                        |                     |
  +-----+------------------+------------------------+---------------------+
  |                        |                        |
  heming.personas/   heming.providers/        heming.mgr/
  heming.fleet/      heming.support           heming.worker/
  heming-fleet-mgr   heming-support-mgr       heming.campaign/
                                              heming-run-mgr
```

For full protocol signatures, entry-point groups, and extension authoring instructions, see [Plugin SPI Reference](plugin-spi.md).
