# Design

## Context

See [the proposal](proposal.md) for the motivation. The four managers already separate authoring, physical deployment, support reconciliation and run supervision. The following implementation constraints determine where the new contracts belong.

| Current behavior | Consequence |
| --- | --- |
| `src/heming/fleet/binding.py` calls `bind_task` with the task spec and input arguments. `service_bindings.py` looks for top-level consumer views while binding nests extra services. | Task decisions need final instance identities and validated effective settings. A hand-edited grant must be checked again before deployment. |
| `plugins/registry.py` collects installed routes and hooks. `mgr/server.py` authenticates before dispatch and passes headers and a live service reference to route handlers. | Socket scope alone cannot establish permission for a member, operation and target. Privileged dispatch needs a narrower contract. |
| `heming-host-mgr` stages one worker UID and one image. The base image has a read-only root. The run launcher, CLI checks and process census assume UID 20002. | Changing the launcher alone would leave mounts, credentials, discovery and cutoff inconsistent. |
| `containers.py` tracks one container generation. `support_peers.py` verifies one run endpoint plus the exact support peers. | Adding a task container without extending registration and network verification would fail readiness or weaken peer checks. |
| The GPU plugin exposes `gpu serve` and a scoped host client. Core `mgr/state.py` can instantiate a local backend directly. | Managed runs need an explicit path to the persistent host service so the same pool cannot be allocated independently inside each run. |

## Goals / Non-Goals

**Goals**

- Derive one verifiable plan from a portable task, the actual roster and operator choices. Keep deployment state private to a registration.
- Give the trusted manager a narrow set of actions it can perform for workers. Make a denial effective even if a worker ignores every prompt.
- Maintain one persistent source of truth for shared capacity across registrations. Verify contention and recovery with a single CPU execution slot.
- Exercise the same contracts with no extensions and with a separately installed CPU task.

**Non-Goals**

- No administrator model, autonomous administrative persona, general command proxy, per-team deployment or live change of task.
- No new host privilege for the run manager, public network listener or multi-host scheduler. Hardware policy stays in resource plugins. Implementing a domain judge and migrating downstream fleets belong to later changes.

## Decisions

### 1. Bind one organization and one task per run

Keep teams, classes, handoffs, assignments and communication policy in the existing fleet definition. The roster is the organization. A separate organization ID or daemon would duplicate the registration. Team competition and cooperation change permissions and task rules, with the same container layout.

```text
 Shared support                     Git, chat, mail, database
       ^                                         ^
       | direct provider grants                  |
 +-----+------------ run A --+    +--------------+--- run B --+
 | Team A1 + Team A2         |    | Team B1 + Team B2         |
 |        | agent.sock       |    |        | agent.sock       |
 |        v                  |    |        v                  |
 |      Facade --> Task(s)   |    |      Facade --> Task(s)   |
 +--------|-----------|------+    +--------|-----------|------+
          |           |                    |           |
          +-----------+------ scoped ------+-----------+
                                |
                                v
 External operator --> Persistent host resource service
    admin only          | inventory, admission, jobs, cleanup
                        +-- Shared execution slots
                        +-- Optional hardware backends
```

Extend `heming.tasks` with an optional typed runtime declaration on the selected task plugin. Leave the existing validation, freeze and `bind_task` hooks usable. A plugin without the new declaration contributes no services or privileged operations. This keeps task lifetime separate from `ServiceProviderPlugin`, whose reconcile and retire methods manage shared provider resources.

| Proposed contract | Inputs and result |
| --- | --- |
| `TaskBindingContext` | Frozen task identity and public inputs, final registration, expanded members, team and role IDs, validated consumer views and policy extensions. No credentials or physical placement. |
| `TaskRuntimeSpec` | Versioned service roles, operations and required client capabilities. Stable references link facilities, commands, routes and hooks to approved extensions. |
| `TaskServiceSpec` | Role, logical image key, protocol version, dependencies, public and private endpoints, health and drain operations, volume purposes, grant references and resource needs. |
| `OperationSpec` | Stable name, input and result schemas, target type, permitted callers, access mode, named handler or service action, and whether the operation has durable effects. |

Validate the complete service map, including `extra_services`, before computing grants. Build the context after expansion and default resolution. Resolve selectors to explicit member and target sets. Reject ambiguous ownership, unknown references, cycles, duplicate routes and inconsistent declarations. Persist the canonical declaration and its revision alongside `task_binding`. Recompute it from verified inputs during `validate_bindings` and `resolve_deployment`. A public digest alone cannot authorize an edited handoff.

At staging intersect the declared permissions, requested assignments, verified provider grants and protected operator limits. A missing required grant blocks the affected plan. Keep physical IDs, image digests, endpoint trust and credentials in operator-controlled records. Preview validates references without contacting providers or resolving secrets. Live checks precede admission.

### 2. Select plugins before exposing capabilities

Build a run-specific registry from the approved release inventory and the selected task, facilities, providers and resource backend. Pin distribution, revision and entry-point group/name per consuming environment. Check metadata before loading managed contributions. Keep offline authoring able to enumerate available plugins. Avoid reusing one mutable global registry for different runs.

Filter worker CLI mounting, facility guides, discovery, manager routes, validators and audit hooks from the same selection. The server independently verifies active membership and operation access on every request. Hiding a CLI command would leave direct socket calls possible. Only trusted installed code runs in a manager process. Activation limits exposure and does not sandbox plugin code. Run untrusted or independently deployed task logic in its task container.

Use generic clients for declared operations where possible. A task requiring native tools or a custom client declares its version and the operator selects a compatible agent image. Verify the task image independently. Baking every task server into the worker image would couple releases and carry unused privileged dependencies.

### 3. Bind an OS identity before preparing the workspace

Follow [agent account isolation](specs/agent-account-isolation/spec.md). Add a protected `worker_accounts` selection to `HostTarget`. Omission means `shared`, preserving the built-in worker UID and existing Python project behavior. Recommend `per-agent` when participants require private local state. Require an explicit mapping by expanded instance ID to account name, UID, primary GID and permitted supplementary groups. Keeping allocation with the operator makes host bind ownership predictable on replacement.

Pass the same protected target to `run prepare-python --host-config` for isolated runs and `support stage`. Record and compare the account plan digest. Validate complete coverage, non-overlap with service and operator identities, effective host ID mapping and image compatibility. For the read-only agent image, derive read-only account and group files from its verified account inventory, preserving system entries. Avoid changing host accounts or making the container root writable.

In isolated mode prepare member-specific state, homes, credentials, control files and project paths on the host. Restrict parent traversal and default permissions. Grant access to the worker socket and approved shared material through explicit groups or ACLs. Use private writable Pixi prefixes with independent writable files or verified immutable shared dependencies. Reject writable aliases including hard links across trust boundaries. Keep the package cache outside worker mounts. A single writable prefix would allow one worker to change another's executable code.

Keep shared-mode Houmao preparation unchanged. For isolated runs, materialize each member's project and registry under its own run-owned state directory. Scope `HOUMAO_GLOBAL_REGISTRY_DIR` to that directory's `houmao-registry`. Collect inventory through the installed public Houmao CLI under the respective accounts. The trusted manager maps each verified native ID, home and generation to the logical member. The first Linux integration check must prove native launch, self-discovery, managed chat and reattachment under two UIDs. Fail readiness on an incompatible tool or filesystem.

PID 1 resolves the member from the protected plan at the existing launch gate. Set real and effective IDs, clear inherited groups, install only approved groups and supply the bound home and working directory. Reject identity overrides. The watchdog tracks each worker scope and includes detached descendants across the complete UID set at cutoff. Keep trusted services outside those scopes. Recheck effective access on each attachment.

### 4. Make the run manager the coded administrator

Follow [organization operations](specs/organization-operations/spec.md). Reuse the existing dual-socket daemon and its SQL store. The `admin-operator` communication identity carries no authority. A model outage, persuasive message or revised prompt cannot change a decision. All approval, refusal, capacity checks and dispatch are code paths operating on authenticated facts.

| Access | How a worker acts | Who controls the effect |
| --- | --- | --- |
| Direct | Use an approved client and scoped grant, for example to read a published report | Resource owner or provider |
| Mediated | Request an operation such as `report.publish` on a bound target | Facade authorizes the request and the task validates the effect |
| Administrator | No worker invocation | Existing private operator interface |

Effective worker discovery derives `unavailable` for ungranted, inactive or administrator-only actions. Guidance is independent. A reminder to wait for review before editing a writable file relies on cooperation. A rule becomes enforceable only if the worker lacks an independent route to the prohibited effect. At readiness, check direct grants, mounts and alternate service paths under the real worker identity. Refuse to label an operation mediated if a worker retains an equivalent write grant.

Expose `heming-run-mgr agent operation list|request|status` over versioned member routes on `agent.sock`. A request carries an operation name, bound target, validated input and a request key for mutations. Derive the member from the active token and registration. In isolated mode also compare kernel peer credentials with the member binding. Reject missing authentication, retired membership, unknown actions, incompatible target, insufficient scope and stale attachments before dispatch. Keep private operations on `admin.sock`. Never accept a command, destination URL, administrator credential or claimed identity as dispatch authority.

The handler receives a typed, redacted request and only the service client selected by the plan. Keep raw headers and the live manager object out of the operation contract. Constrain custom routes to the same checks for protected effects. Resource backends can queue authorized requests for bounded capacity. Recheck eligibility and deadlines before execution. An unavailable decision source blocks the effect. No escalation path delegates policy to an agent.

For each mutation, serialize by registration, member and request key. Store a fingerprint of operation, target and normalized input separately from the key. Use the existing manager document transaction and sanitized event journal to commit intent before calling a service. Require durable deduplication and result lookup for external mutations. A fresh network retry with a new key could spend an allowance twice.

```text
 requested --> denied
     |
     v
 authorized --> recorded intent --> dispatched --> settled
                                      |
                                      v
                                  uncertain --> reconcile original key
```

A matching retry returns the recorded outcome after checking the caller's current right to view it. A different fingerprint yields a conflict. On timeout, query the original service record before any repeat. Keep unresolved work visible and block conflicting effects. A recovered request keeps its original key and deadline across role generations. Inability to commit intent prevents dispatch. Audit the member, scope, revision, decision, request reference and outcome without credentials or private payloads.

### 5. Keep a persistent host resource service

Follow [host resource service](specs/host-resource-service/spec.md). Treat the host as a compute provider for all registered consumers on that machine. Its lifetime spans runs, just as shared support does. They serve different needs. Support provides collaboration tools. The host maintains the authoritative record of available, reserved, leased and quarantined capacity. One organization can permit a request without knowing whether another is already using the last slot.

Expose a persistent `heming-host-mgr resource serve` on the host with a private state root and one active owner per pool. Keep the external operator's deployment commands separate from this long-running service. A host-wide resource can be used by several organizations in turn. No organization can create its own copy of that capacity by restarting a manager. Standalone runs with only local limits and offline authoring need no host connection. The provider analogy describes scope and lifetime. The initial transport remains local to the host.

| Caller | Permitted request | Decision owner |
| --- | --- | --- |
| External operator | Manage inventory, reservations, allowed roles and registration attachments through the host-only admin endpoint | Operator sets limits. The host checks ownership and safe transitions. |
| Worker via its facade | Request a bounded lease attributed to that member | The facade authorizes the member. The host admits or queues the claim. |
| Trusted task role | Request capacity or an approved execution profile for a specific job | The task decides what work is valid. The host enforces placement, time and cleanup. |
| Other run or unregistered process | No access to a foreign binding | The host rejects the request without revealing another registration's inventory. |

**Separate policy from capacity.** Keep run-local concurrency limits in `RunState`. Resolve declared host demand to a protected binding containing resource kind, pool, quantity limit, purpose and eligible roles. Use explicit local and host namespaces for slots. A local allowance cannot substitute for a host lease. The host can serve a built-in countable slot pool with zero hardware plugins. An operator can also bind an exclusive set of units to a registration and allow several eligible consumers to compete within that allocation. Distinguish a long-lived reservation from an individual lease.

**Reuse one allocator per pool.** The current `heming-host-mgr gpu serve` implementation already has a persistent authority, inventory, scheduler, job guards and watchdog under `plugins/heming-resource-gpu`. Give that implementation a host provider adapter and use its existing ledger for device ownership. Keep the dedicated entry point for existing installations. A managed pool must have a single writer across both entry points. Keep device selection, reservation helpers, signals and repair policy in the plugin. The core host contract owns authentication, scoped requests and dispatch. A second fleet-local allocator for the same devices could grant conflicting leases.

**Use scoped attachments.** Retain the operator's private host `admin.sock` and issue a separate `host.sock` directory per authorized registration and role. Expose only that directory to its trusted service. Verify the kernel peer, expected account, container membership and current generation on each request. Derive the registration and role from the endpoint. Reject a conflicting caller-supplied scope. A worker uses `agent.sock` and receives no host socket. Register new roles only after verifying their plan and observed container identity. Revoke stale attachments before admitting replacement work.

**Reconcile at both ends.** For managed capacity bind a forwarding client in place of a local physical backend. Adapt the GPU plugin's `Forwarder` and host client to the role-aware contract. Keep a stable key across transport attempts, scoped by registration, role, logical owner and request ID. Check the current attachment separately from the durable job identity. Record the original deadline and payload fingerprint before dispatch. The host commits the grant or outcome before acknowledgment. After a timeout, query the authoritative record. Recheck run eligibility before delivering a delayed grant and relinquish it if the request has expired.

On host restart recover the pool ledger, reservations, supervisor evidence and outstanding requests before returning capacity. Loss of an attachment prevents fresh work. Existing supervised jobs retain their limits. Hold resources with uncertain cleanup until the backend verifies return. A run's private status reports its requests and the reason for any hold. The operator can inspect the full pool. Release of a worker lease, release of a run allocation and removal of a device from the provider are separate operations.

### 6. Reconcile a set of container roles under one registration

Follow [task service lifecycle](specs/task-service-lifecycle/spec.md). Replace the single-image plan with a `v2` registration containing a shared run identity, policy and account revisions, approved support peers and a role map. Reserve `agent` for the single organization container. Task role keys are unique within the registration. The operator maps logical image keys to immutable release digests in the protected host target. Reject host control mounts, arbitrary Docker arguments, foreign state and overlapping private roots. Use the image's reviewed entrypoint. The agent init continues to supervise the manager and watchdog only.

Keep `heming-host-mgr container` as the lifecycle interface. Add `--role` for scoped actions and report aggregate state on inspection. For single-role plans keep the current command shape. For multi-role plans require explicit role and expected generation on replacement or destructive action. The run receipt records plan digest, network identity and, per role, container ID, generation, pinned image, mounts, attachment, readiness and outstanding cleanup. Serialize changes to this receipt. Persist intent before an external effect and verify observed state before advancing. Never infer ownership from a container name.

Use one private bridge per registration. Verify exactly the attached roles plus selected support peers, including IDs, labels, aliases and endpoint identities during partial startup and replacement. An independent Compose project per task would introduce another owner for the same network and teardown. Compose can still build or inspect images independently.

Give each service only its own configuration, credential files and persistent directory. Use the private network for bound service endpoints. For privileged calls require server identity verification and a scoped, revocable client credential bound to registration, caller role, generation and permitted actions. Load credentials through protected files. Keep privileged operations inaccessible with participant grants even when both clients can reach the same address. Only roles with declared host demand receive a scoped resource attachment. Keep the host service outside every run's container and network inventory.

1. **Stage.** Validate the task graph and image and client selections, acquire approved provider bindings and seal the plan. The support manager reconciles reusable providers and scoped grants. It never hosts task processes.
2. **Start.** Bring up task roles in dependency order, then the agent role. Verify service routes and host resource attachments from the actual consumers. Capacity can be busy on a healthy host. Keep reachability, authorization, available capacity and explicit kickoff distinct. A failed step preserves verified progress for retry.
3. **Recover.** Stop dependent dispatch, revoke the old attachment and confirm loss of authority before granting the replacement a new generation and fresh credentials. Reattach the recorded store and reconcile pending keys. Verify each affected route before resuming. A task replacement leaves healthy worker sessions intact. An agent replacement preserves task state and rechecks account and native bindings.
4. **Retire.** Close intake, stop workers at cutoff, drain accepted operations within their original limits and collect receipts. Revoke grants after their last required use. The operator removes roles in reverse order and detaches the verified network only after the last consumer. Record resource release separately, retain host evidence and leave unresolved cleanup pending.

### 7. Prove the design with the debate fleet

Keep the original `general` example and its zero-plugin tests. Add an opt-in example plugin and independently built report service outside the core wheel. Reuse the investigation and critique teams. In the cooperative configuration the critique team's synthesizer can request publication. The skeptic has the same reviewer class and read access only. In a competitive configuration each team has its own publishing representative and target. A direct results read uses an ordinary grant. Protected publication accepts bounded report data and an immutable content reference through the facade, with durable lookup by request key.

Use a generic operation client in the agent image for this example. Run the original and extended examples with the same image digest. Simulate workers with authenticated clients for deterministic policy tests, then exercise the real account and lifecycle controls on an authorized Linux Docker host. This separates demonstration of the infrastructure from any domain-specific scoring logic.

In the shared-capacity variant, give a report service in run A and a facade in run B access to the same one-slot host pool. Hold the first lease while the other requests it. Verify the second sees contention and never receives another run's details. Interrupt the first consumer, confirm the host retains any unresolved work, then verify a single handoff after cleanup. Retiring A leaves B, the host service and the support installation operational.

## Risks / Trade-offs

- [Shared UID] → Report its limits explicitly. Per-member tokens distinguish requests but cannot guarantee local secrecy between workers under a common UID.
- [Host filesystems or tools do not preserve the selected account boundary] → Test access under actual UIDs and refuse unsafe deployments. Private writable environments cost more disk space.
- [Plugin granted excessive trust] → Pin reviewed code, verify selection before loading and keep administrator credentials outside worker tools. Isolate external service implementations.
- [Lost host contact] → Block new dependent claims without local fallback. Reconcile recorded jobs and release only verified capacity. Independent operations remain available.
- [Extra containers fail independently] → Keep per-role receipts, bounded probes and durable request identities. Preserve unaffected operations and registrations on partial failure.
- [Permission changes race with execution] → Recheck the current binding immediately before dispatch and have the receiver reject obsolete grants. Reconcile already accepted effects using their original identity.

## Migration Plan

1. Ship matching core, manager and agent image releases with plan-version checks. Verify general fleets and the optional demo on both target architectures. Keep prior installations available for existing registrations.
2. Configure the persistent host service and test its scoped clients with an execution slot. For existing hardware pools, keep the serving authority or drain and transfer verified ownership before switching entry points. Refuse competing ownership.
3. Generate fresh bindings and `v2` plans for new deployments. Preview the effective identities and operations, then verify both account models and task replacement on disposable runs. Reject mixed plan and runtime versions before making changes.
4. Roll back new starts by selecting the previous matched release and generating fresh registrations with its supported features. Recover or retire existing runs under their original release. Never reinterpret a live receipt, discard an outstanding effect or weaken a requested isolation mode during rollback. Keep the active host authority and its ledger until every dependent registration and lease has been reconciled.
