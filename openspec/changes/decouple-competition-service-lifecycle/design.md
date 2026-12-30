# Design

## Context

See [the proposal](proposal.md). Heming already isolates service processes, but the fleet registration owns their lifetime. Three places explain why launching a task image alone cannot provide an independent competition.

- [Task binding](../../../src/heming/plugins/tasks.py) derives `TaskRuntimeSpec` from a final roster. [The report plugin](../../../plugins/heming-task-report/src/heming_task_report/plugin.py) requires a publishing representative even to describe the board.
- [Container registration](../../../packages/heming-host-mgr/src/heming_host_mgr/containers.py) requires fleet and worker fields. [Role planning](../../../packages/heming-host-mgr/src/heming_host_mgr/role_plan.py) requires `agent`. [Role lifecycle](../../../packages/heming-host-mgr/src/heming_host_mgr/role_lifecycle.py) derives credentials from its mounts, probes and drains from inside it, and expects run closeout evidence.
- [Task clients](../../../src/heming/task_client.py) bind one registration to one pair of generations. [The report server](../../../plugins/heming-task-report/src/heming_task_report/server.py) holds one set of grants and closes the whole board on drain. A shared service cannot give this power to each facade.

## Goals / Non-Goals

**Goals**

- Support the whole service lifetime on a Linux Docker host with no agent image, fleet definition, initialized worker environment or inference service.
- Make a human-only check and a later multi-organization competition use the same admission, result and resource contracts. Preserve the ability to give an experiment its own private instance.
- Make ownership and recovery verifiable from protected records even when a client or controller disappears.

**Non-goals**

- Public Internet hosting, cross-host federation, a new identity provider, arbitrary code execution through the participant CLI or a new hardware scheduler.
- Switching a running fleet to another task, migrating live registrations, or changing the account model. Domain packaging, validation of submitted kernels and scoring remain downstream.

## Decisions

### 1. Keep service ownership distinct from participation

Use three independently identified records. Persist their identities across restart. Treat generations as revocable access epochs, separate from durable request identity.

| Record | Created by | Owns |
| --- | --- | --- |
| Service instance | External operator | Immutable service revision, private role graph, grants, stores, admission window, accepted work, charges and results |
| Participation | Operator and service | Human identity or run registration, scoped subjects and targets, permitted operations, validity, credential generation and revocation |
| Fleet run | Existing fleet workflow | One organization, all its teams, worker identities, facade, authoring wave and run cutoff |

```text
 Operator -------- private control --------> Service instance S
 Human H -------- participant grant H ----->   admission and results
 Run A -> facade A --- enrollment A ------->   task role(s) and stores
 Run B -> facade B --- enrollment B ------->   |
                                               +--> selected support providers
                                               +--> host resource authority
 Run A and B ------ authorized resources ---------> host resource authority
```

An instance is a deployed copy of a task release. Two instances of the same release have different stores and ledgers. The service policy defaults to explicit enrollment and at most one active organization. An operator can opt into several. A human grant is always explicit. A dedicated competition per experiment follows the same path with a fresh instance. Reusing a fleet ID as the owner would still make the last run responsible for teardown. Putting the task in shared support would give a collaboration provider responsibility for domain admission and jobs.

### 2. Describe the service before resolving participants

Add an optional `declare_service` contract on the selected `heming.tasks` entry point. Its input contains validated public task inputs, versioned policy and logical provider kinds. Its output describes one admission role, the service dependency graph, protocol and client versions, closed operation and result schemas without targets, logical provider grants, resources and approved extension requirements. Reuse `TaskServiceSpec`, `ResourceNeed` and schema checks. The admission role owns the authoritative journal and coordinates the other service roles. Validate determinism, reject worker-only needs, unknown dependencies and cycles, and derive a canonical service revision independently of any roster.

Keep `declare_runtime` for organization grants. A portable selection opts into external participation by logical reference. Extend the bound consumer declaration to reference the expected service contract and resolve each operation to actual members and targets. Include the selection in the run revision. Restrict deployable roles and resource requests to their owner. Resolve the concrete instance only from the protected host target at staging. Cross-check the service revision, operation schemas, release inventory, protocol, clients, grant ceiling and approved roster at enrollment and recovery. Reject simultaneous local deployment and external binding of the same task.

The existing hook can continue to describe run-owned tasks. Calling it with an empty roster would confuse missing authorization with valid service configuration. Keep old serialized declarations stable when the new selection is absent. A plugin without the new contract reports unsupported independent deployment.

### 3. Manage service roles without an agent

Add `heming-host-mgr task-service`. Use a service definition in YAML and a separate protected target. The operator sets the instance ID, approved releases, role images and UIDs, private provider references, resource placements, sharing policy and time limits. Keep identities, credential references and operational policy out of portable fleet inputs. Validate the target strictly, including bounded positive deadlines, before effects. A dry run produces a redacted plan without acquiring grants.

Use a distinct `service-v1` plan and receipt in a private operator root outside every run. Keep the current `v2` fleet validator and add a discriminated fleet plan revision for enrolled runs. Share graph sorting, role verification, Docker identity checks, private network verification, ACLs, resource attachment and transaction primitives. Give each plan its own role invariants, credential root, probe, drain and removal proofs. Simply dropping the missing-agent check would leave the current agent mount and closeout dependencies intact.

| Operator action | Effect |
| --- | --- |
| `plan`, `stage` | Verify pins, seal the plan, prepare separate state roots and acquire only service-scoped provider bindings |
| `start`, `status` | Start roles in dependency order with admission initially closed. Report role health, authorization, host capacity, intake and pending effects separately |
| `open`, `hold`, `resume` | Commit a service window once, suspend or restore eligible intake under the original cutoff |
| `replace` | Recreate only the selected role under the same plan and store with a new verified generation |
| `close`, `drain`, `retire` | End intake permanently, settle accepted work, collect evidence, revoke access and remove only this instance's runtime |

Use a service-owned private bridge with exact role and selected support peer checks. Reuse [task grant verification](../../../src/heming/providers/task_grants.py) with a service-scoped request and receipt independent of worker provisioning. Restrict each export to its consumer role. Verify actual provider access from that role. Preserve external revocation obligations explicitly. An instance with no provider demand has no support installation prerequisite.

### 4. Separate operator, human and facade access

Provide a private operator control socket and a separate participant socket on the admission role. Use host-local Unix sockets in separate protected directories, with authenticated requests and a pinned service identity using TLS over the participant socket. Publish only the participant socket directory read-only to the designated facade. Issue each human or facade a separate protected client file outside worker access. Bind operator access to a protected controller identity and check the peer. Keep private keys, provider tokens and administrative paths out of participant receipts, logs and command arguments. Separate socket paths let one host serve multiple registrations without joining their bridges or exposing a network port.

Version the participant protocol separately from the existing client. Bind credentials to instance, revision, participation, permitted actions and current generations. An organization grant additionally pins the run, roster digest, member and target mapping and facade generation. Validate the service identity and response scope on each operation. Verify access from the actual facade UID and denials under worker UIDs. A public board can expose a separate approved read projection. A participant cannot invoke drain or mint grants. A human uses a scoped participant credential even if the same person operates the deployment.

Use `task-service enroll`, `task-service participants` and `task-service revoke` for operator control. For an organization, seal the consumer plan before enrollment, verify its pending binding, then activate access after checking the actual facade. This avoids requiring a live credential to freeze the fleet. A failed handshake leaves a visible inactive enrollment. Serialize enrollment and revocation at the instance and reconcile a lost reply with the original key. Rotate credentials on replacement, exclude stale generations and preserve accounting across rotation. The participation history remains durable after revocation.

An illustrative **proposed** human path for the optional report plugin follows. The operator delivers the client file privately to the enrolled account. Only the final two commands use that account.

```sh
heming-host-mgr task-service stage --definition report.yaml --target host.yaml --state-dir "$SERVICE"
heming-host-mgr task-service start --state-dir "$SERVICE"
heming-host-mgr task-service enroll --state-dir "$SERVICE" --grant human.yaml --client-out "$CLIENT"
heming-host-mgr task-service open --state-dir "$SERVICE"
heming-host-mgr participant request --client "$CLIENT" --operation report.publish --target review --key review-1 --input report.json
heming-host-mgr participant result --client "$CLIENT" --key review-1
```

The human commands need only a limited client installation and protected credential. Reuse the existing worker operation interface for agent requests through `agent.sock`. Routing humans through a fake worker would grant the wrong identity and make setup depend on launch records.

### 5. Give the service the final admission decision

The operator seals window, supervision freshness, execution, drain and retention policies in configuration. Persist the first open time and absolute cutoff. A hold never pauses the clock. On recovery check the original cutoff before accepting anything. Expose readiness independently from admission and available capacity. No service operation depends on a connected participant or periodic operator command to enforce its own cutoff.

Feed organization authorization from the supervised [wave](../../../packages/heming-host-mgr/src/heming_host_mgr/wave.py) through a restricted per-enrollment control path. Bind its proof to the verified wave, roster, current generation, control epoch, cutoff and bounded freshness. Refresh only from verified live supervision. Fail closed on missing, expired or conflicting evidence. Serialize a hold or revocation against final admission, invalidate the prior epoch and confirm the service acknowledgement before reporting a successful transition. A lost reply leaves the run blocked pending reconciliation. Never grant the facade the right to extend a window.

For humans check the service policy and participation window. For workers also check live run authority and the authenticated member grant. The earliest applicable deadline wins. Recheck under the admission lock after verifying immutable input. Commit the decision, job identity, accounting and durable dispatch intent together. Delegate task-specific validation, scheduling inputs and result disclosure to the selected plugin. This preserves the existing purpose of synchronized kickoff for ranked agents while allowing other authorized participants to proceed independently.

Use the service instance, participation, actor and stable key for lookup. Bind the operation, target, task revision and immutable input digest to that record. A matching retry or result query checks current read permission and recovers the original handle without reading a moved branch again. A conflict fails. Store permanent decisions separately from transient communication failures. Resolve an uncertain dispatch by querying the original downstream job before retrying. Never serialize private payloads into the facade journal or return unapproved result fields.

### 6. Keep one resource authority

Reuse [the host ledger](../../../packages/heming-host-mgr/src/heming_host_mgr/resource_ledger.py) with the service registration and role, independently verified container, UID and generation. Only roles declaring demand receive their scoped host socket. A human request consumes service capacity. Ordinary runs can still have separate resource bindings. Sharing a service conveys no allocation rights.

The optional [GPU provider](../../../plugins/heming-resource-gpu/src/heming_resource_gpu/host/provider.py) currently looks up the native owner by consumer registration and requires native unbinding to report release. Its [contract](../../../plugins/heming-resource-gpu/src/heming_resource_gpu/host/contracts.py) expects worker fields. Add an explicit service owner contract with the approved role identity, exchange, job profiles, timing, allocation generation and ordered device UUIDs. Keep service jobs on the existing reserved queue. Do not project physical devices into the long-lived service.

For an approved shared allocation, persist a separate operator delegation from that owner to a specific run, participation, worker role, purpose, eligible UUIDs, ceiling and expiry. Validate the device projection before worker creation. Authenticate the actual consumer first, then resolve the owner inside the authority. Namespace worker claims, queue entries, windows and results by the consuming registration, check eligibility again on handoff and filter observations. Maintain a single scheduler and watchdog per allocation. A second scheduler or a copied owner credential could double-grant capacity or cross participant boundaries.

On withdrawal, fence fresh claims and reconcile pending and active leases. Where workers have device mappings, verify removal of obsolete access before declaring safe reuse. A logical revocation alone cannot remove a Docker device mapping. Prove a delegate's cleanup separately from native owner unbinding. Outstanding obligations block final release. Preserve the existing physical return checks, quarantine and independent operator release of pool membership.

### 7. Recover and retire by owner

Persist intent before every external effect. Serialize changes per owner and compare the plan digest, role labels, generation, state identity and provider receipts on retry. Coordinate separate ledgers by idempotent acknowledgements without holding two deployment locks across a network call. A duplicate owner, lost state or mismatched pin blocks resumption. Replace a failed service role under the same instance and reconcile prior jobs before accepting new work. Replace a facade under its existing enrollment without replaying kickoff or disturbing other clients.

Split [run closeout](../../../packages/heming-host-mgr/src/heming_host_mgr/support_checks.py) by ownership. A departing run stops submissions, resolves ambiguous requests, records accepted handles and the service's durable acknowledgement of responsibility, revokes its participation, and settles its own grants and resources. The service owns accepted work from the moment of commitment. Capture any required evidence in service storage before losing run inputs. An unreachable service leaves proof pending while worker cutoff still proceeds. A disconnected client never triggers a global drain.

Explicit service close seals intake. Drain uses the original work limits and records unresolved obligations. Preserve authorized read access through result collection. Retirement verifies settlement, exports the retained evidence, revokes clients and provider access and reconciles each resource, container and network independently. An offline service is recoverable from its original plan, store and deadlines. A retired identity cannot be reused to start an empty board.

## Risks / Trade-offs

- **A shared service can affect several runs** → Default to one organization, scope every operation, require explicit sharing and test two runs with colliding member names.
- **A late hold or stale credential could authorize work** → Recheck the current epoch at acceptance, bound proof freshness and test lost acknowledgements and expiry.
- **Local sockets restrict placement** → Document same-host clients and path limits. Check ACLs, pinned identity, directory ownership and mount isolation during stage and recovery.
- **A simulation can miss physical cleanup failures** → Exercise contention and recovery in simulation, then qualify mapped devices separately on an authorized host before claiming hardware support.

## Migration Plan

1. Ship opt-in service and participant contracts with the CPU report example. Keep the general task and run-owned report path as regression fixtures. Existing deployments finish on their recorded releases.
2. Verify a fresh human-only instance, followed by two enrolled organizations using that same service, role replacement, independent departures, evidence collection and explicit retirement. Exercise the optional resource provider separately.
3. Publish the contract and an adoption checklist for RSI. Its Layer 3 plugin must supply a roster-independent competition declaration, service-owned provider and evaluator state, human candidate sources, enrollment-based authorization, scoped results and independent job recovery. Keep its current workflow until those checks pass in RSI.
4. To roll back, block new enrollment, close and drain affected instances under the release that created them, reconcile outstanding jobs and grants and retain evidence. Use the previous run-owned deployment for fresh runs. Never reinterpret an independent instance as an older fleet receipt.
