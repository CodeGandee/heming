# Proposal

## Why

Heming needs to switch tasks between runs and manage scarce resources across all the organizations using a host. Its current deployment records one worker account and one container per run, while the existing persistent GPU authority provides a starting point for a shared resource service.

## What Changes

- Keep one organization per fleet run. All teams, competing or cooperating, share one agent container and one run manager. Task-independent providers such as Git, chat, mail and PostgreSQL can serve many runs.
- Retain a persistent host resource service outside the run and support containers. It serves multiple registrations, arbitrates shared capacity and owns resource recovery even when a run disappears. The operator controls deployments and pool membership. Trusted run facades and task services request resources within their grants.
- Support a distinct unprivileged Linux account per agent inside that container. Preserve shared-account deployments and make their limits visible. Verify the selected identities, filesystem permissions and supervision on launch and recovery.
- Make the trusted `heming-run-mgr` facade the organization's administrator. Deterministic code decides critical requests. Administrative decisions never depend on an LLM, a separate administrator agent or a worker prompt. Keep ordinary direct access and voluntary instructions distinct from enforced permissions.
- Bind typed operations and optional task services to the selected task, final roster and verified grants. Activate only the extensions selected for the run. The external operator deploys zero or more private task containers using independently pinned images.
- **BREAKING** Replace the single-image container plan with a versioned plan covering every role. Fresh managed deployments require matching managers and regenerated plans. Existing live registrations finish on their recorded releases.
- Demonstrate both paths on CPU. Preserve the plugin-free research debate, add an optional report service with mediated publication and run two registrations against one shared execution slot.

## Capabilities

### New Capabilities

- `agent-account-isolation` defines worker identities, Linux permissions, controlled sharing, supervision and safe reattachment.
- `organization-operations` defines coded decisions, direct and mediated authority, guidance, protected execution and retry semantics.
- `host-resource-service` defines a persistent infrastructure provider with scoped clients, shared inventory, cross-run admission, durable leases and verified return of capacity.
- `task-plugin-binding` defines how task declarations, the final roster, provider bindings and operator policy determine the active services and operations.
- `task-service-lifecycle` defines role-specific deployment, readiness, failure handling, recovery and retirement under one run registration.

### Modified Capabilities

## Impact

- Changes the core fleet, plugin, worker and manager contracts, all four manager distributions, the agent image, release checks, examples and operator documentation. Preserve Python 3.12 and both supported Linux architectures.
- Keep provider administration in `heming-support-mgr` and task rules in task services. Expose host resource management through `heming-host-mgr`, with built-in countable capacity and optional hardware plugins. Reuse the GPU plugin's existing authority and watchdog for device-specific execution.
- A downstream domain can supply a client and its own service image. Domain-specific judging, live task replacement and migration of running deployments are outside this change.
