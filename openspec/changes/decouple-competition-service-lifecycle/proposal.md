# Proposal

## Why

Heming requires every task instance to belong to one fleet run. An operator who wants to check a competition with a manual submission must prepare an organization first, and retiring that organization also retires the task that owns its results.

## What Changes

- Give an independently deployed task service its own identity, protected plan, role containers, provider grants, storage, clock, admission policy, resource bindings and retirement. Support starting, checking, using and recovering it with zero agents and zero enrolled participants at startup.
- Let an operator enroll a human or attach a verified organization run to that instance. Keep access private by default and allow several explicitly authorized runs to participate when the service policy permits it. Each run keeps one organization, all its teams, its coded facade and its own cutoff.
- Let an authorized human submit an immutable input and retrieve the permitted result without an agent, model session or administrator credential. Keep critical worker requests behind the facade. Enforce service rules for both paths.
- Separate participant departure from service shutdown. Preserve accepted work, accounting, deadlines and results across disconnection, replacement and run retirement. Make global close, drain and retirement explicit operator actions.
- Preserve existing run-owned deployments, including the general task without services. Demonstrate both lifecycles with the optional CPU report plugin. Retain one physical authority for managed resources even when the service and workers use the same allocation.

## Capabilities

### New Capabilities

- `task-participation` covers explicit enrollment, scoped human and organization access, submission, result lookup, revocation and recovery across independent lifetimes.

### Modified Capabilities

- `task-service-lifecycle` allows separately registered service deployments and separates run cleanup from service control.
- `task-plugin-binding` separates a service declaration from roster-derived operations and pins the service selected by the operator.
- `organization-operations` binds critical facade requests to a verified participation and the intersection of service and run permissions.
- `host-resource-service` authorizes independent service consumers and explicitly delegated worker access without transferring resource ownership.

## Impact

This affects Heming's task plugin contracts, operation client and manager, host planning and lifecycle commands, provider and resource bindings, optional resource and report plugins, tests and operator guides. The new path is opt-in. Existing plans retain their recorded interpretation.

The downstream RSI plugin will need to adopt these contracts for KernelBot, candidate export, scoring and competition-specific controls. That work belongs in RSI. Heming will demonstrate the same lifecycle with a CPU service and keep the core independent of domain evaluators.
