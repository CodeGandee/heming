# Proposal

## Why

A valid managed fleet can pass the staging preview and still fail publication with `manager worker binding`. Worker files currently name a host socket, the manifest describes a different container address and the live agent listens on a third path.

## What Changes

- Stage the worker-facing facade address consistently in the managed campaign, published worker files and runtime mounts.
- Verify publication and retry with real generated records, including consumer access to the approved worker endpoint and rejection of changed bindings.
- Preserve host-only campaigns and private administration access.

## Capabilities

### New Capabilities

### Modified Capabilities

- `task-service-lifecycle` specifies how staging binds managed workers to the run facade.

## Impact

The campaign writer, host staging, runtime plan and regression tests change. Existing managed deployments retain their pinned release. No new dependencies or task-specific policies are introduced.
