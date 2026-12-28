# Proposal

## Why

An authenticated manager reports its current status without a snapshot freshness flag. The host interpreted this as busy even after the worker cutoff, blocking closeout and causing drain waits to time out.

## What Changes

- Use the live administrative status contract to check idleness for both support retirement and drain waits.
- Reject explicit staleness, incomplete status, foreign runs, invalid storage and outstanding work. Confirm logical stop against the original run.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `task-service-lifecycle` specifies how the operator verifies idle and stopped states during retirement.

## Impact

The host manager and its tests change. The running manager, role images, stored registrations and receipts keep their existing formats.
