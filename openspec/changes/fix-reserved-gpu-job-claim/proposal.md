# Proposal

## Why

The GPU host constructs a reserved job claim with the default device count of zero. The scheduler requires one device and one reserved slot, so even a valid request for idle capacity fails with `invalid_reserved_claim`.

## What Changes

- Request one GPU explicitly when opening a reserved job.
- Exercise a real scoped task attachment with simulated hardware and check lease identity, contention and release.

## Capabilities

### New Capabilities

### Modified Capabilities

- `host-resource-service` specifies atomic acquisition for a reserved GPU job.

## Impact

The optional GPU backend and its tests change. Existing client requests, provider scope checks, slot policy and CPU installations remain unchanged.
