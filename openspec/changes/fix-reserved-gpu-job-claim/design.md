# Design

## Context

The optional provider and operator share the same job scheduler. Its claim model permits slot-only work by default, while a reserved job requires exactly one GPU and one reserved slot.

## Goals / Non-Goals

Restore reserved execution for the existing job contract. Leave generic slot-only requests, authentication and resource limits unchanged.

## Decisions

Set the count when the host constructs a reserved job claim. Changing the shared default could allocate a GPU for unrelated work. Accepting a caller count would transfer a fixed host policy to the caller.

## Risks / Trade-offs

Fake telemetry cannot verify hardware behavior. Exercise the actual role socket, durable scheduler, ownership checks and cancellation with one simulated device and report that scope.
