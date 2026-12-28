# Design

## Context

The manager serves live status on the protected administrative socket. Disconnected supervision snapshots carry a stale flag. The manager itself supplies the run identity, current lifecycle, storage binding and workload counters.

## Goals / Non-Goals

Repair closeout and drain waits for already running managers. Keep worker cutoff, provider retirement, attachment checks and the durable stop proof intact.

## Decisions

Reuse the existing manager storage verifier and share a strict idle check in the host manager. At the authenticated live boundary only, accept an absent stale marker or literal false. Require consistent lifecycle fields and typed, empty work inventories. Changing the server response would require a role replacement during retirement. Confirm the run identity and both lifecycle fields of a live stop response before issuing a receipt.

## Risks / Trade-offs

Permissive handling of missing fields could mistake a partial response for idle. Exercise a real manager over its admin socket and verify explicit malformed, stale and busy responses. Preserve the existing idle check immediately before stop to detect intervening work.

## Migration Plan

Install the host wheel and retry with the original registration. No schema conversion or running service replacement is required.
