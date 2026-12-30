# Spec Delta

## ADDED Requirements

### Requirement: Bind a facade to its enrolled organization

The facade SHALL verify the selected service and its own participation before dependent work. For a critical request it SHALL use only the intersection of current run policy, member and target grants, and that participation's permissions. It SHALL forward the authenticated attribution and applicable run window. Workers MUST NOT receive human, facade or administrative credentials or an equivalent direct path for a protected operation.

#### Scenario: Check an authorized submission

- **WHEN** a permitted member submits an immutable input to an open independent service through the facade
- **THEN** the service can verify the organization, member, target, operation and window against its own enrollment and decide admission independently
- **AND** the member receives a scoped outcome without any reusable delegation credential

#### Scenario: Bypass from a worker account

- **WHEN** a worker in shared or per-agent mode names a foreign participation, supplies a human identity, calls a protected service endpoint directly or attempts to read a participant credential
- **THEN** the attempt grants no additional authority and cannot cause a protected effect or disclose private data

#### Scenario: Service disappears after discovery

- **WHEN** a service becomes unreachable or loses its verified identity after an operation was advertised
- **THEN** the facade withholds new dependent effects, reports the failed dependency and leaves unrelated operations available
- **AND** it cannot start a substitute, extend the run or redirect a pending request

### Requirement: Limit run control to one enrollment

Run controls SHALL govern only that run's participation. The facade SHALL reconcile uncertain effects under the original service, participation and actor before any repeat. Loss of live run authority SHALL block fresh organization submissions without interfering with other participants. Replacement SHALL invalidate stale delegation credentials and preserve the original enrollment, holds, accounting and cutoff.

#### Scenario: Organization restart with lost reply

- **WHEN** a facade is replaced after the service accepted a request but before the reply was recorded
- **THEN** it recovers the original decision using the verified replacement binding and request key
- **AND** the old generation cannot issue operations and the recovered member receives no second charge or allowance

#### Scenario: Missing supervision or scoped hold

- **WHEN** a run is held or its supervision can no longer be verified
- **THEN** its fresh submissions are denied even with a previously valid credential and only authorized reconciliation and reads remain available to that run
- **AND** another run or human can continue under their own valid grants

#### Scenario: Revoke without service administration

- **WHEN** a run retires or a worker requests global closure
- **THEN** no facade credential authorizes service-wide drain, release of service resources or a change to another participant
- **AND** retiring the run revokes only its own enrollment and records outstanding effects for reconciliation
