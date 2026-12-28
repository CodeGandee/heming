# host-resource-service Specification

## Purpose

Give all authorized runs on a host one persistent provider of shared execution capacity and optional hardware resources. Keep resource ownership and cleanup independent of the lifetime of any consumer.

## Requirements

### Requirement: Provide resources across registrations

A host resource service SHALL operate independently of the agent, task and support containers. It SHALL own admission and accounting for each managed pool across registrations, with exactly one authority per pool. The external operator SHALL control pool membership, registration and capacity limits. The host service MUST NOT assume control of fleet containers, organizational assignments or task outcomes.

#### Scenario: Two organizations use one host

- **WHEN** two registrations start on the same host and one retires
- **THEN** both use the same host service for shared capacity and retirement leaves the service, the other registration and its work intact

#### Scenario: No optional resource plugins

- **WHEN** an operator provisions a pool of countable execution slots on a CPU-only host
- **THEN** the service can admit and release work without a hardware plugin, task service or bundled support installation

### Requirement: Authenticate each resource consumer

The service SHALL authenticate each client against its registration, role and current attachment generation. Workers SHALL request managed resources through their organization facade. A trusted task service SHALL use its own scoped access for approved work. Only the operator SHALL have access to host administration. Clients SHALL see only their authorized inventory, requests and receipts.

#### Scenario: Independent task and worker demands

- **WHEN** the facade requests capacity on behalf of a member and the task service requests capacity for an accepted job
- **THEN** the host evaluates each against its own role limits and the shared pool, preserving the member or job attribution

#### Scenario: Wrong principal

- **WHEN** a worker tries to reach the host directly, a detached role reuses a connection or a client requests a foreign lease
- **THEN** the request fails without exposing another registration's resources or altering their ownership

### Requirement: Arbitrate shared and reserved capacity

A local authorization SHALL establish eligibility to request capacity. Only a host grant SHALL authorize use of managed capacity. The host SHALL enforce aggregate limits, operator reservations, backend eligibility and applicable role policies. It MUST NOT overcommit a pool or partially fulfill an atomic claim. Temporary contention SHALL be distinguishable from denial.

#### Scenario: Last execution slot

- **GIVEN** a shared pool with one free slot and two eligible registrations
- **WHEN** both request that slot concurrently
- **THEN** exactly one holds it and the other receives a busy result or remains waiting under its existing deadline
- **AND** the second request receives no grant until the first slot has been safely returned and eligibility is rechecked

#### Scenario: Reserved resource

- **WHEN** an otherwise eligible request would consume an exclusive unit assigned to another registration or an ineligible role
- **THEN** the unit stays reserved and the request cannot obtain it through a different local allocator

### Requirement: Preserve ownership through interruption

The host SHALL retain durable request, allocation, lease and managed job identities through service or consumer restart. Identical retries SHALL reconcile the original result and conflicting reuse SHALL fail. Loss of host contact SHALL block new dependent work without local fallback. Replacing a consumer MUST NOT reset existing deadlines, create duplicate jobs or transfer ownership implicitly.

#### Scenario: Lost grant response

- **WHEN** the host commits a grant, the caller loses its reply and the host restarts
- **THEN** an authorized retry under the original request identity returns the recorded disposition without consuming more capacity
- **AND** a changed payload using the same key fails

#### Scenario: Host unavailable

- **WHEN** a run cannot verify its host provider
- **THEN** fresh managed requests cannot execute and no local backend substitutes for the missing authority
- **AND** independent operations remain available and a fleet with no managed resource demand requires no host lease

### Requirement: Supervise work and confirm cleanup

For managed execution the host SHALL enforce the approved scope and time limits, supervise termination and verify cleanup through the owning backend. Completion, disconnect, timeout and container removal MUST NOT alone make capacity reusable. The host SHALL withhold uncertain resources until their disposition is verified and expose outstanding cleanup independently of logical run status.

#### Scenario: Run disappears during work

- **WHEN** the submitting container disappears during a supervised job
- **THEN** the host retains the job's original deadline, lease and cleanup responsibilities
- **AND** it reports the disposition to an authorized recovering consumer or operator without restarting the job

#### Scenario: Uncertain cleanup

- **WHEN** a backend cannot confirm that a prior workload has released its resource
- **THEN** the affected capacity remains unavailable while unrelated healthy capacity stays usable
- **AND** verified cleanup returns the affected capacity once without releasing any other owner's reservation
