# task-service-lifecycle Specification

## Purpose

Operate independently versioned task services alongside the agents of one run while keeping provider installations, other runs and accepted work intact.

## Requirements

### Requirement: Deploy one organization and its selected services

The external operator SHALL control exactly one agent container and zero or more separate task containers per managed fleet run. All teams SHALL share the agent container and facade. The operator SHALL pin the image, role, allowed endpoints, health checks, mounts, state, resource requirements and credential references for each container in a protected plan. Each task instance SHALL belong to one run. Shared support and the host resource service SHALL have independent lifetimes.

#### Scenario: Task with multiple services

- **WHEN** a task declares two services with a dependency between them
- **THEN** the plan identifies two task roles and one agent role under one registration
- **AND** startup respects their dependencies and the agent image contains no required copy of either service implementation

#### Scenario: No task service

- **WHEN** an operator starts a general run without task services on a host with existing provider endpoints
- **THEN** one agent container suffices and no dummy task or local provider container is created

#### Scenario: Unsupported plan

- **WHEN** an operator supplies a cyclic dependency, unpinned image, conflicting role, unauthorized mount or incompatible plan version
- **THEN** staging or creation rejects the plan before starting any container or changing provider state

### Requirement: Verify each role and its access

Each run SHALL have a private network restricted to its verified containers and selected local support peers. The host resource service SHALL verify registration, role, container identity and generation before granting resource access. State and credentials SHALL be scoped to their consumers. Workers and task services MUST NOT receive Docker or host administration access.

#### Scenario: Two runs on one host

- **GIVEN** two runs with identical role names using the same agent image and support installation
- **WHEN** the operator verifies connections and mounts under their actual service and worker accounts
- **THEN** each run reaches only its own task instances and authorized provider resources
- **AND** no worker can read private task state, privileged grants or another run's data

#### Scenario: Unexpected network member

- **WHEN** an unrecorded container or a peer with the wrong identity appears on the private network
- **THEN** verification blocks admission for the affected run and keeps other registrations intact

#### Scenario: Service requests resources

- **WHEN** a task service requests a host resource outside its approved role or allocation
- **THEN** the host denies the request without changing leases or revealing another role's private data

### Requirement: Verify readiness from each consumer

The operator SHALL observe container state, service health, role authorization and logical admission separately. Required endpoints and protected operations SHALL be verified from their intended consumers before dependent work opens. Starting a container or passing a health check MUST NOT authorize a wave. Loss of a required service SHALL block dependent operations without inventing a new deadline.

#### Scenario: Running service with unusable credentials

- **WHEN** a task service reports healthy but rejects the facade's bound identity
- **THEN** the failing role is visible in status and publication remains closed
- **AND** unrelated permitted operations remain available

#### Scenario: Resource provider health and capacity are distinct

- **WHEN** a required task role verifies its host attachment but all eligible capacity is occupied
- **THEN** status distinguishes an authorized, reachable provider from a busy pool without claiming an execution grant
- **AND** a role with no host resource requirements needs no resource attachment

#### Scenario: Failure after partial startup

- **WHEN** one role starts and a later dependency fails
- **THEN** inspection identifies the existing containers, confirmed effects and remaining work
- **AND** retry verifies and reuses matching roles without duplicating the registration or opening admission

### Requirement: Replace a role without changing the run

The operator SHALL be able to replace a failed role independently using the recorded image, host-backed state and original bindings. It SHALL revoke the previous attachment and reject stale or conflicting owners. Replacement SHALL preserve accepted requests, charges, holds, deadlines and unaffected roles. Unverifiable ownership or state MUST block resumption.

#### Scenario: Task service lost after accepting work

- **WHEN** the operator replaces the failed task container while the agent container survives
- **THEN** the task role advances to a new generation, the old generation loses authority and workers retain their homes and sessions
- **AND** prior work is reconciled with its original identity and verified consumers reconnect before further dependent requests

#### Scenario: Agent container lost during a hold

- **WHEN** the operator replaces the agent container with a healthy task container still attached
- **THEN** the same organization, account bindings, task state and original hold survive without replaying kickoff
- **AND** previous facade credentials cannot authorize new task operations

#### Scenario: Replace a role with an outstanding lease

- **WHEN** a task role is replaced while its original host job still has an unresolved cleanup obligation
- **THEN** the previous attachment loses access and the new one can reconcile only the authorized job under its original identity
- **AND** replacement cannot release the lease, duplicate the job or disturb another registration

#### Scenario: Replacement cannot prove continuity

- **WHEN** the saved service store is missing, the authorized image differs or another live owner still claims the same generation
- **THEN** the role remains unavailable and the operator can inspect the discrepancy without a fresh store replacing the original

### Requirement: Drain and retire only the selected run

At cutoff the run SHALL close new work, stop workers under the configured supervision policy and preserve the facade and task services through bounded drain and result collection. Normal retirement SHALL distinguish unresolved work, revocation of grants, removal of individual roles, network cleanup and host resource release. Uncertain cleanup MUST NOT be reported as complete.

#### Scenario: Close one of two concurrent runs

- **WHEN** run A reaches cutoff with an accepted operation outstanding while run B uses the same support installation
- **THEN** A rejects new work, reconciles its accepted operation under the original limits and retains its evidence
- **AND** only the external operator removes A's containers and detaches its network while B, shared support and the host resource service continue operating
- **AND** the operator verifies the disposition of A's host allocations independently of container removal

#### Scenario: Interrupted retirement

- **WHEN** retirement resumes after one role was removed or an external effect lost confirmation
- **THEN** the operator sees each completed and pending step and can retry without duplicating effects, erasing evidence or releasing resources with uncertain ownership
