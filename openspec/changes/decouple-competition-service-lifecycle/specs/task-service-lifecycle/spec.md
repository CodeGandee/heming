# Spec Delta

## MODIFIED Requirements

### Requirement: Deploy one organization and its selected services

The external operator SHALL control exactly one agent container and zero or more run-owned task containers per managed fleet run. All teams SHALL share the agent container and facade. The operator SHALL pin the image, role, allowed endpoints, health checks, mounts, state, resource requirements and credential references for each container in a protected plan. A run MAY join an independent service. Shared support and the host resource service SHALL have independent lifetimes.

#### Scenario: Task with multiple services

- **WHEN** a run-owned task declares two services with a dependency between them
- **THEN** the plan identifies two task roles and one agent role under one registration
- **AND** startup respects their dependencies and the agent image contains no required copy of either service implementation

#### Scenario: No task service

- **WHEN** an operator starts a general run without task services on a host with existing provider endpoints
- **THEN** one agent container suffices and no dummy task or local provider container is created

#### Scenario: Unsupported plan

- **WHEN** an operator supplies a cyclic dependency, unpinned image, conflicting role, unauthorized mount or incompatible plan version
- **THEN** staging or creation rejects the plan before starting any container or changing provider state

#### Scenario: Enroll in a running service

- **WHEN** the operator attaches an organization to a compatible independent task service
- **THEN** the run plan records the approved enrollment and service identity without acquiring control of its containers, state, clock or grants
- **AND** no duplicate task roles or replacement service start under that run

### Requirement: Verify each role and its access

Each run SHALL have a private network restricted to its verified containers and selected local support peers. The host resource service SHALL verify registration, role, container identity and generation before granting resource access. State and credentials SHALL be scoped to their consumers. Workers and task services MUST NOT receive Docker or host administration access.

#### Scenario: Two runs on one host

- **GIVEN** two runs with identical role names using the same agent image and support installation
- **WHEN** the operator verifies connections and mounts under their actual service and worker accounts
- **THEN** each run reaches only its own task roles, explicitly authorized service interfaces and authorized provider resources
- **AND** no worker can read private task state, privileged grants or another run's private data

#### Scenario: Unexpected network member

- **WHEN** an unrecorded container or a peer with the wrong identity appears on the private network
- **THEN** verification blocks admission for the affected run and keeps other registrations intact

#### Scenario: Service requests resources

- **WHEN** a task service requests a host resource outside its approved role or allocation
- **THEN** the host denies the request without changing leases or revealing another role's private data

#### Scenario: Independent service with two enrolled runs

- **WHEN** both runs verify their service connections
- **THEN** each reaches only approved participant interfaces without joining the other run's network or exposing a service administration endpoint
- **AND** a service endpoint whose identity or revision differs from the protected binding blocks dependent operations

### Requirement: Drain and retire only the selected run

At cutoff the run SHALL close its own intake, stop workers under the configured supervision policy and preserve the facade and run-owned task services through bounded drain and result collection. Run retirement SHALL detach independent services without closing them and distinguish unresolved work, revocation of grants, removal of individual roles, network cleanup and host resource release. Uncertain cleanup MUST NOT be reported as complete.

#### Scenario: Close one of two concurrent runs

- **WHEN** run A reaches cutoff with an accepted operation outstanding while run B uses the same support installation
- **THEN** A rejects new work, reconciles its accepted operation under the original limits and retains its evidence
- **AND** only the external operator removes A's containers and detaches its network while B, shared support and the host resource service continue operating
- **AND** the operator verifies the disposition of A's host allocations independently of container removal

#### Scenario: Interrupted retirement

- **WHEN** retirement resumes after one role was removed or an external effect lost confirmation
- **THEN** the operator sees each completed and pending step and can retry without duplicating effects, erasing evidence or releasing resources with uncertain ownership

#### Scenario: Run retirement while the service has accepted work

- **WHEN** a participating run reaches cutoff or needs retirement
- **THEN** its access closes under its original limits and the run records the disposition or acknowledged service ownership of outstanding requests
- **AND** no run cleanup step drains the whole service, revokes service grants, releases service capacity or removes service data
- **AND** an unconfirmed detachment or unresolved transfer of responsibility remains visible for retry

## ADDED Requirements

### Requirement: Deploy an independent service with no organization

The external operator SHALL be able to plan, start and inspect an independent task service with one or more service roles, a unique registration and protected configuration. It SHALL own its state, credentials, selected providers, resource bindings and role network independently of any fleet. It MUST NOT require an agent role, worker accounts, worker environments, model credentials, launch receipts or a run controller.

#### Scenario: Cold start with no participants

- **WHEN** an operator starts a valid service with no enrolled organization or human
- **THEN** its dependencies start in order and its own checks report health, provider authorization, resource availability and admission separately
- **AND** admission starts closed and neither a worker nor an organization is created

#### Scenario: Failed service preparation

- **WHEN** a service plan includes an agent role, a cyclic graph, an unpinned dependency, a conflicting owner or a foreign private state directory
- **THEN** the plan fails before changing provider state or launching a container

#### Scenario: Partial deployment

- **WHEN** an interruption follows creation of a required role or acquisition of a provider grant
- **THEN** status identifies confirmed and unresolved effects and a retry reconciles the original identities without duplicate roles, grants or admission

### Requirement: Operate the service clock independently

Only an authorized service control action or its recorded policy SHALL change service admission. The service SHALL distinguish readiness, open, held, closed and draining states, enforce its own absolute cutoff without an operator connection and refuse to reopen a closed instance. Participant startup, kickoff, suspension, departure and the number of participants MUST NOT change the service clock or global admission.

#### Scenario: Service precedes a wave

- **WHEN** the operator verifies and opens a service before any run is prepared
- **THEN** authorized manual work can begin and later enrollment and kickoff preserve the established service window
- **AND** starting or resuming a run cannot override a service hold

#### Scenario: Operator disconnects

- **WHEN** the service reaches its recorded cutoff without an operator or connected organization
- **THEN** it stops admitting new work, preserves accepted requests under their original limits and remains available for authorized result collection

### Requirement: Recover an independent service in place

Service restart or role replacement SHALL restore the pinned release, verified store, admission state, grants, prior decisions, deadlines and outstanding obligations independently of run recovery. Replacement SHALL revoke the superseded attachment and require fresh verification of affected consumers before further access. Unknown continuity MUST block new work.

#### Scenario: Replace the service while organizations remain alive

- **WHEN** a service role fails with an accepted job and is replaced
- **THEN** only that role advances generation and prior credentials for it lose authority
- **AND** the job and charge reconcile once, unaffected organizations retain their sessions and no new kickoff or deadline is issued

#### Scenario: Original store unavailable

- **WHEN** a replacement cannot verify its recorded state or exclusive ownership
- **THEN** recovery reports the failed proof, preserves outstanding obligations and refuses a fresh empty service under the same identity

### Requirement: Retire a service explicitly

The operator SHALL be able to close, drain, collect results and retire an independent service with no active agents. Retirement SHALL account separately for accepted work, participation revocation, retained evidence, provider grants, containers, network and resource cleanup. Incomplete work or uncertain cleanup MUST remain pending. A service MUST NOT retire an organization or shared infrastructure.

#### Scenario: Close with connected participants

- **WHEN** the service closes with live organization clients and an accepted human request
- **THEN** it rejects all new submissions, settles accepted work under the recorded limits and permits authorized collection
- **AND** dependent operations in the organizations close while unrelated operations and other services remain available

#### Scenario: Retry after incomplete retirement

- **WHEN** the operator retries after a cleanup timeout with no agents present
- **THEN** confirmed steps and retained results remain intact, pending steps reconcile under their original identities and completion requires verified settlement and cleanup
