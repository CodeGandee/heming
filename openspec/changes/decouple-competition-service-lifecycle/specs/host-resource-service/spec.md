# Spec Delta

## ADDED Requirements

### Requirement: Bind capacity directly to a service registration

The host SHALL accept an approved independent task role as a resource consumer without a fleet, worker or participant. Its registration, role, current attachment and purpose SHALL authorize only the approved limits. Leases, job ownership and cleanup SHALL remain attributable to the service across participant departure and role replacement. Enrollment alone MUST NOT grant host access.

#### Scenario: An independent service uses managed capacity

- **WHEN** a service with no enrolled organizations requests capacity for an authorized human submission
- **THEN** the host evaluates the service role's grant and original job identity without a worker binding
- **AND** the human obtains no host credential, execution profile control or direct device access through participation

#### Scenario: Service and run retire separately

- **WHEN** an organization retires while the service owns a queued or executing job
- **THEN** the host retains the job, its deadline, its original accounting and the service reservation
- **AND** a replacement service role may reconcile the original job while an old attachment cannot control it

#### Scenario: Service needs no resources

- **WHEN** the operator starts a service with no managed resource demand
- **THEN** no host resource connection, hardware plugin or synthetic reservation is required

### Requirement: Share an allocation only by explicit owner policy

The host SHALL support an operator-approved delegation of worker capacity from a service allocation to a specific participating run. The delegation SHALL identify the allocation and ownership generation, eligible consumer, purpose, units, limits and expiry. It MUST NOT transfer ownership, expose other claimants' private records, duplicate scheduling authority or allow use of reserved-only units.

#### Scenario: Worker and task compete for one permitted unit

- **GIVEN** a service and a delegated run with one overlapping eligible unit
- **WHEN** a worker claim and a service job arrive together
- **THEN** one scheduler enforces placement, role priorities, queue policy and deadlines, and issues at most one active lease for the unit
- **AND** a worker cannot bypass reserved capacity by changing the requested purpose or submitting a service job

#### Scenario: Unauthorized sharing

- **WHEN** another run presents the same pool ID, replays a previous generation or expands a delegated device list
- **THEN** the host denies the operation even if that run has a valid participation
- **AND** device placement outside the verified delegation cannot be activated

#### Scenario: Withdraw a delegation during use

- **WHEN** a delegation expires or its run departs with a queued claim or held lease
- **THEN** new grants stop, pending claims cannot become usable and existing obligations remain under host supervision until verified cleanup
- **AND** the host can retire the settled consumer independently while the service allocation remains valid
- **AND** outstanding delegated use or uncertain physical return blocks final allocation release
