# Spec Delta

## MODIFIED Requirements

### Requirement: Resolve grants from final membership

Fleet binding SHALL resolve organization operations against the expanded roster, team and role assignments, selected providers, merged service settings and effective run policy. Every service consumer view and derived task binding SHALL be validated at binding and again before deployment. The protected operator policy SHALL limit effective grants. A plugin or worker edit MUST NOT widen them.

#### Scenario: Repeated team template

- **WHEN** two copies of a team template each expand to a writer and a reviewer with publication limited to reviewers
- **THEN** the resulting grants identify the actual two reviewers and their respective team targets
- **AND** neither the class name nor the group membership alone authorizes access to the other team's target

#### Scenario: Inconsistent provider or task handoff

- **WHEN** a nested extra service disagrees with its selected provider, or a saved task binding adds an unapproved submitter
- **THEN** verification withholds deployment and identifies the failing selection without creating accounts or exposing secrets

#### Scenario: Enroll an expanded roster

- **WHEN** the operator binds an organization to an independent service
- **THEN** each delegated operation identifies the authorized members and targets under that organization's enrollment
- **AND** no run can widen the service's allowed operations or change its rules by editing the roster, local task declaration or guidance

## ADDED Requirements

### Requirement: Declare an independent service without a roster

A selected task extension SHALL be able to declare an independent service from validated task inputs and policy without a fleet, members or live dependencies. Its portable contract SHALL identify service roles, dependencies, operation schemas, protocols, provider and resource needs, and required client capabilities separately from participant grants. Only operator-approved extensions and deployment inputs SHALL confer runtime authority.

#### Scenario: Plan before an organization exists

- **WHEN** an author validates the same service definition twice offline
- **THEN** both declarations have the same service revision and describe the same task rules and role graph without choosing physical resources, contacting providers or issuing credentials
- **AND** enrolling an organization later leaves that revision unchanged

#### Scenario: Unsupported declaration

- **WHEN** a plugin lacks independent service support or the declaration requires a worker to own a service dependency
- **THEN** independent planning fails before effects and its valid run-owned deployment path remains available

### Requirement: Pin the service selected for a run

A fleet SHALL be able to request a compatible independent service in its portable task selection. The protected plan SHALL resolve exactly one approved instance, revision, protocol and permitted consumer contract before activation. A run MUST NOT both deploy and enroll against the same service roles. Recovery SHALL preserve the selected identity and reject silent fallback or redirection.

#### Scenario: Reuse a portable task

- **WHEN** the operator stages two runs from the same frozen task for equivalent but separately registered services
- **THEN** each plan records its own binding and neither updates the portable definition with credentials, live endpoints or placement
- **AND** each run can recover only against its recorded service instance and revision

#### Scenario: Incompatible or forged selection

- **WHEN** the target names an unavailable service, incompatible operation schema, unapproved release, different service revision or missing client capability
- **THEN** activation fails before work opens and no local replacement service is created

#### Scenario: Existing run and general task

- **WHEN** a run uses its original run-owned service declaration or the general task with no service
- **THEN** validation, staging and recovery follow the recorded deployment without an independent service registration or participant client
