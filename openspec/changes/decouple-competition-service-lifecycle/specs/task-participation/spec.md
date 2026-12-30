# Spec Delta

## Purpose

Let humans and organizations participate in an independently operated task service while keeping their identities, permissions, requests and results separate across restarts and departures.

## ADDED Requirements

### Requirement: Enroll participants independently of service deployment

A service SHALL start private with no participants required. The external operator SHALL explicitly enroll a human identity or a verified organization run under a distinct participation ID, scoped to one service instance, revision, grant set and validity period. An instance SHALL admit at most one organization unless its protected policy enables several. A participant MUST NOT confer privileges on another participant.

#### Scenario: Private instance

- **WHEN** the operator enrolls an organization on a service with the default sharing policy and then attempts to enroll a second organization
- **THEN** the second enrollment fails without altering the first
- **AND** a separately authorized human can still participate under the service's human access policy

#### Scenario: Two organizations with identical member names

- **WHEN** the operator enrolls two approved runs with identical team and member names on a service that permits sharing
- **THEN** the service distinguishes the two delegations, targets, accounting and private results even if they use identical local request keys
- **AND** each sees only its permitted private data and explicitly published shared results

#### Scenario: Lost enrollment acknowledgement

- **WHEN** an operator repeats the same enrollment after losing the reply
- **THEN** the original participation and spent allowance are recovered without issuing another identity
- **AND** conflicting reuse of the enrollment identity is rejected

### Requirement: Submit and retrieve results as a human

An enrolled human SHALL be able to submit a task-defined immutable input, inspect its progress and retrieve the permitted result through an authenticated participant interface with no fleet, worker session, model or run facade. The service SHALL enforce the selected operation, target, input, visibility and accounting rules and attribute the work to that human. A human grant MUST NOT authorize administrative or organization actions.

#### Scenario: First manual submission

- **GIVEN** an open service with a human grant and no organization or agent ever started
- **WHEN** the human submits a permitted immutable reference with a stable request key
- **THEN** the service returns a durable handle and the human can retrieve the task-defined outcome, including any disclosable measurements
- **AND** no fleet registration, synthetic worker or administrator credential is needed by the client

#### Scenario: Participant attempts to change authority

- **WHEN** a participant supplies an unapproved input source, claims another identity, requests private evaluation material or attempts to close the service
- **THEN** the service denies the request before execution or charge and exposes no privileged data

### Requirement: Enforce the applicable admission windows

The service SHALL decide each new acceptance against its current admission state, applicable operation rules, participant authorization and absolute deadlines. An organization request SHALL also require a live authorized run window. A service hold or cutoff SHALL stop all affected admissions. A run hold, loss of supervision or cutoff SHALL stop only that run's submissions. An earlier acceptance SHALL retain its original execution and settlement limits.

#### Scenario: Different deadlines

- **GIVEN** runs A and B and a human sharing a service
- **WHEN** A reaches its earlier cutoff
- **THEN** A cannot submit again and the eligible human and B can still submit
- **AND** the service cutoff later prevents all new submissions even if B still has authoring time

#### Scenario: Revocation races with admission

- **WHEN** an applicable hold, expiry or revocation takes effect during input verification
- **THEN** work without a committed acceptance is refused without a charge
- **AND** previously accepted work remains traceable to its original decision and deadlines

### Requirement: Reconcile submissions under the original identity

The service SHALL bind a stable request key to the service, participation, authenticated actor and immutable request. Repeating a matching submission or looking it up under current access rights SHALL recover one decision, handle, charge and result. Conflicting reuse MUST fail. Uncertain delivery MUST NOT authorize duplicate execution. Authentication changes MUST NOT reset participant history.

#### Scenario: Lost response and replaced service

- **WHEN** a submission was accepted, the response was lost and the participant retries with refreshed credentials after service replacement
- **THEN** the same handle is returned with no second job or charge even if a local file or mutable reference has since changed
- **AND** presenting a different content digest, operation or target under that key fails

#### Scenario: Result access after admission closes

- **WHEN** an authorized reader queries an accepted handle after the submission window closes
- **THEN** the service returns the permitted status or result without reopening intake
- **AND** knowing another participant's handle or request key gives no additional visibility

### Requirement: End one participation without ending the service

The operator SHALL be able to revoke one participation independently. Departure SHALL invalidate its credentials and prevent new work, preserve accepted jobs, charges and results under the service's retention policy, and allow authorized reconciliation. Disconnection or replacement alone MUST NOT grant new access, erase history or retire the service.

#### Scenario: Last participant leaves with work pending

- **WHEN** the operator revokes the final participation while its accepted job is outstanding
- **THEN** the old credential can neither submit nor read private results and the service continues to settle that job
- **AND** the operator can inspect the retained outcome and enroll a new eligible participant without recreating the service

#### Scenario: Temporary loss of a client

- **WHEN** a client reconnects under the original verified participation
- **THEN** it can reconcile its earlier requests within its current grants and cannot renew an expired window or regain a spent allowance
