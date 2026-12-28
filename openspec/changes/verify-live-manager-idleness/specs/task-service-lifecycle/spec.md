## ADDED Requirements

### Requirement: Confirm manager idleness from live administrative status

The operator SHALL verify manager idleness from an authenticated live administrative response for the intended run and storage backend. Live responses MAY omit the optional stale marker. Explicit staleness, inconsistent lifecycle states, incomplete evidence, unavailable storage or outstanding work MUST block closeout and drain confirmation. Drain completion additionally requires the draining state. The operator SHALL confirm a logical stop only for the selected run.

#### Scenario: Current manager omits the stale marker

- **WHEN** the active manager confirms its ready storage, matching lifecycle, empty lease inventory, idle slots, empty queue and no unresolved operations after cutoff
- **THEN** retirement may proceed without a stale marker
- **AND** a drain wait can complete once the same checks hold in the draining state

#### Scenario: Idle status cannot be verified

- **WHEN** the administrative response is stale, belongs to a different run or backend, lacks required state, or indicates outstanding work
- **THEN** the operator withholds the idle confirmation and leaves logical stop unconfirmed

#### Scenario: Stop response is inconsistent

- **WHEN** the live stop response belongs to another run or its lifecycle fields fail to confirm the stopped state
- **THEN** the operator withholds the logical stop receipt
