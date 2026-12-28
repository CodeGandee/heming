## ADDED Requirements

### Requirement: Verify the exact Linux capabilities of each role

The operator SHALL verify that every managed role drops all capabilities and that the added capabilities match its exact allowed set. The agent requires CHOWN, DAC_OVERRIDE, KILL, SETGID and SETUID. Task services require an empty set. The operator SHALL recognize one optional uppercase `CAP_` prefix on each added capability in the engine's inspection response.

#### Scenario: Docker reports Linux names after creation

- **WHEN** Docker reports the five allowed agent capabilities in any order, each with or without a single `CAP_` prefix, and the remaining container properties match
- **THEN** the operator accepts the same agent during creation and subsequent inspection

#### Scenario: A role has unexpected privileges

- **WHEN** inspection reports a missing, extra or malformed added capability, any capability for a task service or a missing drop-all policy
- **THEN** the operator rejects the role before granting admission
