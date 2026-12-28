# Spec Delta

## ADDED Requirements

### Requirement: Acquire one reserved GPU with its execution slot

The GPU backend SHALL atomically claim one eligible GPU and one reserved execution slot for each authorized reserved job session. The host SHALL enforce a clean, strict handoff and preserve the original lease across identical retries.

#### Scenario: Open and retry a task job

- **WHEN** a registered task opens an approved job on an idle reserved device and repeats the same request
- **THEN** both responses identify the same device, session and lease and exactly one reserved slot is held

#### Scenario: Compete for one reserved GPU

- **WHEN** a different eligible job requests the only reserved GPU during that session
- **THEN** the host reports contention without creating another grant
- **AND** the first job retains its lease until verified return
