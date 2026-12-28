# Spec Delta

## ADDED Requirements

### Requirement: Publish worker access to the managed facade

Managed staging SHALL publish each worker's approved run identity, token and worker-facing facade socket in its client configuration. The staged client and the live container SHALL agree on the same mounted endpoint. The operator SHALL reject a foreign identity, mismatched token or redirected socket before launch. Administrative credentials and host-only endpoints MUST remain private.

#### Scenario: Stage and retry a managed fleet

- **WHEN** an operator stages a valid prepared fleet and repeats the same operation
- **THEN** every worker receives the same scoped configuration on both attempts
- **AND** the worker socket matches the facade listener inside the agent container

#### Scenario: Detect a redirected client

- **WHEN** the worker configuration points to a different host or administrative endpoint
- **THEN** verification rejects the binding without launching a worker or opening admission

#### Scenario: Run a host-only campaign

- **WHEN** a local campaign generates files for clients on the operator host
- **THEN** those clients continue to use the selected host socket
