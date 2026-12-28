# organization-operations Specification

## Purpose

Give every team a common, coded organization administrator for critical requests while keeping ordinary access and voluntary guidance explicit.

## Requirements

### Requirement: Decide requests in code

The trusted run manager SHALL administer the organization using deterministic code. An operation, authenticated member, target, policy revision and observed run state SHALL determine the permitted decision. Administrative decisions MUST NOT depend on model inference, prompts, conversation history or delegation to an administrator agent.

#### Scenario: No language model is reachable

- **WHEN** the facade evaluates equivalent requests against identical policy and state with and without model connectivity
- **THEN** it reaches the same authorization decision without invoking a model, launching an agent or waiting for a chat reply

#### Scenario: A message claims permission

- **WHEN** a worker supplies purported approval from an operator persona or the `admin-operator` messaging identity
- **THEN** the message grants no role, credential or exception to the coded policy

### Requirement: Authenticate the actual member

The facade SHALL derive a managed caller's run and member from the active authenticated binding. In `per-agent` mode it SHALL also require the local socket peer UID to match that binding. In `shared` mode the common UID alone MUST NOT establish membership. Missing, conflicting, stale or retired identities SHALL fail before any privileged effect.

#### Scenario: Valid credential presented by a different account

- **WHEN** a local request in per-agent mode presents a valid member token from another member's UID
- **THEN** the facade rejects it before invoking the operation and reveals no other member's data

#### Scenario: Two callers share one UID

- **WHEN** one worker omits its token or names another member, team or run outside its grants
- **THEN** the request fails even though the caller can connect to the worker socket

### Requirement: Distinguish access from guidance

The worker's capability view SHALL distinguish ordinary direct access, operations requested through the facade and unavailable actions. Instructions in prompts or context SHALL remain voluntary where the worker can act independently. Editing guidance MUST NOT change grants, reservations, task admission or the ability to invoke an operation.

#### Scenario: Discourage an allowed edit

- **WHEN** an operator asks an agent to wait for review before editing its writable checkout
- **THEN** guidance presents the instruction while the account retains write access and the system makes no claim of enforced review

#### Scenario: A prompt authorizes a restricted operation

- **WHEN** guidance tells a reader to publish an official result
- **THEN** discovery shows no publication grant and a manually constructed request is denied

### Requirement: Mediate critical operations without transferring privileges

A worker SHALL request a named critical operation and target through `agent.sock`. The facade SHALL check the active operation, request schema, membership, role, resource scope and current run controls. It SHALL deny unsupported requests by default. Only the trusted service SHALL hold the privileges to perform the protected effect. A worker MUST NOT receive a general administrative interface.

#### Scenario: Authorized publication

- **WHEN** a designated representative requests publication for its own team during an open window
- **THEN** the facade submits the validated request with the original member attribution under its limited service grant and returns a scoped result
- **AND** the worker receives no publishing credential or access to `admin.sock`

#### Scenario: Refusal cannot be bypassed

- **WHEN** a worker without a publication grant requests publication or tries the same write directly
- **THEN** both attempts fail and no artifact, charge or reservation is created
- **AND** a plan giving that worker direct write authority for the protected effect cannot pass readiness

#### Scenario: State changes after discovery

- **WHEN** a previously eligible request reaches execution after a hold, cutoff, revocation or loss of the required service binding
- **THEN** the facade withholds the new effect and returns the current restriction even if the earlier capability view allowed it

### Requirement: Respect independent authorities

The facade SHALL exercise only delegated organizational powers. The external operator controls container lifecycle, the host resource service grants shared capacity and task services determine official results. Ordinary provider calls SHALL use scoped grants. The facade MUST NOT translate an agent request into arbitrary commands, private administrative calls or new host privileges.

#### Scenario: Request exceeds delegated authority

- **WHEN** a worker asks to replace a container, change policy or release another member's allocation through the worker interface
- **THEN** the facade rejects the request without executing or forwarding it
- **AND** an authorized direct read of a public result remains available

#### Scenario: Task service declines an authorized request

- **WHEN** the facade permits a request but the task service rejects the candidate under its own rules
- **THEN** the agent sees the task rejection and receives no fabricated acceptance

#### Scenario: Organizational approval meets host contention

- **GIVEN** an agent has permission to request an execution slot through the facade
- **WHEN** the host resource service reports all eligible slots busy
- **THEN** the facade reports contention or a pending request and issues no usable grant
- **AND** a waiting request must still satisfy the organization's permissions and deadline before accepting a host grant

### Requirement: Recover requests without repeating effects

The facade SHALL durably record the caller, run, operation, target, policy revision, decision and outcome for critical requests without recording secrets. A mutating request SHALL have a stable request key. An identical retry SHALL recover the original effect. Conflicting reuse SHALL fail. Uncertain effects SHALL block conflicting work until reconciled.

#### Scenario: Reply lost after acceptance

- **WHEN** a task accepts a publication and its reply is lost before the facade restarts
- **THEN** recovery reconciles the original key and returns the same result to the authorized caller without publishing twice or consuming another allowance

#### Scenario: Key reused with changed content

- **WHEN** the same caller retries a request key with a different operation, target or payload
- **THEN** the facade reports a conflict and retains the original record unchanged

#### Scenario: Decision storage unavailable

- **WHEN** the facade cannot persist the authorization and intent for a new protected effect
- **THEN** the effect is withheld and the caller gets a bounded failure without credentials, private inputs or administrative paths
