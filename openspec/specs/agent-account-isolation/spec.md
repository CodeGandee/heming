# agent-account-isolation Specification

## Purpose

Let operators choose the Linux identities under which agents work in one run container and verify the isolation those identities actually provide.

## Requirements

### Requirement: Select the account model per deployment

The protected deployment plan SHALL select `shared` or `per-agent`, defaulting to `shared` for an unspecified selection. Preview and inspection SHALL report the effective mode and its isolation limits. A request for per-agent isolation MUST NOT fall back to shared execution.

#### Scenario: Existing fleet uses a shared worker account

- **WHEN** the operator stages a fleet without an account selection
- **THEN** all workers use `heming-worker`, service processes retain their separate identity and each logical worker retains distinct service credentials
- **AND** the plan explicitly reports that workers have no OS-enforced privacy from one another

#### Scenario: Requested isolation cannot be established

- **WHEN** a target lacks the account, filesystem or launch support required for `per-agent`
- **THEN** preparation reports the failed prerequisite and no worker starts under a substitute account

### Requirement: Bind Linux identities to individual instances

In `per-agent` mode the deployment SHALL bind every expanded agent instance to a distinct unprivileged UID, recorded groups, private home and work directory. It SHALL reject incomplete bindings, duplicate UIDs within the run and conflicts with privileged or reserved accounts. Only trusted deployment inputs SHALL select these identities.

#### Scenario: Two members share their class and team

- **WHEN** two instances of one class launch under the same team in one container
- **THEN** their sessions, tools and child processes run with their own recorded UIDs, groups and homes
- **AND** neither receives service privileges or can select the other's identity using worker input

#### Scenario: Ambiguous identity mapping

- **WHEN** two instances map to the same UID or an agent maps to the trusted service account
- **THEN** staging rejects the binding before provisioning worker access

### Requirement: Enforce private and shared access through Linux permissions

In `per-agent` mode the runtime SHALL protect each worker's private home, session state, checkout, scratch space, credentials, controls and private sockets from other workers. Shared resources SHALL have explicit readers and writers. In both modes, workers MUST NOT gain access to administrative sockets, privileged credentials or trusted writable state.

#### Scenario: Teammates collaborate without sharing private files

- **GIVEN** two teammates with separate accounts and a published read-only reference
- **WHEN** access is checked under each actual account
- **THEN** both can read the reference and edit their own checkout
- **AND** neither can change the reference, read the other's token, modify the other's files or control the other's session

#### Scenario: Workers and services share the container

- **WHEN** a worker in either mode uses its permitted worker socket and attempts to access the administration socket or service credentials
- **THEN** the worker interface is reachable and the protected resources are inaccessible under that account

### Requirement: Preserve isolation across executable dependencies

When per-agent isolation is selected, the deployment SHALL prevent workers from changing code, interpreters or startup inputs trusted by another isolated worker or service. Verification SHALL include effective write access through shared caches, linked files and mounted dependencies. A writable shared worker project remains available in shared mode.

#### Scenario: Shared mutable interpreter

- **WHEN** one isolated agent could modify a package executed by another through a writable shared prefix or an alias of a linked file
- **THEN** the deployment rejects that binding before launch and identifies the unsafe dependency without exposing private contents

#### Scenario: Private edits and shared immutable tools

- **WHEN** isolated workers use private writable projects and a shared read-only tool installation
- **THEN** an edit in one private project leaves the other worker's environment and the trusted installation unchanged

### Requirement: Verify identity through recovery and cutoff

At launch, resume and replacement the runtime SHALL verify the member's effective account, groups, ownership, mounts and private access against the original protected plan. Supervision SHALL cover every bound worker identity and its descendants, preserving the distinction between individual recovery and whole-run cutoff.

#### Scenario: Replace a container with changed access

- **WHEN** a replacement presents a remapped UID, an additional privileged group or a newly exposed private path
- **THEN** resumption is blocked until the original boundary is verified and no held work, deadline or budget resets

#### Scenario: Recover one worker then stop the cohort

- **WHEN** one member of a multi-account run is recovered and later the run reaches its authorized hard cutoff
- **THEN** the recovered member retains its original binding and recovery leaves other members running
- **AND** cutoff verifies exit for every worker account including detached worker descendants while trusted services remain available for drain
