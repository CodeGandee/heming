# task-plugin-binding Specification

## Purpose

Allow fleets to select a task between runs while preserving a portable fleet definition and activating only the services and permissions required for that run.

## Requirements

### Requirement: Separate task rules from organizational assignments

One fleet run SHALL contain one organization with all participating teams and one selected task. The task defines its rules, service needs and outcomes. The organization assigns work, communication rights and operation grants to members. Competitive and cooperative arrangements SHALL work within the same deployment model.

#### Scenario: Competing teams

- **WHEN** two teams compete in one task with a shared results board
- **THEN** both belong to the same organization and registration, with distinct membership and permissions to request actions for their own team

#### Scenario: Shared objective

- **WHEN** two teams collaborate on a single report and one reviewer is authorized to publish
- **THEN** both teams can use their shared channel while only the designated reviewer can request publication

### Requirement: Freeze portable task declarations

A task extension SHALL declare its logical task inputs, optional service roles, operation contracts and required client capabilities. Offline validation, freezing and binding SHALL work without live providers, container access, model requests or credential resolution. Frozen inputs MUST NOT contain deployment secrets, private workloads or privileged host instructions.

#### Scenario: Freeze before choosing a target

- **WHEN** an author freezes a task that needs a report service
- **THEN** the snapshot preserves the task selection, public inputs, guidance and revision evidence without requiring a service instance or a local image

#### Scenario: Invalid declaration

- **WHEN** a task references an unknown capability, duplicates an operation name, supplies inconsistent access modes or asks for an unsupported service binding
- **THEN** validation fails with the offending field before provisioning and leaves the previous valid binding intact

### Requirement: Declare resource needs independently of host allocation

A task SHALL express resource requirements by kind, quantity, purpose and consuming role. Physical placement and permitted limits SHALL come from the protected operator plan. Offline binding MUST NOT acquire leases or embed host credentials, device selections or active grants. A task declaration alone SHALL confer no resource authority.

#### Scenario: Reuse a task on two hosts

- **WHEN** the same frozen report task requests one execution slot on two independently managed hosts
- **THEN** both bindings preserve the same logical need while each host resolves its own pool and limits
- **AND** neither preview consumes a slot or requires the host service to be reachable

#### Scenario: Ineligible role

- **WHEN** the selected host policy excludes a required task role from the requested resource kind
- **THEN** staging identifies the unsatisfied requirement before activation without widening the role's grants

### Requirement: Resolve grants from final membership

Binding SHALL resolve task operations against the expanded roster, team and role assignments, selected providers, merged service settings and effective run policy. Every service consumer view and derived task binding SHALL be validated at binding and again before deployment. The protected operator policy SHALL limit effective grants. A plugin or worker edit MUST NOT widen them.

#### Scenario: Repeated team template

- **WHEN** two copies of a team template each expand to a writer and a reviewer with publication limited to reviewers
- **THEN** the resulting grants identify the actual two reviewers and their respective team targets
- **AND** neither the class name nor the group membership alone authorizes access to the other team's target

#### Scenario: Inconsistent provider or task handoff

- **WHEN** a nested extra service disagrees with its selected provider, or a saved task binding adds an unapproved submitter
- **THEN** verification withholds deployment and identifies the failing selection without creating accounts or exposing secrets

### Requirement: Activate extensions only within their declared scope

A managed run SHALL activate contributions only from approved core, task, provider, facility and resource selections. This SHALL apply consistently to commands, manager routes, discovery, skill fragments and lifecycle hooks. Installation alone MUST NOT confer run privileges. A missing or incompatible required extension SHALL prevent activation of the affected plan.

#### Scenario: Two installed tasks on one host

- **WHEN** a host with both reporting and unrelated task extensions prepares a reporting run
- **THEN** only the approved contributions appear in its worker tools and guidance, accept requests or run lifecycle hooks
- **AND** calling an inactive route directly cannot invoke its handler

#### Scenario: Client cannot use selected service

- **WHEN** the selected agent image lacks a required client capability or the declared service protocol version is incompatible
- **THEN** readiness fails with the missing capability or version and no substitute task is selected

### Requirement: Keep task selection fixed for the run

The operator SHALL be able to reuse a compatible agent image with a different task or task service release in a new run. Active and recovering runs SHALL retain their own verified selection and service revisions regardless of edits to reusable definitions or changes to defaults.

#### Scenario: New release between runs

- **WHEN** run B selects a different service image while run A is live
- **THEN** both runs use the same compatible agent image and independent task state
- **AND** replacing a container in A restores A's original selection or holds A if its pin is unavailable

### Requirement: Keep the general task independent of optional extensions

The built-in general task SHALL support a CPU-only fleet with zero external plugins and no task service. Adding the optional reporting example SHALL leave the original research debate usable without that extension.

#### Scenario: Original debate on an unextended installation

- **WHEN** the operator validates, freezes, binds and stages the original research debate without installing task or resource extensions
- **THEN** its two teams, communication policy, guidance and zero required handoffs are preserved
- **AND** no task container, task credential, accelerator or external plugin is required
