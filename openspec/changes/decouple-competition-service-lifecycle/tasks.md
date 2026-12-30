# Tasks

## 1. Separate the service declaration from fleet binding

- [x] 1.1 Add the optional roster-independent declaration and validated service contracts in `src/heming/plugins/tasks.py`. Test deterministic revision derivation without a fleet, network, credentials, models or devices and rejection of cycles, reserved roles and inconsistent schemas.
- [x] 1.2 Add an external service reference to portable task selection and the bound consumer contract. Test freeze, bind and replay with two rosters, proving that roster changes affect grants and run revisions while the service revision stays fixed.
- [x] 1.3 Separate approved service extensions and resources from the consumer's inventory and grants. Test an unavailable extension, changed protocol, conflicting local ownership, unsupported plugin and forged operation target before any deployment effect.
- [x] 1.4 Document both hooks, revision inputs and an example declaration in `docs/architecture/plugin-spi.md`. Exercise the example offline and confirm that the unextended research debate and original report binding still validate.

## 2. Plan and provision service roles independently

- [x] 2.1 Add strict service definition, protected target and versioned plan models to the host manager with `task-service plan` and `stage` commands. Test a redacted dry run and reject missing pins, duplicate ownership, unsafe roots and invalid timing or sharing policy before effects.
- [x] 2.2 Extract shared role graph, mount, account and container checks from `role_plan.py` and `containers.py`. Extend `test_role_lifecycle.py` to accept only service roles in a service plan and still require exactly one agent in fleet plans.
- [x] 2.3 Add service-specific provider requests, grant projection and retirement using `providers/task_grants.py` and the support manager. Test service-only Git and database grants, wrong registration, independent revocation evidence, replay after partial provisioning and a service with no support dependencies.
- [x] 2.4 Give the service its own private bridge, role state, operator receipt and serialized lifecycle intents. Test dependency order, exact membership, denied mounts, lost create responses and retry without duplicate containers.
- [x] 2.5 Bind service roles to the host resource service independently of a fleet. Extend `test_resource_service.py` to verify a scoped CPU slot, busy versus denied status, replacement and retirement with no worker binding, plus the no-demand case.
- [x] 2.6 Add `task-service start` and `status` with role-local provider and resource probes. Verify health, authorization, capacity, intake and pending steps independently in host CLI tests. Document staging and zero-agent inspection in `docs/architecture/task-containers.md` and verify each documented option against CLI help.

## 3. Implement service control and participation

- [x] 3.1 Add separate versioned control and participant interfaces with protected Unix socket directories, authenticated peers, pinned service identity and bounded messages. Test credential separation, path substitution, stale generations, wrong service and absence of secrets in errors and logs.
- [x] 3.2 Implement `enroll`, `participants`, credential rotation and `revoke` with durable records. Test explicit human access, default single-organization policy, opt-in sharing, overlapping names, replay, conflicting enrollment and last-participant departure.
- [x] 3.3 Implement `open`, `hold`, `resume` and `close` under the configured service clock. Use controlled time to test first open, duplicate actions, cutoff during outage, a held restart, expired supervision and rejection of reopening or deadline reset.
- [x] 3.4 Add service-side verification of immutable inputs, current rights and deadlines at durable acceptance. Test races with revocation and cutoff, disallowed sources, scoped keys, conflicting content and recovery after an interrupted dispatch without duplicate jobs or accounting.
- [x] 3.5 Expose participant request, status and result operations in the installed host CLI using only a participant credential. Test lookup by key and handle, result visibility after close, denial after revocation and rejection of administrative actions.
- [x] 3.6 Implement service `replace`, `drain`, evidence export and `retire`. Test replacement with a pending request, missing or foreign storage, stale credentials, incomplete cleanup and idempotent retirement without an agent or run closeout file.
- [x] 3.7 Document service state transitions, participant access, result retention and recovery in the operator guide. Verify its command examples against CLI parsing and include the expected pending states for lost acknowledgements.

## 4. Prove a human-only workflow with the CPU report plugin

- [x] 4.1 Add independent declaration and participant support to `plugins/heming-task-report` while preserving its run-owned protocol. Extend `tests/integration/test_report_task.py` to publish an immutable digest manually, retrieve it after replacement and confirm exactly one board entry after retry.
- [x] 4.2 Supply report service, protected target and human grant examples plus a participant walkthrough under `examples/report-debate/`. Validate all example files and run the documented commands against the plugin with no fleet or model configuration.
- [x] 4.3 Extend the installed-wheel Docker harness to stage, start, enroll, open, submit, inspect, close, drain and retire using the report image alone. Assert no agent image, worker environment, launch record, model call or hidden fleet registration is required, and verify retained results after cleanup.

## 5. Connect organizations without transferring service control

- [x] 5.1 Resolve and seal an enrolled fleet plan in the host target and runtime planner. Verify the active service, approved revision, schema, clients and roster before activation. Test pending enrollment, pin drift, missing service and refusal to create a substitute.
- [x] 5.2 Project only the participant connection and scoped client into the trusted facade. Test access from the intended consumer and denied reads and direct mutations under real shared and per-agent worker accounts, with no shared run bridge.
- [x] 5.3 Adapt `src/heming/mgr/operations.py` and the task client to preserve authenticated attribution and reconcile by service, participation and actor. Test foreign targets, overlapping actor names, unavailable endpoints, lost replies and stale client replacement.
- [x] 5.4 Bind per-enrollment authority to the existing supervised wave and control epoch. Test delayed kickoff, incomplete dispatch, hold and resume, lost supervision, expiry and both cutoff orders while an independent human and another run remain eligible.
- [x] 5.5 Separate run-owned drain from participation detachment in `role_lifecycle.py` and `support_checks.py`. Test retirement with a pending service job, an unavailable service and lost revocation receipts. Verify worker cutoff proceeds, unresolved evidence stays pending and service-owned inputs survive removal of run data.
- [x] 5.6 Document and exercise two report runs attaching to one instance in `examples/report-debate/`. Confirm replacement or departure of A leaves B and a human able to publish and preserves all authorized shared results without a second service launch.

## 6. Preserve physical allocation ownership across registrations

- [x] 6.1 Add a service-owner registration to the optional GPU plugin's native contracts and authority. Extend simulated host tests to register a service with ordered UUIDs, pinned exchange and profiles, no worker identity and no device mount, then run and reconcile one reserved job.
- [x] 6.2 Persist explicit operator delegation of a worker allocation subset to an enrolled run. Test ownership generation, purpose, expiry, permitted UUIDs, role limits and denial of unauthorized device projection before container creation.
- [x] 6.3 Resolve verified consumers to one owner scheduler in the provider, preserving the original claimant on every lease, queue operation, deadline and retry. Race a delegated worker and a reserved job on an overlapping simulated unit and verify priority, exclusivity, visibility and retry isolation across two runs.
- [x] 6.4 Separate delegate withdrawal and retirement from native allocation release. Test queued and active withdrawal, owner restart, obsolete mappings, unresolved physical cleanup and independent service progress after the delegate is gone.
- [x] 6.5 Update `docs/architecture/host-resources.md` with operator grants, limitations of mapped devices, shutdown order and observed cleanup states. Exercise the documented sequence with the simulated provider and verify that the default environment needs no optional plugin.

## 7. Verify the integrated release

- [x] 7.1 Run locked Pixi `lint`, `typecheck` and `test` in default and GPU environments, `test-gpu-plugin` in the GPU environment, and focused Ruff and mypy checks on changed optional packages. Record results including the original general and run-owned paths.
- [x] 7.2 Exercise the released CPU images on a disposable Linux Docker host. Start a service before any fleet, submit as a human, attach two runs, interrupt one request, replace the service, retire both runs, submit again as the human and retire the service. Verify original deadlines, one result per accepted request, denied stale clients and independent cleanup.
- [x] 7.3 Verify the optional mapped-device path on an authorized disposable allocation before claiming physical support. Record UUIDs, overlapping queue behavior, consumer teardown, confirmed physical return and separate owner release. Distinguish hardware observations from simulation.
- [x] 7.4 Check the documented contract against the exercised release. Update `docs/extensions/kernel-optimization.md` with the downstream adoption checklist, identify the service-owned competition data and human submission requirements, and verify that no domain evaluator or RSI checkout is required by Heming's release or tests.
