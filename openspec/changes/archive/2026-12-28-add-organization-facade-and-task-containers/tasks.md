# Tasks

Use the [design](design.md) for the implementation choices and the five linked specifications for acceptance. Each group includes the evidence needed to review that part of the change.

## 1. Bind the selected task to the final organization

- [x] 1.1 Add the optional typed runtime declaration to `src/heming/plugins/tasks.py` and its public exports. Extend `tests/unit/test_plugins.py` to verify empty runtime declarations for existing tasks and reject malformed operations, service dependencies and conflicting names.
- [x] 1.2 Build the task binding context after member expansion and policy resolution in `fleet/binding.py`. Verify repeated teams, a shared objective, two instances of the same class with different rights and a fleet with zero handoffs in `test_fleet_authoring.py`.
- [x] 1.3 Validate nested extra service views through their selected providers in `service_bindings.py`. Test stale endpoint settings, missing providers, conflicting overrides and valid built-in selections without contacting services. Include logical role and quantity requirements in the portable task declaration and verify that no host placement or lease is frozen.
- [x] 1.4 Pin and recompute the declaration revision in binding verification and `fleet/deployment.py`. Verify that a modified grant, role or service binding fails validation and that a changed specialization cannot alter an existing run.
- [x] 1.5 Document the new contracts and the distinction between assignments and task rules in `docs/architecture/plugin-spi.md`. Run the documented offline example and the [plugin-free debate regression](../../../../tests/unit/test_example_research_debate_fleet.py) against [task plugin binding](specs/task-plugin-binding/spec.md).

## 2. Limit plugin contributions to the selected run

- [x] 2.1 Build the approved extension inventory from the task, providers, facilities, resources and release metadata. In registry tests install two synthetic tasks and verify the inactive contribution is never loaded for managed dispatch, even across two runs in one process.
- [x] 2.2 Apply selection to CLI mounting, route matching, lifecycle checks and worker facilities. Test discovery and direct invocation with inactive, missing, incompatible and duplicate contributions across the four managers.
- [x] 2.3 Restrict worker capability publication to the final member's verified grants. Exercise facility topics, generated commands, skill fragments and disabled service routes in the worker and manager suites.
- [x] 2.4 Document which code executes in trusted managers and how compatible clients are selected. Extend release inventory tests to verify the declared versions and that the core wheelhouse works without optional plugins.

## 3. Prepare worker identities and files

- [x] 3.1 Add the protected `worker_accounts` selection to the host target and staging preview. Verify the shared default, visible isolation limits, complete per-agent mapping and rejection of duplicate, reserved or missing identities in host manager tests.
- [x] 3.2 Pass the account selection to `run prepare-python` and bind its digest to staging. Extend Python project validation to cover private writable prefixes and trusted read-only dependencies. Test unsafe hard links, writable shared code, target drift and unchanged shared-mode reuse.
- [x] 3.3 Prepare account files and member-specific host paths, mounts, credentials, control files and socket permissions. Verify actual ownership, ancestor permissions, permitted group reads and denied peer writes with Linux filesystem tests.
- [x] 3.4 Update `dockers/heming-agent-base` inventory checks and document both account layouts. Verify that a read-only image accepts the planned account files, preserves built-in identities and rejects an incompatible account inventory.

## 4. Launch and recover isolated workers

- [x] 4.1 Update `heming_run_mgr/control.py`, `init.py` and `access.py` to resolve the protected member at the launch gate. Test effective UID, groups, home, working directory and child identity, including attempts to supply identity overrides.
- [x] 4.2 Adapt host preparation, worker grants, startup and recovery to isolate native project and registry state when selected. Verify two simultaneous accounts through public Houmao CLI observations, including self-discovery, chat access and reattachment to the recorded home.
- [x] 4.3 Extend worker census and cutoff to all bound UIDs and descendants. Test one-member recovery and whole-cohort termination with a detached worker child and a surviving trusted service.
- [x] 4.4 Verify membership and access again on replacement. Add negative tests for changed permissions, foreign groups and missing stores. Document the hold and repair procedure and exercise the two-account checks from [agent account isolation](specs/agent-account-isolation/spec.md).

## 5. Authorize and reconcile organizational operations

- [x] 5.1 Authenticate managed calls on `agent.sock` against active member tokens and, in per-agent mode, the actual peer UID. Extend `tests/unit/test_mgr_core.py` with missing tokens, wrong UID, retired identities, cross-team claims and private socket denials.
- [x] 5.2 Implement deterministic policy decisions using operation schemas, effective grants, target ownership and current run controls. Run table-driven tests with model access unavailable, conflicting prompts, forged approvals, holds and revoked membership. Assert zero model calls and zero effects on refusal.
- [x] 5.3 Add the durable request journal to manager storage. Test simultaneous duplicate keys, conflicting reuse, interrupted persistence, token redaction and restart recovery against the supported SQLite and PostgreSQL stores.
- [x] 5.4 Dispatch mediated effects only after recording intent. Pass limited clients and sanitized inputs to handlers. Simulate a lost response, a task rejection and a queued request reaching cutoff. Verify one effect at most, accurate status and no forwarded worker-selected host commands.
- [x] 5.5 Expose worker operation list, request and status through the run CLI and versioned worker routes. Use real socket tests to compare authorized, unavailable and administrator-only operations and verify that a different member cannot retrieve another caller's receipt.
- [x] 5.6 Update the architecture and agent harness guides with direct, mediated and voluntary examples. Verify that changing a reminder leaves the actual capability list and service grants unchanged as required by [organization operations](specs/organization-operations/spec.md).

## 6. Plan and attach task containers

- [x] 6.1 Introduce the `v2` registration, immutable role plans and version checks in host staging, runtime planning and container readers. Verify zero, one and two task roles, including invalid dependency graphs, image selection and old-plan refusal before live effects.
- [x] 6.2 Extend `heming-support-mgr` and the host handoff to issue only approved provider access to each consumer. Verify that a task receives its own grants, workers cannot access private grants and revoking one registration preserves another.
- [x] 6.3 Generate and inspect hardened role-specific container arguments. Test exact image, labels, mounts, state ownership and resource bounds, including denial of host administration, unapproved arguments and private directory overlap.
- [x] 6.4 Extend `support_peers.py` to verify exact network membership throughout partial creation and replacement. Test an unexpected attachment, wrong alias, remote-only providers and a support installation shared by two registrations.
- [x] 6.5 Bind protected task service clients to the approved registration, role and generation. Test rejection of stale credentials, foreign targets and participant requests for privileged effects.
- [x] 6.6 Implement operator role selection, generation checks, persisted lifecycle intents and per-role inspection in `containers.py`. Document the command forms and verify the single-role shortcut, explicit destructive targets and retry after an interrupted create.

## 7. Operate the persistent host resource service

- [x] 7.1 Add the generic host resource contract and `heming-host-mgr resource serve` with a private state directory, operator administration and independent shutdown. Start it with zero plugins, register two consumers and verify that removing one run leaves the other and the host service running.
- [x] 7.2 Implement a durable countable slot pool with explicit limits, reservations and atomic admission. Race two registrations for one slot and verify one grant, a busy or waiting result for the other request and no partial or foreign grant.
- [x] 7.3 Bind resource needs by purpose, role and quantity at staging and issue separate scoped host attachments to authorized consumers. Verify that dry runs acquire nothing and that wrong UIDs, stale generations, foreign registrations and direct worker calls are denied.
- [x] 7.4 Connect the run facade and trusted task roles to the scoped client. Test that local authorization cannot create a host grant, a hold prevents delivery of a delayed lease and a provider outage blocks dependent operations without fallback.
- [x] 7.5 Persist request keys, outcomes, job identities, deadlines and cleanup evidence across service restarts. Test a lost reply, conflicting retry, vanished caller and unverified return. Confirm only verified capacity becomes available and unrelated pools continue serving.
- [x] 7.6 Adapt the GPU plugin's existing host authority, forwarding client, scheduler and watchdog to the shared contract. Extend the simulated host tests to verify exclusive ownership across entry points, ordered eligibility, reserved roles, recovery and cleanup with no second allocator.
- [x] 7.7 Document the host service, pool administration, client permissions and safe upgrade procedure. Exercise the documented CPU-only commands and compare status for an operator and two scoped consumers against [host resource service](specs/host-resource-service/spec.md).

## 8. Recover and retire one registration

- [x] 8.1 Implement ordered startup and separate health, consumer readiness and admission observations. Test a healthy but unauthorized service, an authorized but busy host pool, invalid direct grants, incomplete dependencies and a successful start with admission still closed.
- [x] 8.2 Revoke and replace one task role without restarting workers. Simulate an accepted operation with a lost reply and verify that the replacement uses its original store and reconciles one outcome under the same deadline.
- [x] 8.3 Replace the agent role during a hold, rotate its grants and verify account and service attachments. Test that the previous generation loses authority, unrelated roles stay live and a missing image or store leaves work held.
- [x] 8.4 Implement bounded drain and resumable retirement with separate checks for receipts, grants, containers, network and host resource release. Test repeated cleanup, unresolved settlement and a second live registration using the same providers.
- [x] 8.5 Document startup, recovery, retirement, deployment upgrade and rollback. Walk the commands against staged receipts and verify the operator can locate each pending step without reconstructing private inputs. Check [task service lifecycle](specs/task-service-lifecycle/spec.md) coverage.

## 9. Demonstrate switching tasks on CPU

- [x] 9.1 Add the opt-in report task plugin, contract and independently built service image. Test participant reads, authenticated publication, durable request lookup, conflicting content and restart recovery without any model or accelerator dependency.
- [x] 9.2 Add cooperative and competitive variants of the research debate example. Validate, freeze and bind each variant. Verify that the synthesizer and skeptic have the intended different grants and competing teams cannot publish for each other.
- [x] 9.3 Document the example build and launch procedure, including the operator's protected inputs. Verify the example installation uses approved wheels and the original general example still works with zero optional plugins.
- [x] 9.4 Run the Linux Docker scenario with one compatible agent image for both tasks. Verify actual direct reads, denied direct publication, authorized facade publication, one durable result after replacement and independent retirement of two runs. Retain redacted evidence for both account modes.
- [x] 9.5 Run two disposable registrations against one host execution slot. Exercise a task service and a facade as independent clients. Interrupt the first owner and verify withheld capacity until cleanup, a single handoff, private status views and continued service after retirement.

## 10. Verify the combined release

- [x] 10.1 Run `pixi run --locked lint`, `pixi run --locked typecheck` and `pixi run --locked test` in the default environment and repeat with `-e gpu`. Run `pixi run --locked -e gpu test-gpu-plugin` and verify optional features remain inactive unless selected.
- [x] 10.2 Build and inspect the matched wheel and image inventories for `linux-64` and `linux-aarch64`. Verify both the core-only and reporting configurations, record platform-specific checks and confirm no deployment depends on a source checkout.
- [x] 10.3 Rehearse a fresh-plan upgrade and rollback on disposable registrations. Verify old receipts remain on their original releases and an attempted downgrade cannot discard account isolation, pending operations or retained evidence.
