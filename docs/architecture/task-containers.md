# Deploy and recover one v2 registration

The operator owns the Docker lifecycle. A registration contains one agent container and the selected task roles. Every run has its own bridge, task state and receipt. The same support installation and host resource service may continue serving other registrations throughout.

## Select the release

Install matching core and manager wheels on the host and in the designated images. Keep the older managers available for existing registrations. Pull the images by digest before creating containers. The operator needs a Linux Docker host, a filesystem supporting POSIX ACLs and an installed `openssl` command for per-registration TLS. Keep the operator target and receipts private. Protect each task's participant endpoints separately from the authenticated TLS control endpoint.

Add these fields to the protected host target as required by the selected task.

| Setting | Meaning |
| --- | --- |
| `worker_image` | Immutable image ID or repository digest for the agent |
| `task_images.<image_key>` | `image` digest and matching `protocol` with optional `memory_mb`, `cpus` and `pids` |
| `worker_clients` | Approved capability names and exact versions for this agent image |
| `operation_grants` | Operation name mapped to member IDs and each member's list of authorized targets. Match the approved grants to the expanded roster. |
| `task_provider_grants` | Role mapped to provider service names and protected grant file paths |
| `host_resources` | Explicit pool limits by role, purpose and kind for managed capacity |

The built-in general task needs only the agent role. Use a distinct, existing provider credential for each requested task grant. Each private JSON file holds `registration`, `role`, `service` and `token` for that one consumer. The support manager checks and exports the selected credential within the registration, independently of worker grants. The host publishes it only to the selected service's read-only `/etc/heming/tasks/provider-<service>.json`. The external provider owner remains responsible for invalidating externally issued tokens at the provider.

The operator pins support plugins in the protected registration. Each support executor loads only its selected provider kinds. Use `heming-support-mgr --registration ID --help` to see the approved support commands for one registration. Unscoped invocations expose only built-ins. A missing or incompatible selected release blocks dispatch before provider actions.

The task image starts its reviewed entrypoint under the assigned unprivileged UID. Its own writable persistent storage lives at `/var/lib/heming/task`. The role-specific mount at `/etc/heming/tasks` holds its private endpoint files. The agent gets the facade's scoped client files instead. The operator assigns the DNS alias `heming-<role>`. Give a service with managed capacity its own host socket and an installed `python` with the matching Heming wheel for the consumer probe.

## Stage and start

Set `RUN` to the absolute bound run directory, `TARGET` to the private host configuration and `OWNER` to the controller identity. Complete the worker Python preparation using this target before staging.

The managed worker client at `.heming/heming-run-mgr.yaml` uses `/run/heming-mgr/agent.sock` inside the agent container. Its parent directory is a dedicated bind. The operator verifies this path, the member identity and the token against the manifest before launch. Leave the private administrator socket and host campaign sockets outside the worker configuration.

```sh
heming-host-mgr support stage --run-dir "$RUN" --host-config "$TARGET" --dry-run
heming-host-mgr support stage --run-dir "$RUN" --host-config "$TARGET"
heming-host-mgr support up --run-dir "$RUN"
heming-host-mgr support prepare --run-dir "$RUN"
heming-host-mgr support mounts --run-dir "$RUN"
PLAN="$RUN/run-service/plan.json"
RECEIPT="$RUN/container.json"
heming-host-mgr container create --plan "$PLAN" --receipt "$RECEIPT" --generation 1
heming-host-mgr container start --receipt "$RECEIPT" --generation 1
heming-host-mgr container inspect --receipt "$RECEIPT" --generation 1
heming-host-mgr run control startup --run-dir "$RUN" --owner "$OWNER"
```

An unqualified create or start visits the roles in dependency order and handles a general run as one agent role. Use `--role` to retry a selected role. The receipt records the sealed plan digest, role images and mounts, generation, Docker identity, network endpoint and pending intent. Retry an interrupted command with the same plan, role and generation. A lost create response is reconciled against the persisted operation identifier, labels, image and mounts.

Inspect `roles.<role>` for `running`, `healthy`, `authorized`, `ready`, `attachment` and `intent`. A busy host pool can be reachable and authorized while unable to supply new work. The manager checks access from each consumer and verifies task routes before admitting a wave. Starting containers leaves admission closed. Check actual wave status with `heming-host-mgr run control status --run-dir "$RUN"`. Kickoff is a separate, explicit operator action.

## Replace one role

Use the role's current generation for stop and the next generation for replace and start. On a multi-role run, stop, kill, remove and replace require the role. A lost service can be replaced after the operator confirms absence of a conflicting Docker owner. For example, replace a task role named `report` while the agent stays alive.

```sh
heming-host-mgr container stop --receipt "$RECEIPT" --role report --generation 1
heming-host-mgr container replace --receipt "$RECEIPT" --role report --generation 2 --plan "$PLAN"
heming-host-mgr container start --receipt "$RECEIPT" --role report --generation 2
heming-host-mgr container inspect --receipt "$RECEIPT" --role report --generation 2
```

Restore the original task store, pinned image and access permissions if verification fails. Resolve uncertain operations through their original keys. Changing an attachment generation rotates its privileged grants while preserving job identities, leases, task results and deadlines.

For an agent replacement, first hold the active wave with `heming-host-mgr run control hold --run-dir "$RUN" --owner "$OWNER"`. Use the same replacement sequence with `--role agent`. Keep the original manager store, member homes, account inventory, worker control files and supervision records. Run `heming-host-mgr run control reattach --run-dir "$RUN" --owner "$OWNER"` to recheck the original homes, credentials, task clients and session bindings under the same cutoff. Reattachment retains the hold and records each worker recovery attempt. Verify consumer routes before an explicit `run control continue`. Never replay kickoff.

## Retire under the original release

After cutoff, set `EVIDENCE` to an operator-only evidence directory. Confirm task settlement, provider retirement and logical stop before removing containers.

```sh
heming-host-mgr support down --run-dir "$RUN" --evidence "$EVIDENCE" --timeout 300
heming-host-mgr container stop --receipt "$RECEIPT" --role agent --generation 1
heming-host-mgr container remove --receipt "$RECEIPT" --role agent --generation 1
heming-host-mgr container stop --receipt "$RECEIPT" --role report --generation 2
heming-host-mgr container remove --receipt "$RECEIPT" --role report --generation 2
heming-host-mgr container inspect --receipt "$RECEIPT" --generation 1
```

Use the actual generation for each role. The example assumes only `report` was replaced. Remove dependents first. Inspect `run-service/closeout.json` for the completed logical retirement and `support/down-*.json` for pending provider steps. Check `roles.<role>.cleanup` for grants, container removal and capacity return. The bridge detaches only after the last role. A pending host disposition keeps `retired` false even when `network_removed` is true. After the host confirms cleanup, repeat remove on the affected role. Preserve the protected stores, evidence and receipts.

## Upgrade and rollback

A v2 deployment requires a fresh binding, target validation and generation-one receipt. Stage a disposable run with matched releases and check each account and task requirement before switching new starts. An old plan, changed receipt digest or incompatible image must block activation. For rollback, select the prior compatible wheelhouse and images for fresh registrations only. Keep every active registration on its original release through verified cleanup. Preserve the host resource ledger and pending operations across either decision.

## Service deployments with no agent

Use a short private absolute state path outside the checkout. The [report example](../../examples/report-debate/README.md#start-with-a-human) supplies a definition, pinned host target template and participant grant. The service plan owns its own bridge, Docker roles, provider access, receipts, stores and clock. A fleet keeps its existing v2 plan unless its task selects an external service.

The operator runs `heming-host-mgr task-service ACTION --state-dir PATH`. Use the following sequence.

| Action | Required inputs and outcome |
| --- | --- |
| `plan`, `stage` | `--definition FILE --target FILE` checks exact task distribution, images, protocols, identities, resource ceilings and provider scopes. Only stage writes protected state. |
| `start`, `status` | Check each generation, owner, private network, health, authorization, pending effects and capacity. Initial intake is closed. A busy slot can be healthy. Retry start with the same plan after partial creation. |
| `enroll`, `participants`, `revoke` | Give `enroll` a human `--grant FILE --client-out FILE`. Inspect registration and charges privately. Revoke only the selected `--id ID`. Organization admission uses the protected run plan. |
| `open`, `hold`, `resume` | Commit the configured window once. Holds stop admission while the original clock continues. A service cutoff applies even with no connected clients. |
| `replace` | Use `--role NAME --generation NEXT` with the original store. Reissue the same client grants before reconnecting. A replacement keeps all decisions, charges and deadlines. |
| `close`, `drain`, `retire` | Close permanently, then wait for zero pending jobs. Retry drain if its wait expires. Retire exports `evidence.json`, revokes clients and checks each resource and provider independently. Repeat an interrupted retirement under the original release. |

Place provider-issued private JSON files in the protected target's `grants.ROLE.SERVICE` mapping. Each contains `registration` (the instance prefixed by `svc-`), `role`, `service`, `kind`, `endpoint` and `token`. Verify with `heming-support-mgr service-grant --file FILE`. The plugin's `probe_providers(role, config)` must confirm actual authenticated access inside each consuming role. After external revocation, record the verified operator attestation using the same command with `--attest-revoked` and redirect its output to `PATH/revocations/ROLE/SERVICE.json`. That flag records a check performed by the provider owner. External provider tokens require revocation at their issuer.

The default participant socket is inside the private service root and supports a local human using the operator's Linux UID with a separate credential. To deliver a client to another local account, set `participant_dir` to a fresh absolute directory outside the service root and list the approved numeric IDs in `human_uids` before staging. Arrange search access to the parents of that path and the client file. Keep the parent directories operator-owned and protected against writes. Each named UID receives search access to the endpoint directory. Enrolling a human issues a reader ACL for just that account on its own client file. Keep the service root private. A separate local participant needs the installed client and these two paths.

Only the operator receives global controls. The participant client uses a protected file and an authenticated local socket. Keep both available only to the intended UID. Look up lost replies by the original key and replay identical input only under that key. Job state stays pending during uncertain execution. A retired receipt keeps a minimum retention timestamp with the evidence. Archive or reclaim the detached store separately after that time.

## Enroll a fleet

Select an external task with a logical reference. In the protected fleet target set `participation` to the following fields.

| Field | Source |
| --- | --- |
| `reference` | The frozen task's `external.reference` |
| `state_dir` | Absolute local operator directory of the service |
| `registration`, `plan_digest` | The service status fields `registration` and `plan` |
| `expires`, optional `allowance` | Absolute Unix timestamp and maximum accepted mutations for this run |

Keep the approved plugin, worker clients and the roster's exact operation grants. Leave service images and service-owned resources in the protected service target. Staging derives an `enrolled-v1` binding within the normal v2 container plan. Container creation sets up the pending participation. An agent cannot issue fresh submissions before verified kickoff. A lost or incompatible service blocks dependent actions.

After the original `run control kickoff` completes, keep `heming-host-mgr task-service supervise --run-dir "$RUN"` running under the operator account through cutoff. Each refresh verifies the current generation, roster acknowledgements, controller and watchdog before renewing the short-lived submission window. Use `--once` for a single refresh. Interrupting refresh lets authorization expire. Hold and close suspend this participation. Continue requires the original cutoff and a renewed verification. Enrolled runs use a fixed deadline. After service replacement recheck the original agent via `container inspect` and resume supervision with the same records.

Run closeout records verified worker cutoff before requesting detachment. A pending receipt has `detachment.revoked` false. A successful receipt records the original count of service jobs pending at revocation in `pending_at_revocation`. Service-owned jobs can finish after the agent exits. If detachment loses its reply, retry the original closeout. Confirm worker exit separately. Keep the service available until authorized collection and explicit service retirement.
