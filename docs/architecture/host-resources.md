# Host resource service

An operator starts one persistent service on each host with managed pools. A run can use local concurrency limits without a host service. A request for shared capacity always requires a live host grant. The organization facade determines who may request work, and the host decides whether it can run. A task service has its own grant for a declared job.

## Start a CPU pool

Run these commands with the installed host manager on Linux. Use a short, persistent, private directory on a filesystem supporting Unix sockets, file locks and Linux access ACLs. Keep the directory outside all worker mounts, support installations and run roots. The example starts with one execution slot and needs no optional wheels.

```sh
export ROOT="$HOME/.heming/host"
umask 077
mkdir -p "$ROOT"
heming-host-mgr resource serve --state-dir "$ROOT"
```

In another operator shell, provision the pool and inspect its inventory. The service calls below accept JSON on standard input.

```sh
export ROOT="$HOME/.heming/host"
export ADMIN="$ROOT/admin.sock"
echo '{"pool":"cpu","capacity":1}' |
  heming-host-mgr resource admin --socket "$ADMIN" pool --input -
heming-host-mgr resource admin --socket "$ADMIN" status
```

Keep the full administration response private. It includes registered consumers, observed runtime identities, original deadlines and cleanup evidence. Repeating an identical pool definition is safe. The service rejects an inconsistent capacity. An independent service cannot acquire the same state directory while its original writer is running.

A slot is a logical concurrency permit. Its trusted consumer must finish or stop the job before confirming return. A slot alone imposes no CPU time or process isolation. For physical execution use the owning provider's admission and supervision mechanisms.

## Select consumers

For a run whose task declares one slot for the report service, put a matching authorization in its protected host target. The registration comes from the verified fleet binding. Use the actual absolute path for the operator socket.

```yaml
host_admin_socket: /home/operator/.heming/host/admin.sock
host_resources:
  - role: report
    kind: slot
    purpose: publish
    pool: cpu
    quantity: 1
    max_seconds: 600
```

For a second run, its task may instead declare a mediated operation on service `host`, with action `compute` and a matching resource need. Give the second host target the following authorization.

```yaml
host_admin_socket: /home/operator/.heming/host/admin.sock
host_resources:
  - role: agent
    kind: slot
    purpose: compute
    pool: cpu
    quantity: 1
    max_seconds: 600
```

Preview with `heming-host-mgr support stage --run-dir RUN --host-config TARGET --dry-run`. Staging checks each purpose, kind, role and quantity without opening a connection or acquiring a lease. The effective quantity is bounded by the declaration and the protected limit. Use `slots` only for independent run-local limits. A managed deployment rejects local physical backend selection.

The container lifecycle registers the selected role, mounts only its endpoint directory read-only at `/run/heming/resources`, then attaches the verified container ID, service UID and generation. The server verifies the kernel peer and Docker identity. The external operator keeps control of the containers. Never expose the administration socket or the host directory to a run. Workers use `agent.sock`. They receive no direct host credentials.

For a role with a bound resource, run `python -m heming.host_resources REGISTRATION ROLE GENERATION` under the trusted service account in its container. A successful probe reports `authorized`, `generation` and `busy`. A busy pool can be healthy. The probe never makes an allocation or opens admission. A service using `heming.host_resources.ResourceClient` sees its own purposes and request receipts. The facade authorizes each member separately.

## Verify two consumers

The reproducible Linux tests run the installed CLI, two scoped clients, one SQLite ledger and a separate task process. A test adapter checks process identity directly instead of requiring a Docker daemon. The container readiness check above exercises the Docker boundary during deployment.

```sh
pixi run --locked python -m pytest -q packages/heming-host-mgr/tests/test_resource_service.py
```

After [building the agent and report images](../../dockers/heming-report/README.md), run a separate Docker check on an authorized Linux host. It binds no host checkout and gives both consumers read-only filesystems, no network and no extra capabilities. It starts a disposable host authority with one slot, runs a trusted client in each image, interrupts the task and attaches a replacement. Only the containers it created are removed.

```sh
pixi run --locked python tests/manual/host_resources_docker.py heming-agent-base:amd64 heming-report:amd64
```

On 2026-12-28 the Linux AMD64 check recorded two registrations, a denied worker, one quarantined lease, one verified handoff and two retirements. The service preserved the pending deadline through replacement and denied stale and withdrawn generations.

| Event | Report service | Facade | Operator |
| --- | --- | --- | --- |
| Report job claims the only slot | Its own grant and original deadline | Busy with no foreign job details | One grant |
| First consumer disappears | Revoked | Still busy | Cleanup pending |
| Operator verifies return and the facade retries with a fresh key | No new grant | Exactly one grant | One released lease and one active lease |
| First registration retires | No access | Uninterrupted access | Evidence preserved |

Use a distinct stable key per member or job. On a lost reply query the original key before attempting further work. Repeating a matching request reconciles the original outcome, including a busy result. A new attempt following a confirmed busy result needs a fresh key. A changed payload under an existing key is rejected. Hold and deadline checks run again before delivery. If the provider is unavailable, withhold dependent work until reconciliation.

## Reservations and cleanup

To reserve capacity exclusively for the report role of registration `first`, use the following command on an idle pool. To release that allocation after all jobs have been reconciled, use the second command. An unreserved pool remains available to every authorized registration within its limits.

```sh
echo '{"pool":"cpu","registration":"first","roles":["report"],"quantity":1}' |
  heming-host-mgr resource admin --socket "$ADMIN" reserve --input -
echo '{"pool":"cpu","registration":"first","roles":[],"quantity":0}' |
  heming-host-mgr resource admin --socket "$ADMIN" reserve --input -
```

Release a slot through the trusted consumer only after the job is quiescent. Expiration, interruption or revocation can leave a lease in `pending_cleanup`. Inspect the ledger and independently verify termination of the original job and any descendants using the recorded container identity and the owning service's evidence. If verification is incomplete, leave the lease withheld. After verification, supply the exact lease ID from the operator's status report and a durable evidence reference. The following command is an operator attestation.

```sh
echo '{"lease_id":"REPLACE_WITH_LEASE_ID","verified":true,"evidence":"REPLACE_WITH_EVIDENCE_ID"}' |
  heming-host-mgr resource admin --socket "$ADMIN" cleanup --input -
```

Retry retirement after all leases and reservations are reconciled. Returning one job's permit, releasing a reservation and changing provider inventory are distinct actions. The operator can inspect status after retirement. Terminate the host service separately with SIGTERM when required.

## Optional hardware provider and upgrades

Enable a reviewed provider only on its owning host. For the GPU plugin, `heming-host-mgr resource serve --state-dir "$ROOT" --backend gpu --config PROVIDER.json` opens the original GPU authority, physical scheduler and guarded jobs. A host with a single exclusive allocation authority can use `{"exclusive_host":true}`. Otherwise select the approved absolute `reservation_helper` path. Use the same reservation provider and settings as the existing deployment. A CPU-only simulation can add `"simulate_gpus":3` to the exclusive configuration.

The native GPU administration endpoint remains responsible for membership, binding, repair and release. Supply the operator-confirmed allocation ID as `pool` for kind `gpu`. The bound quantity must match the ordered worker or reserved pool width for the role. A scoped native client uses its approved role and purpose to request a worker lease or supervised job. The scheduler and watchdog retain ownership of time limits, settlement and cleanup. Verify the native allocation has been unbound before retiring the resource registration. The general slot ledger cannot allocate physical units or confirm their cleanup.

Keep the current service and state through retirement of its dependent registrations. To switch from dedicated serving, drain the consumers, reconcile outstanding jobs and verify all holds before stopping the current writer. Back up the stopped state, preserve its ownership and permissions, then open the same directory with the matching release and provider configuration. Compare the recovered inventory, grants and outstanding obligations before admitting new work. A second writer is refused. Never start a new ledger for the same hardware to work around missing or inconsistent state. Use the recorded release and original ledger for recovery or rollback.

For a mediated worker claim, keep the original request key. Use `heming-run-mgr agent operation status KEY` to reconcile an uncertain reply. After the permitted work is quiescent, use `heming-run-mgr agent operation release KEY` to return that member's slot. A retry uses the same key. The host retains any pending cleanup obligation across disconnection and retirement.

## Independent ownership and delegated workers

The [service operator](task-containers.md#service-deployments-with-no-agent) can give a service role its own host limits before any participant exists. A CPU report service can also run with no resource demand. Human participants have no resource administration privileges. An organization needs a separate operator decision to use any part of a service allocation.

For the GPU backend, follow this order. Keep the native operator socket and generic admin socket private.

1. Reserve idle UUIDs through the host's approved allocation authority. Add the selected members and read their current generations. Register the service as `svc-<instance>` with `service_role`, numeric `service_uid`, immutable image, network, a dedicated writable exchange at `/run/heming/exchange`, reviewed execution profiles and the canonical `allocation_digest`. Omit fleet, run, worker and Python project fields. Bind the ordered UUID allocation using those generations. Record the resulting `allocation_id` and `allocation_generation`.
2. In the service target set the role's `host_resources` entry to the bound pool ID, `kind: gpu`, authorized job purpose and reserved pool width. The service receives a scoped role socket. Only the host starts privileged jobs under the approved profiles. Keep the exchange outside all participant workspaces.
3. For a participating run, select a subset of the eligible worker UUIDs. Put the same ordered list in `resource_placements.agent.device_ids` and the protected agent limit's `delegation.units`. Match `quantity` to the list length. Reserved-only units remain unavailable. Each delegated limit also specifies the following fields.

| Field | Required value |
| --- | --- |
| `pool`, `role`, `purpose`, `max_seconds` | Owner's allocation ID, `agent`, approved worker purpose and maximum request duration |
| `delegation.owner`, `delegation.allocation_generation` | Service registration and current native generation |
| `delegation.participation` | This run's enrollment ID. It is `org-` followed by the first 40 hex characters of Heming's canonical fingerprint of the array `[run_registration, service_registration]`. |
| `delegation.worker_uids` | Explicit member-to-UID mapping consistent with the selected account model |
| `delegation.expires` | Absolute Unix time within the enrollment. Worker authorization and queue deadlines must fit inside it. |

The host checks the current attachment, role, UID, Docker device request and generation. The owner's scheduler handles local work and reserved jobs together. It preserves the original claimant and deadline on retry. A reserved request can wait behind an active worker. Priority affects queuing and does not evict a running lease. A mapped device is visible to the process for the lifetime of its container. Leases coordinate use by cooperating clients. Enforce stronger separation with separate physical placement or a supported hardware isolation boundary.

### Return sequence

1. Stop new worker submissions, withdraw queued claims and let supervised work settle. Revoke the agent attachment and remove its container. A stopped container still has a reusable mapping.
2. Retry consumer retirement until `retired` is true. A surviving container, held lease, pending worker cleanup or unverified physical return keeps it pending. Reconcile using the original authority and its watchdog evidence. The service can still process other authorized requests. A run must never unbind its owner's allocation.
3. Close service intake, settle all jobs and collect results. Start service retirement to revoke attachments and remove service containers. While the native allocation remains bound, the operator receipt stays in retirement. Verify no outstanding delegates, jobs or holds, unbind using the exact recorded allocation ID and generation, then retry service retirement. Finally release the physical members using their recorded membership generations and verify the release receipt.

The [simulated host tests](../../plugins/heming-resource-gpu/tests/test_host_provider.py) cover competing consumers, overlapping names, withdrawal, restart and delayed cleanup. The [manual hardware check](../../tests/manual/service_gpu.py) verifies one authorized mapping and independent release. Both use the optional environment. General runs and services with no managed capacity use the default environment.
