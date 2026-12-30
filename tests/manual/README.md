# Manual Verification Tools

Operator-run verification scripts and harnesses that require external services, hardware, or manual steps belong in this directory.

## Independent service verification on 2026-12-30

The operator used an isolated x86-64 Linux Docker host and a standalone Heming source tree. A release with `heming-task-report` and `heming-resource-gpu` verified 47 wheel digests against its inventory for `linux-64` and `linux-aarch64`. All live checks here used x86-64. The default Pixi environment had no installed task or resource entry points. No downstream checkout, competition bundle or evaluator was present.

| Locked check | Observed result |
| --- | --- |
| `lint`, `typecheck`, `test`, default | Clean, 199 files typed, 294 passed and 2 UID-switching tests skipped |
| `lint`, `typecheck`, `test`, GPU | Clean, 199 files typed, 294 passed and the same 2 skipped |
| `test-gpu-plugin` | 42 passed with simulated resources |
| Ruff on plugins and mypy on product, plugins and scripts | Clean, 266 files typed |
| Isolated Ubuntu container with UID switching | Both skipped cases passed |

Each standard test run emitted a Starlette test-client deprecation warning. The [original report](report_docker.py) and [resource](host_resources_docker.py) harnesses also passed with the installed images. They checked a general run, replacement of a run-owned report service, shared and per-agent permissions, credential denials, quarantined capacity, one handoff and independent retirement.

### Independent report service

Follow the [example](../../examples/report-debate/README.md) to install the matching host manager and images. Supply image IDs and a new private root outside the checkout. Use a short absolute path for the Unix sockets.

```sh
PYTHON="$UV_TOOL_DIR/heming-host-mgr/bin/python"
"$PYTHON" -I tests/manual/service_docker.py --report "$REPORT_IMAGE" --agent "$AGENT_IMAGE" --root "$SPACE/independent"
```

The installed service check used agent image `sha256:8060ba7c587c2ce0591e7a29ff6230956240432e53237b10bdaa350adfc2da17` and report image `sha256:016ceed9dc395ae7f7f87dba756fc4e29cd9c677b9262364ac449075a58caed1`. For service `svc-demo-3da90b6b22`, the retired generation 2 receipt matched the SHA-256 digest of the exported evidence. All seven handles were distinct, settled and attributed to the expected three submitters. Each authorized writer using the same local request key had a separate result.

Omit `--agent` to check one human publication, retry, lookup and retirement with no fleet. The integrated check starts the same way. It uses real managers, Unix peer credentials, TLS, private Docker networks and stores with fixture roster and supervision records. It verifies a separate human UID and two organizations with overlapping worker names. An interrupted reply, service replacement and independent departures leave six unique publications and a shared-board read in the evidence. The original cutoff remains unchanged. Two separately frozen and bound five-member debate configurations also selected the same service revision with five readers and two publishers each. No model or live worker wave was started.

### Optional mapped device

Obtain operator authorization for one idle physical UUID on an isolated allocation. Use a fresh root and a host tool environment containing the matching GPU plugin. The harness checks idle telemetry and takes a cooperative exclusive lock on the Linux device. Only use it where that is an approved reservation method.

```sh
"$PYTHON" -I tests/manual/service_gpu.py --uuid "$GPU_UUID" --agent "$AGENT_IMAGE" --report "$REPORT_IMAGE" --root "$SPACE/mapped"
```

On A100 UUID `GPU-8719a00b-ee8d-334d-53ef-3d81496521f7`, the worker saw only the delegated UUID and received one lease. A reserved job targeting the same device returned `deferred` twice with one queue entry. Cancellation cleared the entry. Worker return and container removal cleared the delegate while the service allocation stayed bound. The operator then removed the service consumer, unbound the allocation and confirmed physical member release. The idle check at release showed zero memory use, zero utilization and no compute process. A later host observation showed 4 MiB in use with zero utilization and no listed compute process. This checks mapping, contention and cleanup. The reserved job was cancelled before execution. No scoring or clock changes were attempted.

The simulated provider additionally tested reserved priority over a queued worker, isolation across registrations with identical keys, pending cleanup after active withdrawal, a stale mapping, provider restart and continued service scheduling. Those fault cases are separate from the physical result.

## CPU role and capacity verification on 2026-12-28

Both checks ran on a Linux x86-64 Docker host with the same agent and report image IDs. The release contained 46 verified wheels for Linux x86-64 and ARM64. Each container used its installed packages. The [report runbook](../../examples/report-debate/README.md) describes the release and build procedure.

| Role | Local Docker image ID |
| --- | --- |
| Agent | `sha256:8f1eac89b6058f663614afc55bc8f874e63b1650f1e7077c1d092e5f4d222087` |
| Report | `sha256:4b35b855409f15d04b8595c967753a19cbd271485eaa548cde4f4ec9bc378882` |

The wheel-installed fleet and host tools validated, froze and bound both cooperative and competitive debate variants. In a separate read-only, network-disabled run, the fleet tool in the generic agent image accepted the sealed public inputs of each five-member organization. Its task registry contained only `general`. The cooperative assignment contained one publisher, the competitive assignment two team-scoped publishers.

[Report Docker check](report_docker.py) used authenticated clients and an attached-roster fixture with a bounded authoring window. It ran the real dual-socket manager and HTTPS report service. It tested container replacement directly with Docker. The operator CLI receipt and interruption paths have separate [lifecycle tests](../../packages/heming-host-mgr/tests/test_role_lifecycle.py).

| Account selection | Direct board GET | Direct write | Reader request | Facade request | Board after generation 2 and retirement of general run |
| --- | --- | --- | --- | --- | --- |
| Shared | Empty | Denied | Denied | Published | One report |
| Per-agent | Empty | Denied | Denied | Published | One report |

[Resource Docker check](host_resources_docker.py) ran two isolated, network-disabled consumers against one persistent host pool. The host rejected a worker UID and a foreign registration. It quarantined the interrupted lease, reconciled the replacement's original request and admitted one handoff after cleanup. Both registrations retired independently.

```sh
"$UV_TOOL_DIR/heming-host-mgr/bin/python" -I tests/manual/host_resources_docker.py "$AGENT_IMAGE" "$REPORT_IMAGE"
```

The native Houmao session checks are recorded in the [agent image guide](../../dockers/heming-agent-base/README.md). The [cross-platform inventory record](../../dockers/heming-report/README.md) describes the separate ARM64 checks and their limits.
