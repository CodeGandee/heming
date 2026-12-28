# Manual Verification Tools

Operator-run verification scripts and harnesses that require external services, hardware, or manual steps belong in this directory.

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
