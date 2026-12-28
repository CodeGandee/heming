# Heming Agent Base Image

CPU-only base run image for isolated Heming agent fleets. It packages Ubuntu 24.04, `uv`, `pixi`, Node.js, `@deepseek-ai/dsh`, `@openai/codex`, the current stable `houmao` CLI tools, `heming-run-mgr`, `heming-fleet-mgr`, and the isolated `heming-service` (UID 20001) and `heming-worker` (UID 20002) OS accounts.

## Build and Verify

Supply a verified wheelhouse directory containing matched `heming`, `heming-run-mgr`, and `heming-fleet-mgr` wheels plus `release.json`:

```bash
dockers/heming-agent-base/build.sh "$RELEASE" heming-agent-base:local
docker run --rm --network none --entrypoint cat heming-agent-base:local /opt/heming/inventory.json
```

The optional third argument selects `linux/amd64` (default) or `linux/arm64`. The Docker builder must support the requested architecture. See the [cross-platform release checks](../heming-report/README.md) for an agent and a separate report service built from the same wheelhouse.

Export `BASE_IMAGE`, `PIXI_IMAGE`, `UV_IMAGE`, `NODE_VERSION`, or `BUILDKIT_SYNTAX` before calling `build.sh` to use mirrored base images.

## Account Boundaries

| Account | UID:GID | Purpose |
| --- | --- | --- |
| `heming-service` | `20001:20001` (member of `heming-worker`) | Trusted run manager daemon (`heming-run-mgr`), `/run/heming/private/admin.sock` and `/run/heming-mgr/agent.sock` |
| `heming-worker` | `20002:20002` | Autonomous worker processes, Houmao managed sessions, and per-run Pixi workspaces |

`heming-host-mgr` and `heming-support-mgr` are intentionally excluded from the run image.

### Selecting private identities

The protected host configuration defaults to `worker_accounts.mode: shared`. All workers use UID 20002, so other members of the same run can read files exposed to that UID. Distinct service tokens identify members but cannot establish OS privacy. For isolated agents map every expanded instance exactly once.

```yaml
worker_accounts:
  mode: per-agent
  members:
    alice: {name: alice, uid: 31001, gid: 31001, groups: [34000]}
    bert: {name: bert, uid: 31002, gid: 31002, groups: [34000]}
```

Choose distinct names, private UIDs and primary GIDs between 20003 and 65533. A supplementary GID may be shared explicitly for group-readable material. Keep operator groups, service identities and other workers' private groups out of that list. Select unallocated IDs on a host with direct UID mapping and Linux POSIX ACL support. No host accounts are created. The operator reads the pinned image's `inventory.py accounts` result and adds rows to read-only `/etc/passwd` and `/etc/group` overlays. The image's built-in accounts stay intact. A conflicting inventory blocks deployment.

Use the same mode and selection for dependency preparation and staging.

```bash
heming-host-mgr run prepare-python --run-dir "$RUN" --host-config "$TARGET" --json
heming-host-mgr support stage --run-dir "$RUN" --host-config "$TARGET" --dry-run
```

Each isolated worker gets its own writable `pixi-<member>` prefix beside the agent workspaces. Installation detaches cache links before granting write access. Any shared dependency project must be operator-owned, immutable to workers and mounted read-only. The installation receipt pins the initial account selection. A changed mapping requires a fresh registration.

The host creates private `home`, `houmao`, `houmao-registry` and `provenance` directories in `worker-runtime/<member>/`. Each native preparation uses only that worker's checkout credentials and selected profile. PID 1 selects the bound UID, GID, supplementary groups, working directory, home and registry for `service launch --member ID`. The launcher rejects identity overrides. Shared ancestors grant traversal only. The private administration socket and task grants remain inaccessible to every worker.

### Recovery checks

Keep admission on hold during inspection. Compare the registration's identity mapping, account overlays, ownership, inode records, ACLs and dependency mounts with the original protected inputs. Verify each native project and registry separately using the public Houmao project inventory and `agents global list --state all`, followed by `agents single --agent-id ID home` and `state`. Match the recorded home inode, generation, account, tmux socket and member-specific chat and control access before resuming. A failed verification keeps the affected run held. Restore its original mounts, stores and permissions and repeat the checks. Never fabricate an empty store, reuse another identity or downgrade to shared mode.

The private watchdog persists its cohort, policy digest and original cutoff across replacements. At cutoff it closes the launch gate, requests termination through PID 1 and confirms the census is empty for all worker UIDs, including detached descendants. Trusted services stay available for reconciliation.

### Verification on 2026-12-28

The Linux checks in `test_worker_accounts.py`, `test_worker_identity.py` and `test_worker_supervision.py` exercised ACL and inode drift, conflicting image entries, detached child cleanup and cutoff recovery. The two tests that actually change UIDs require an isolated, privileged Linux test runner. The launch test supplies a controlled account lookup and switches real UIDs. The supervision test uses a simulated process census.

A separate disposable Docker check used the x86-64 read-only agent image, actual passwd and group overlays, worker UIDs 31001 and 31002 and shared supplementary GID 31003. Under each identity Houmao 3.3.2 reported separate native projects, registries, active DSH web sessions and verified self-discovery through the managed tmux context. Restarting the first agent retained its native home and changed its generation while the second kept its home and generation. A second pair of sessions under those UIDs used signed enrollments from a disposable CCCC 0.4.85 peer. Both returned their own managed inbox and 11 ready chat operations.

The Docker check used the public Houmao CLI, numeric Linux credential switching and a test network with no external connectivity. It exercised native tooling independently of full fleet staging. No prompts or model calls were needed. DSH's native loader needs access to executable code. The profile sets `NARB_DISABLE_NATIVE_CACHE=1` so native libraries load from the immutable installation when `/tmp` is mounted `noexec`.

## Layering Hardware and Domain Extensions

Keep hardware toolchains, GPU profilers, and domain task evaluators out of the core base image. Downstream Layer 2 capability plugins (for example, a GPU/CUDA resource plugin) and Layer 3 domain task extensions build cleanly on top of `heming-agent-base` using `FROM heming-agent-base` (or copy `/usr/local/bin/`, `/opt/node`, `/opt/node-tools`, `/opt/uv-python`, `/opt/uv-tools`, and `/opt/heming` onto a vendor runtime base image such as a CUDA devel image):

```dockerfile
FROM heming-agent-base:local

# Install optional Layer 2 / Layer 3 plugin wheels into the run-manager and fleet-manager tool venvs
# so importlib.metadata entry points (`heming.tasks`, `heming.resources`, `heming.facilities`,
# `heming.mgr.routes`, `heming.cli.run`, `heming.cli.fleet`) are discovered automatically.
RUN --mount=from=plugins,source=/,target=/opt/plugins,ro \
    uv pip install --python /opt/uv-tools/heming-run-mgr/bin/python --no-index --find-links /opt/plugins my-heming-plugin \
    && uv pip install --python /opt/uv-tools/heming-fleet-mgr/bin/python --no-index --find-links /opt/plugins my-heming-plugin
```

When extending onto an alternate OS/hardware base (such as a GPU driver/SDK image), preserve the `heming-service` (20001) and `heming-worker` (20002) UID/GID assignments, `/run/heming` and `/run/worker` directory modes, and the `/opt/heming/inventory.py` build checks.
