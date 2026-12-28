# Heming Shared Support Installation

Use one persistent CPU-only container per bundled support installation. A host may run multiple independent installations or none at all. A registration can combine remote URL endpoints, local bundled providers from one or more installations, or external plugin-backed services. Public Git hosting and independently hosted CCCC or JMAP services require no local support containers. Each run receives an independent registration and private network, and only the external operator manages the Compose deployment.

## Build and Stage

Run from a clean checkout with Python 3, `uv`, Docker Buildx, and a Linux amd64 builder. The builder resolves the current stable Houmao release to invalidate stale tool layers and verifies the four bundled executables (`houmao-mgr`, `houmao-passive-server`, `houmao-cccc`, `houmao-cccc-gateway`) under the `cccc` service account. It also downloads the pinned [stock CCCC release](cccc.json), checks both archive and binary SHA-256 digests, and records the complete component inventory in `/opt/heming/inventory.json`.

```bash
dockers/heming-support/build.sh heming-support:local
docker image inspect --format '{{.Id}}' heming-support:local
docker run --rm --network none --entrypoint cat heming-support:local /opt/heming/inventory.json
```

Export `DEBIAN_IMAGE`, `PIXI_IMAGE`, `FORGEJO_IMAGE`, `STALWART_IMAGE`, `CCCC_ARCHIVE_URL`, or `BUILDKIT_SYNTAX` before running `build.sh` to point at local mirrors or cached tags.

The [environment template](env.example) describes the installation-wide `HEMING_*` variables. Per-registration inputs, credentials, journals, and exports live under `$HEMING_INSTALLATION_DIR/support/registrations/$REGISTRATION`.

## Worker Routes

The Compose project name and Docker bridge alias are `heming-` followed by the first 24 hexadecimal digits of the SHA-256 digest of `HEMING_INSTALLATION_ID`. Use that alias in each bundled provider's advertised URL. No host ports are published.

```bash
docker compose --env-file "$HEMING_INSTALLATION_DIR/support/support.env" \
  -f dockers/heming-support/compose.yaml config --format json
```

| Provider | Worker route | Private control |
| --- | --- | --- |
| Forgejo | `http://<alias>:3000` | Scoped private repositories, Git identities, and branch protection policy |
| CCCC | `https://<alias>:8849` direct or behind an explicit loopback relay | Private stock membership, protected gateway administration, and signed managed or standalone clients |
| Stalwart | `http://<alias>:8080` | JMAP discovery, registration-specific mail domains, and same-domain recipient enforcement |
| Observer | `http://<alias>:8002/v1` | Independent model routes, credentials, usage quotas, and revision verification |
| PostgreSQL | No worker route | Service-only Unix socket with isolated per-registration roles and databases |

Each installation's nginx proxy checks both allowlisted request paths and per-interface authorizations mounted read-only under `/var/lib/heming/worker-routes/`. Administrative listeners remain bound to loopback inside the container.

For bundled chat, the supervisor generates an alias TLS certificate and keeps its private key and gateway administrator signer inside `/var/lib/heming/env-mgr/`. Only the public `cccc-ca.pem` and `cccc-service.json` receipt are shared with the host for trust verification. Nginx permits only `GET` on `/v1/cccc/identity` and `/v1/cccc/stream`, and `POST` on `/v1/cccc/challenge` and `/v1/cccc/rpc`.

The image bootstrap (`bootstrap.py`) verifies staged inputs and wheels, installs the locked Pixi environment, confirms that only `heming-support-mgr` is installed on `PATH`, and execs `heming-support-mgr serve`. Compose uses `heming-support-mgr ready` as its healthcheck.

```bash
heming-support-mgr doctor --json
heming-support-mgr status --json
heming-support-mgr --registration "$REGISTRATION" service status forgejo --json
heming-support-mgr --registration "$REGISTRATION" run verify --json
```

## Recovery

Before a planned restart or container replacement, drain attached registrations and detach worker bridges while the original support container is running. Preserve the entire `support/data/`, `support/env-mgr/`, `support/config/`, `support/registrations/`, and `support/worker-routes/` tree together. For CCCC, snapshot `support/data/cccc/` atomically (including `.initialized`, `state/native/`, `state/gateway/`, SQLite sidecar files, and `state/.gateway.installation`) alongside `support/env-mgr/cccc-*`. Never combine mismatched snapshots or regenerate `service.json` over existing state.

Inspect `logs/install.log`, `logs/startup.log`, and per-service logs in `/var/log/heming/` when diagnosing bootstrap or supervision failures. An active registration blocks disruptive provider restarts requested by another registration.
