# heming-support-mgr

The [shared support installation](../../dockers/heming-support/README.md) uses this manager for process supervision and registration-specific provisioning. Its pinned release bundles the `heming` core library, Click, Pydantic, FastAPI, HTTPX, Uvicorn, and `psycopg`.

```bash
uv tool install --python 3.12 --no-index --find-links "$RELEASE" heming-support-mgr
heming-support-mgr --version
heming-support-mgr --help
```

Host and support managers share the same [provider adapters](../../src/heming/providers/engine.py) from the core library. Additional service providers and support CLI subcommands can be contributed via `heming.providers` and `heming.cli.support` entry points without modifying core code.

## Installation Chat Authority

An enabled installation starts a stock CCCC daemon and a single protected Houmao CCCC gateway under the `cccc` account. Private loopback ports `18849` and `18850` serve native management and gateway control respectively. The supervisor checks IPC, streaming, and signed administrator status before enabling worker client access through nginx.

For a brand-new allocation, the supervisor creates `/var/lib/heming/env-mgr/cccc-admin.json` and exports its public seed before starting the gateway. Retained state must match the separately recorded `cccc-service.json` identity, public key, and installation CA (`cccc-ca.pem`).

## Commands

Run inside the support container as the authorized controller. Supply the opaque registration ID with `--registration`:

```bash
heming-support-mgr ready --json
heming-support-mgr doctor --json
heming-support-mgr status --json
heming-support-mgr --registration "$REGISTRATION" run plan --json
heming-support-mgr --registration "$REGISTRATION" run prepare --json
heming-support-mgr --registration "$REGISTRATION" run activate --json
heming-support-mgr --registration "$REGISTRATION" run verify --json
heming-support-mgr --registration "$REGISTRATION" run export --json
```

| Command | Effect |
| --- | --- |
| `doctor`, `status`, `run plan`, `run verify` | Inspect selected services, native state, missing prerequisites, or full coverage. |
| `agent list`, `agent show ID` | Inspect the requested roster or member bindings without mutating state. |
| `run apply`, `agent apply ID` | Reconcile members and their shared prerequisites. |
| `run prepare`, `run activate`, `run export`, `agent export ID` | Stage verified selections and atomically publish immutable worker input indexes (`<worker_dir>/.heming/*`). |
| `service list`, `service status NAME`, `service verify NAME`, `service logs NAME` | Inspect supervisor health, activation revisions, or private log paths under `/var/log/heming/`. |
| `service restart NAME` | Restart a selected, owned service when no other active registration or plugin disruption guard blocks it. |
| `agent retire ID` | Revoke one member's access, invalidate prior indexes referencing that member, and preserve history for surviving peers. |
| `operator send`, `operator inbox`, `operator retire` | Deliver or observe run-service operator messages over CCCC or Stalwart JMAP, and revoke run-owned operator credentials at closeout. |
| `run retire` | Withdraw the drained registration, revoke agent and operator grants, and disable isolated PostgreSQL logins while preserving historical data. |

## Request, Receipt, and Export Contracts

The host-generated `/var/lib/heming/registrations/<id>/config/support-request.json` conforms to [`Request`](../../src/heming/support.py) (schema version 2). Revision digests are computed with `revision_for(raw)` over canonical sorted JSON excluding `revision`.

- `services`: Map of enabled providers (`forgejo`/`git`, `cccc`, `stalwart`, `observer`, `postgres`, plus optional plugin-registered services via `ServiceProviderPlugin`), each supporting optional `extensions`.
- `agents`: Logical member identities (`agent_id`, `worker_dir`, Git/chat/mail/observer grants) plus first-class peer discovery metadata (`persona_name`, `persona_summary`, `role`, `team`, `skills`, `communication_norms`, `allowed_cross_team_channels`) and optional `extensions`.
- `peers.json`: Published per worker under `<worker_dir>/.heming/peers.json` with both `peers` (permitted peer IDs) and `directory` (rich teammate discovery cards across same-team and allowed cross-team channels).
- `ExportIndex`: Published atomically under `registrations/<id>/exports/<revision>/index.json` with file targets under `<worker_dir>/.heming/<name>`.
