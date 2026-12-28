# Docker Deployments

Base container definitions and Compose deployments for standalone Heming infrastructure. Keep runtime state, secrets, and local data in Git-ignored deployment directories.

| Deployment | Purpose |
| --- | --- |
| [heming-support](heming-support/README.md) | Persistent CPU-only bundled support installation (PostgreSQL, Forgejo, Stalwart, CCCC, Observer, Houmao, and `heming-support-mgr`) |
| [postgres](postgres/README.md) | Standalone PostgreSQL 17 Compose stack with isolated application roles and databases |
| [heming-agent-base](heming-agent-base/README.md) | CPU-only base agent runtime image (`uv`, `pixi`, Node.js, DSH/Codex, Houmao, `heming-run-mgr`, `heming-fleet-mgr`, and `heming-service`/`heming-worker` accounts) |

Hardware-specific toolchains and domain-specific evaluators are intentionally kept outside core images and layered downstream via `FROM heming-agent-base`.
