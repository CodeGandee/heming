# Heming Agent Base Image

CPU-only base run image for isolated Heming agent fleets. It packages Ubuntu 24.04, `uv`, `pixi`, Node.js, `@deepseek-ai/dsh`, `@openai/codex`, the current stable `houmao` CLI tools, `heming-run-mgr`, `heming-fleet-mgr`, and the isolated `heming-service` (UID 20001) and `heming-worker` (UID 20002) OS accounts.

## Build and Verify

Supply a verified wheelhouse directory containing matched `heming`, `heming-run-mgr`, and `heming-fleet-mgr` wheels plus `release.json`:

```bash
dockers/heming-agent-base/build.sh "$RELEASE" heming-agent-base:local
docker run --rm --network none --entrypoint cat heming-agent-base:local /opt/heming/inventory.json
```

Export `BASE_IMAGE`, `PIXI_IMAGE`, `UV_IMAGE`, `NODE_VERSION`, or `BUILDKIT_SYNTAX` before calling `build.sh` to use mirrored base images.

## Account Boundaries

| Account | UID:GID | Purpose |
| --- | --- | --- |
| `heming-service` | `20001:20001` (member of `heming-worker`) | Trusted run manager daemon (`heming-run-mgr`), `/run/heming` admin socket, and `/run/worker` group-readable agent socket |
| `heming-worker` | `20002:20002` | Autonomous worker processes, Houmao managed sessions, and per-run Pixi workspaces |

`heming-host-mgr` and `heming-support-mgr` are intentionally excluded from the run image.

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
