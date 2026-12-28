# Report image and release verification

The report image runs its own task service. It installs the approved report wheel and dependencies in a private tool environment. Each build verifies the wheelhouse hashes, task entry point, core version and installed source files. The agent image installs only the general fleet and run managers. A compatible agent image works with the general fleet and the report fleet.

## Build matched releases

From the project root, choose two new directories and build the release inventories. The release tool targets both `linux-64` and `linux-aarch64` by default.

```sh
WORK=$(mktemp -d)
pixi run --locked python scripts/release/deploy_wheels.py --release-dir "$WORK/core"
pixi run --locked python scripts/release/deploy_wheels.py --release-dir "$WORK/report" --plugin heming-task-report
```

Use a native builder or a builder with confirmed support for the selected target. Choose `linux/amd64` for `linux-64` or `linux/arm64` for `linux-aarch64`. Run these commands for each required target with a distinct local tag. Both images below use the report release, so the common wheels have identical hashes. For the general fleet alone, the agent can also be built from `$WORK/core`.

```sh
PLATFORM=linux/amd64
ARCH=${PLATFORM#linux/}
dockers/heming-agent-base/build.sh "$WORK/report" "heming-agent-base:$ARCH" "$PLATFORM"
docker buildx build --load --platform "$PLATFORM" \
  --build-context "release=$WORK/report" \
  -t "heming-report:$ARCH" dockers/heming-report
for role in heming-agent-base heming-report; do
  docker image inspect --format '{{.Architecture}} {{.Id}}' "$role:$ARCH"
  docker run --rm --read-only --network none --entrypoint cat \
    "$role:$ARCH" /opt/heming/inventory.json
done
```

Check the image architecture, compare each listed wheel digest against the selected `release.json`, and confirm the core digest matches across roles. Use immutable image IDs from this build for deployment. Keep the release inventory with the operator. The images need no source or wheelhouse mount at runtime. The host and fleet-authoring installations for a report run must include the matching report wheel. The run manager uses the generic task protocol.

## Verification record for 2026-12-28

The disposable 0.1.0 builds used one matched report release on both architectures. The core-only bundle had 45 wheel files and the report bundle had 46. Each included the dependencies for both Linux architectures. All four managers were installed and exercised from the local wheelhouses with index access disabled, using isolated interpreters on each native architecture. Report entry-point discovery succeeded in the selected fleet and host tools and stayed absent from the run and support tools.

| Target | Image inventory check | Observations |
| --- | --- | --- |
| `linux-64` | Native Docker Buildx agent and report builds. Read-only runs with networking disabled. | Both image inventories matched the wheelhouse. Service, worker and report imports resolved under their installed tool prefixes without a checkout or release mount. |
| `linux-aarch64` | Native user-space assembly from digest-verified arm64 Ubuntu 24.04, Python 3.12 slim, Pixi and uv OCI layers. PRoot installed the image dependencies and ran the inventory checks. The resulting OCI filesystems were packed and their layer, configuration and manifest digests were checked. | Agent, fleet and report interpreters loaded the installed packages after detaching the release. Both images had the same Heming wheel and launcher digests as their AMD64 counterparts. The host had no ARM Docker engine. Linux account permissions and Docker startup on ARM remain unverified. |

The shared core wheel SHA-256 was `11636a1624060b332c48b7a14373921c4c5c6eca24681d21606326255ea390fa`. The report wheel SHA-256 was `d447abce4a13ef138ede33c219a5924aa7da6122e7e5039aa3638c6fd73b8a71`. These identify the checked development snapshot. Regenerate the inventory after further edits. The checks covered the agent and report images. Shared support has a separate build and release procedure.
