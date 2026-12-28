# Publish a CPU debate report

Reuse the [research debate roster](../research-debate-fleet/README.md) and select one of the two task definitions in this directory. The cooperative variant grants publication to the critique team's synthesizer on `organization`. The competitive variant gives that reviewer and the investigation team's proponent a separate team target each. All five participants can read the public board. The skeptic has the same reviewer class as the synthesizer and no publication grant.

## Build the matched wheels and two images

Run from the repository root in an isolated release workspace. Choose a fresh absolute `RELEASE` path and an empty `TOOLS` root. The wheelhouse also carries both Linux architectures' locked dependencies. The agent installs only its general managers. The report service runs in its own image.

```sh
pixi run --locked python scripts/release/deploy_wheels.py --release-dir "$RELEASE" --plugin heming-task-report
export UV_TOOL_DIR="$TOOLS/tools" UV_TOOL_BIN_DIR="$TOOLS/bin"
export PATH="$UV_TOOL_BIN_DIR:$PATH"
for manager in heming-fleet-mgr heming-host-mgr; do
  uv tool install --python 3.12 --no-index --find-links "$RELEASE" --with heming-task-report==0.1.0 "$manager"
done
dockers/heming-agent-base/build.sh "$RELEASE" heming-agent-base:report-test
docker buildx build --load --build-context "release=$RELEASE" -t heming-report:test dockers/heming-report
```

The operator and authoring tools need the approved report plugin for binding verification. A general-only release omits the plugin argument and the two `--with` options.

## Select and bind

Choose `MODE=cooperative` or `MODE=competitive`. Set `SPACE` to a fresh absolute operator workspace and give each run a different `RUN_ID`. The template uses example provider addresses. Replace them with verified consumer routes in the copied bindings before live deployment.

```sh
SPEC="$SPACE/authoring/$RUN_ID"
RUN="$SPACE/fleets/research-debate/runs/$RUN_ID"
mkdir -p "$SPEC"
cp -R examples/research-debate-fleet/. "$SPEC/"
"$UV_TOOL_DIR/heming-host-mgr/bin/python" -I - "$SPEC" "$MODE" <<'PY'
from pathlib import Path
import sys
from heming.fleet.common import read_yaml, write_yaml

path = Path(sys.argv[1]) / "fleet-spec.yaml"
fleet = read_yaml(path)
fleet["task"] = read_yaml(Path("examples/report-debate") / (sys.argv[2] + ".yaml"))
write_yaml(path, fleet)
PY
heming-fleet-mgr validate --stage specialization "$SPEC"
heming-fleet-mgr freeze --source "$SPEC" --output "$RUN/inputs"
heming-fleet-mgr instantiate bind --source "$RUN/inputs" --output "$RUN/instantiation" --config-dir "$SPEC" --config-name bindings --override "space=$SPACE" --override "run_id=$RUN_ID"
heming-fleet-mgr validate --stage bound "$RUN/instantiation"
```

## Choose the protected target

Record the two exact image IDs from `docker image inspect --format '{{.Id}}' IMAGE` as `worker_image` and `task_images.report.image`. Set `task_images.report.protocol` and `worker_clients.operations` to `v1`. Select the `heming.tasks/report` entry from the verified release inventory under `approved_extensions`. Compare the resolved `task_runtime.operations` in the bound config with the intended roster. Under `operation_grants`, authorize only the two approved mappings from operation name to member and target list. Review the worker account plan and provider credentials separately. To require a shared execution slot set `spec.slot` to true before freezing and supply the [host role limit](../../docs/architecture/host-resources.md) for role `report`, purpose `publish` and kind `slot`.

Follow [staging and startup](../../docs/architecture/task-containers.md#stage-and-start) with those protected inputs. The report role listens for public GETs at `http://heming-report:8080/v1/reports`. The facade uses a separate TLS endpoint on port 8443. From the cooperative synthesizer's worker directory, use a stable request key and the digest of an immutable artifact.

```sh
heming-run-mgr agent operation list
heming-run-mgr agent operation request report.publish --target organization --key review-1 --input "{\"title\":\"Evidence review\",\"digest\":\"$DIGEST\"}"
heming-run-mgr agent operation status review-1
```

## Run the isolated Docker check

The following harness creates disposable internal networks and containers on a local Linux Docker host. It uses an attached-roster fixture and a bounded work window. It exercises the installed manager's sockets, worker credentials, TLS requests, replacement and independent teardown without invoking a model. No source directory is mounted.

```sh
"$UV_TOOL_DIR/heming-host-mgr/bin/python" -I tests/manual/report_docker.py --agent heming-agent-base:report-test --report heming-report:test
```
