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

## Start with a human

Build the report wheel and image as above. This check uses only the host manager with the report extension, OpenSSL and the report image. Use an operator terminal and a separate scoped participant file on the same host. The following exercise uses the current UID for both commands and gives the participant client only publication and board read access.

```sh
umask 077
SPACE="$(mktemp -d /tmp/heming-check-XXXXXX)"
SERVICE="$SPACE/service"
CLIENT="$SPACE/client.json"
EX=examples/report-debate
IMAGE="$(docker image inspect --format '{{.Id}}' heming-report:test)"
sed "s/REPLACE_WITH_LOCAL_IMAGE_DIGEST/$IMAGE/;s/report-demo/report-$(date +%s)/" "$EX/service-target.yaml" > "$SPACE/target.yaml"
sed "s/REPLACE_WITH_CLIENT_UID/$(id -u)/;s/REPLACE_WITH_ABSOLUTE_UNIX_TIME/$(($(date +%s)+3600))/" "$EX/human.yaml" > "$SPACE/human.yaml"
heming-host-mgr task-service plan --state-dir "$SERVICE" --definition "$EX/service.yaml" --target "$SPACE/target.yaml"
heming-host-mgr task-service stage --state-dir "$SERVICE" --definition "$EX/service.yaml" --target "$SPACE/target.yaml"
heming-host-mgr task-service start --state-dir "$SERVICE"
heming-host-mgr task-service status --state-dir "$SERVICE"
heming-host-mgr task-service enroll --state-dir "$SERVICE" --grant "$SPACE/human.yaml" --client-out "$CLIENT"
heming-host-mgr task-service open --state-dir "$SERVICE"
heming-host-mgr participant request --client "$CLIENT" --operation report.publish --target review --key manual --input "$EX/report.json"
heming-host-mgr participant status --client "$CLIENT" --key manual
heming-host-mgr participant result --client "$CLIENT" --key manual
```

Wait for `done` and verify the published digest. You can retry the same request without spending another allowance. When finished, run these operator commands.

```sh
heming-host-mgr task-service close --state-dir "$SERVICE"
heming-host-mgr task-service drain --state-dir "$SERVICE"
heming-host-mgr task-service retire --state-dir "$SERVICE"
```

Inspect `$SERVICE/evidence.json` privately. The [operator guide](../../docs/architecture/task-containers.md#service-deployments-with-no-agent) covers recovery. The installed-wheel check in `tests/manual/service_docker.py` accepts `--report "$IMAGE" --root "$SPACE/isolated"`.

## Two enrolled organizations

For a fresh instance enable `policy.multiple_organizations` in the protected service target before staging. Give both debate fleets the competitive definition with `external: {reference: live}` under `task`. Use different run IDs and registrations, the same compatible agent image and each roster's own grants. Set the protected [participation fields](../../docs/architecture/task-containers.md#enroll-a-fleet) from that one running service and supervise each wave independently. A hold or retirement of A leaves B and the human active.

Run `tests/manual/service_docker.py` with an additional `--agent IMAGE_ID` using the installed host tool's Python. It uses the same attached-roster and watchdog fixtures as the report Docker check. It verifies two real facades in separate Docker networks, shared and per-agent Linux identities, service replacement, completion after lost client contact, independent detachment and a final human publication. It does not send model requests.
