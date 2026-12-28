#!/usr/bin/env bash
# Build the reusable CPU-only Heming base agent image from a staged wheel release.
set -euo pipefail
release=$(realpath "${1:?supply the release directory}")
tag=${2:-heming-agent-base:local}
cd "$(dirname "$0")/../.."
test -f "$release/release.json"
version=$(python3 dockers/heming-support/houmao_tool.py resolve)
platform=${3:-linux/amd64}
case "$platform" in
    linux/amd64|linux/arm64) ;;
    *) echo "Unsupported image platform $platform" >&2; exit 2 ;;
esac
docker buildx build --load --platform "$platform" --target base \
    --build-arg BASE_IMAGE \
    --build-arg PIXI_IMAGE --build-arg UV_IMAGE \
    --build-arg NODE_VERSION \
    --build-arg "HOUMAO_VERSION=$version" \
    --build-context verification=dockers/heming-support \
    --build-arg BUILDKIT_SYNTAX \
    --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg http_proxy --build-arg https_proxy \
    --build-context "release=$release" \
    -t "$tag" dockers/heming-agent-base
