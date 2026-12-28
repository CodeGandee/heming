#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
version="$(python3 dockers/heming-support/houmao_tool.py resolve)"
docker buildx build --load --platform linux/amd64 \
    --build-arg DEBIAN_IMAGE --build-arg PIXI_IMAGE \
    --build-arg FORGEJO_IMAGE --build-arg STALWART_IMAGE \
    --build-arg BUILDKIT_SYNTAX \
    --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg http_proxy --build-arg https_proxy \
    --build-arg CCCC_ARCHIVE_URL --build-arg HOUMAO_VERSION="$version" \
    -t "${1:-heming-support:shared}" dockers/heming-support
