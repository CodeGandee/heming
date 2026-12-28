#!/usr/bin/env bash
set -euo pipefail
stack_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(cd -- "$stack_dir/../.." && pwd)
cd "$repo_dir"
umask 077
pixi run python "$stack_dir/configure.py" init
docker compose --env-file "$stack_dir/.env" -f "$stack_dir/compose.yaml" config --quiet
docker compose --env-file "$stack_dir/.env" -f "$stack_dir/compose.yaml" pull
docker compose --env-file "$stack_dir/.env" -f "$stack_dir/compose.yaml" up -d --wait --wait-timeout 180
pixi run python "$stack_dir/configure.py" provision
pixi run python "$stack_dir/configure.py" verify
