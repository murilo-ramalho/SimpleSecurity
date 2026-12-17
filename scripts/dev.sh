#!/usr/bin/env bash
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
image=simplesecurity-dev:local
case "${1:-smoke}" in
  build|smoke|fmt|check|run) action="${1:-smoke}" ;;
  *) printf 'Usage: scripts/dev.sh [build|smoke|fmt|check|run [application arguments]]\n' >&2; exit 2 ;;
esac
if ! docker info >/dev/null 2>&1; then
  printf 'Docker daemon unavailable or access denied. No host execution performed.\n' >&2
  exit 1
fi
if [[ "$action" == build ]]; then
  # BASE_IMAGE may name a previously recorded digest for reproduction.
  base="${BASE_IMAGE:-archlinux:base-devel}"
  docker pull "$base"
  digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$base")"
  [[ "$digest" == *@sha256:* ]] || { printf 'Missing image digest\n' >&2; exit 1; }
  printf 'Building from %s\n' "$digest"
  docker build --build-arg "BASE_IMAGE=$digest" -f "$project_dir/docker/Dockerfile" -t "$image" "$project_dir"
  if [[ -f "$project_dir/Cargo.toml" ]]; then
    lock_container="$(docker create "$image" smoke)"
    docker cp "$lock_container:/workspace/Cargo.lock" "$project_dir/Cargo.lock"
    docker container rm "$lock_container" >/dev/null
  fi
  exit
fi
if [[ "$action" == fmt ]]; then
  format_container="$(docker create --entrypoint cargo "$image" fmt)"
  format_cleanup() { docker container rm --force "$format_container" >/dev/null 2>&1 || true; }
  trap format_cleanup EXIT
  docker start --attach "$format_container"
  docker cp "$format_container:/workspace/src/." "$project_dir/src/"
  docker cp "$format_container:/workspace/tests/." "$project_dir/tests/"
  exit
fi
container_name="simplesecurity-dev-$$"
cleanup() { docker container rm --force "$container_name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ $# -gt 0 ]]; then shift; fi
docker run --rm --name "$container_name" --init \
  --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 256 \
  --cpus 2 --memory 2g --memory-swap 2g \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g,mode=1777 \
  "$image" "$action" "$@"
