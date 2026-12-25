#!/usr/bin/env bash
# Manual review-only harness. No default mutable dependencies.
set -euo pipefail
[[ $# == 1 && "$1" == --approve-local-synthetic-probe ]] || { echo "Explicit local probe acknowledgement required" >&2; exit 2; }
cd "$(dirname "$0")"
# Step 50d.75: verified official linux/amd64 manifest; no environment override.
readonly POSTGRES_IMAGE='postgres@sha256:da65aeb3d0418e47f1939a325595e6d33d2679bba09a8b52dbca501ce9f705f6'
readonly PLATFORM='linux/amd64'
command -v timeout >/dev/null
# Reject destination, builder/config and legacy-build overrides before Docker calls.
if [[ -n "${DOCKER_HOST:-}${DOCKER_CONTEXT:-}${BUILDX_BUILDER:-}${BUILDX_CONFIG:-}${BUILDKIT_HOST:-}${DOCKER_BUILDKIT:-}" ]]; then
  echo "Docker host/context/builder overrides are not allowed" >&2; exit 1
fi
if ! context="$(timeout -k 5 15 docker context show)" || [[ "$context" != default ]]; then
  echo "Use the local default Docker context only" >&2; exit 1
fi
if ! endpoint="$(timeout -k 5 15 docker context inspect default --format '{{.Endpoints.docker.Host}}')"; then
  echo "Default Docker endpoint inspection failed" >&2; exit 1
fi
[[ "$endpoint" == unix:///* && -S "${endpoint#unix://}" ]] || {
  echo "Existing local Unix Docker socket required" >&2; exit 1
}
# Inspect only the explicitly named default builder; never bootstrap or list
# other builders. Reject unknown output, remote/multi-node/non-running builders.
if ! builder_info="$(LC_ALL=C timeout -k 5 25 docker --context default buildx inspect default)"; then
  echo "Default Docker builder inspection failed" >&2; exit 1
fi
if ! printf '%s\n' "$builder_info" | python3 verify_local_builder.py "$endpoint"; then
  echo "Local default Docker builder verification failed" >&2; exit 1
fi
suffix="$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
db="hg-probe-db-$suffix"
probe="hg-probe-client-$suffix"
vol="hg-probe-socket-$suffix"
data="hg-probe-data-$suffix"
image="hg-probe-python:$suffix"
build_dir=""
cleanup() {
  local rc=$? failed=0 remaining
  trap - EXIT
  trap '' INT TERM
  timeout 30 docker --context default rm -f "$probe" "$db" >/dev/null 2>&1 || true
  timeout 30 docker --context default volume rm "$vol" "$data" >/dev/null 2>&1 || true
  timeout 30 docker --context default image rm "$image" >/dev/null 2>&1 || true
  if [[ -n "$build_dir" ]]; then
    rm -rf -- "$build_dir" || failed=1
    [[ ! -e "$build_dir" ]] || failed=1
  fi
  remaining="$(timeout 15 docker --context default ps -a --format '{{.Names}}')" || failed=1
  if grep -Fxq -e "$db" -e "$probe" <<< "$remaining"; then failed=1; fi
  remaining="$(timeout 15 docker --context default volume ls --format '{{.Name}}')" || failed=1
  if grep -Fxq -e "$vol" -e "$data" <<< "$remaining"; then failed=1; fi
  remaining="$(timeout 15 docker --context default image ls --format '{{.Repository}}:{{.Tag}}')" || failed=1
  if grep -Fxq "$image" <<< "$remaining"; then failed=1; fi
  if (( failed )); then
    echo "Cleanup unverified; inspect resources with suffix $suffix" >&2
    exit 1
  fi
  echo "Named probe resources absent after cleanup"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Registry access is permitted only for image acquisition/build.
timeout -k 10 300 docker --context default pull --platform "$PLATFORM" "$POSTGRES_IMAGE"
# Only the reviewed Dockerfile and wheel lock enter the build context.
# No project files, authorization SQL, credentials or host environment files.
build_dir="$(mktemp -d)"
cp -- Dockerfile.review-runtime "$build_dir/Dockerfile"
cp -- requirements-live.lock "$build_dir/requirements-live.lock"
timeout -k 10 300 docker --context default buildx build --builder default --load --platform "$PLATFORM" --pull   -t "$image" "$build_dir"
timeout 30 docker --context default volume create "$vol" >/dev/null
timeout 30 docker --context default volume create "$data" >/dev/null
timeout 30 docker --context default run --platform "$PLATFORM" -d --name "$db" --network none \
  -e POSTGRES_USER=probe -e POSTGRES_DB=probe -e POSTGRES_HOST_AUTH_METHOD=trust \
  -v "$vol:/var/run/postgresql" -v "$data:/var/lib/postgresql/data" \
  "$POSTGRES_IMAGE" -c listen_addresses='' >/dev/null
ready=0
for i in $(seq 1 60); do
  if timeout 5 docker --context default exec "$db" sh -c 'test "$(cat /proc/1/comm)" = postgres && pg_isready -h /var/run/postgresql -U probe -d probe' >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 1
done
[[ "$ready" == 1 ]] || { echo "Disposable database not ready" >&2; exit 1; }
timeout -k 10 240 docker --context default run --platform "$PLATFORM" --rm --name "$probe" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user 65534:65534 \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$vol:/probe-socket:ro" \
  -v "$PWD/local_postgres_probe.py:/probe/local_postgres_probe.py:ro" \
  -v "$PWD/dev_authz_rollback_runner.py:/probe/dev_authz_rollback_runner.py:ro" \
  "$image" python /probe/local_postgres_probe.py
