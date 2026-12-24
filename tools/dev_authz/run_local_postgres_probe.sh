#!/usr/bin/env bash
# Manual review-only harness. No default mutable dependencies.
set -euo pipefail
[[ $# == 1 && "$1" == --approve-local-synthetic-probe ]] || { echo "Explicit local probe acknowledgement required" >&2; exit 2; }
cd "$(dirname "$0")"
# Reviewed values must be supplied separately; no fallback to tags.
: "${HG_PROBE_POSTGRES_IMAGE:?Reviewed postgres digest required}"
: "${HG_PROBE_PYTHON_IMAGE:?Reviewed python digest required}"
: "${HG_PROBE_PSYCOPG_SHA256:?Reviewed psycopg wheel hash required}"
: "${HG_PROBE_BINARY_SHA256:?Reviewed psycopg-binary wheel hash required}"
[[ "$HG_PROBE_POSTGRES_IMAGE" =~ ^postgres@sha256:[a-f0-9]{64}$ && "$HG_PROBE_PYTHON_IMAGE" =~ ^python@sha256:[a-f0-9]{64}$ ]] || exit 2
[[ "$HG_PROBE_PSYCOPG_SHA256" =~ ^[a-f0-9]{64}$ && "$HG_PROBE_BINARY_SHA256" =~ ^[a-f0-9]{64}$ ]] || exit 2
command -v timeout >/dev/null
if [[ "$(timeout 15 docker context show)" != default || -n "${DOCKER_HOST:-}" || -n "${DOCKER_CONTEXT:-}" ]]; then
  echo "Use the local default Docker context only" >&2; exit 1
fi
endpoint="$(timeout 15 docker context inspect default --format '{{.Endpoints.docker.Host}}')"
[[ "$endpoint" == unix://* ]] || { echo "Local Unix Docker endpoint required" >&2; exit 1; }
suffix="$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
db="hg-probe-db-$suffix"
probe="hg-probe-client-$suffix"
vol="hg-probe-socket-$suffix"
data="hg-probe-data-$suffix"
image="hg-probe-python:$suffix"
cleanup() {
  local rc=$? failed=0 remaining
  trap - EXIT
  trap '' INT TERM
  timeout 30 docker rm -f "$probe" "$db" >/dev/null 2>&1 || true
  timeout 30 docker volume rm "$vol" "$data" >/dev/null 2>&1 || true
  timeout 30 docker image rm "$image" >/dev/null 2>&1 || true
  remaining="$(timeout 15 docker ps -a --format '{{.Names}}')" || failed=1
  if grep -Fxq -e "$db" -e "$probe" <<< "$remaining"; then failed=1; fi
  remaining="$(timeout 15 docker volume ls --format '{{.Name}}')" || failed=1
  if grep -Fxq -e "$vol" -e "$data" <<< "$remaining"; then failed=1; fi
  remaining="$(timeout 15 docker image ls --format '{{.Repository}}:{{.Tag}}')" || failed=1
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
timeout -k 10 300 docker pull "$HG_PROBE_POSTGRES_IMAGE"
timeout -k 10 300 docker build --pull --build-arg BASE="$HG_PROBE_PYTHON_IMAGE" \
  --build-arg PURE_HASH="$HG_PROBE_PSYCOPG_SHA256" --build-arg BINARY_HASH="$HG_PROBE_BINARY_SHA256" \
  -t "$image" - <<'DOCKERFILE'
ARG BASE
FROM ${BASE}
ARG PURE_HASH
ARG BINARY_HASH
RUN printf 'psycopg==3.2.9 --hash=sha256:%s\npsycopg-binary==3.2.9 --hash=sha256:%s\n' "$PURE_HASH" "$BINARY_HASH" > /tmp/probe-requirements.txt && pip install --no-cache-dir --only-binary=:all: --require-hashes -r /tmp/probe-requirements.txt
DOCKERFILE
timeout 30 docker volume create "$vol" >/dev/null
timeout 30 docker volume create "$data" >/dev/null
timeout 30 docker run -d --name "$db" --network none \
  -e POSTGRES_USER=probe -e POSTGRES_DB=probe -e POSTGRES_HOST_AUTH_METHOD=trust \
  -v "$vol:/var/run/postgresql" -v "$data:/var/lib/postgresql/data" \
  "$HG_PROBE_POSTGRES_IMAGE" -c listen_addresses='' >/dev/null
ready=0
for i in $(seq 1 60); do
  if timeout 5 docker exec "$db" sh -c 'test "$(cat /proc/1/comm)" = postgres && pg_isready -h /var/run/postgresql -U probe -d probe' >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 1
done
[[ "$ready" == 1 ]] || { echo "Disposable database not ready" >&2; exit 1; }
timeout -k 10 120 docker run --rm --name "$probe" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user 65534:65534 \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$vol:/probe-socket:ro" \
  -v "$PWD/local_postgres_probe.py:/probe/local_postgres_probe.py:ro" \
  -v "$PWD/dev_authz_rollback_runner.py:/probe/dev_authz_rollback_runner.py:ro" \
  "$image" python /probe/local_postgres_probe.py
