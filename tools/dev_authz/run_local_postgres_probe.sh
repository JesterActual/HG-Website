#!/usr/bin/env bash
# Manual review-only harness. Requires Docker; never uses a remote database.
set -euo pipefail
cd "$(dirname "$0")"
if [[ "$(docker context show)" != default || -n "${DOCKER_HOST:-}" || -n "${DOCKER_CONTEXT:-}" ]]; then
  echo "Use the local default Docker context only" >&2; exit 1
fi
endpoint="$(docker context inspect default --format '{{.Endpoints.docker.Host}}')"
[[ "$endpoint" == unix://* ]] || { echo "Local Unix Docker endpoint required" >&2; exit 1; }
suffix="$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
db="hg-probe-db-$suffix"
vol="hg-probe-socket-$suffix"
data="hg-probe-data-$suffix"
image="hg-probe-python:$suffix"
cleanup() {
  docker rm -f "$db" >/dev/null 2>&1 || true
  docker volume rm "$vol" "$data" >/dev/null 2>&1 || true
  docker image rm "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Image acquisition/build may access public registries; runtime containers cannot.
docker pull postgres:16
docker build -t "$image" - <<'DOCKERFILE'
FROM python:3.12-slim
RUN pip install --no-cache-dir 'psycopg[binary]==3.2.9'
DOCKERFILE
docker volume create "$vol" >/dev/null
docker volume create "$data" >/dev/null
docker run -d --name "$db" --network none \
  -e POSTGRES_USER=probe -e POSTGRES_DB=probe -e POSTGRES_HOST_AUTH_METHOD=trust \
  -v "$vol:/var/run/postgresql" -v "$data:/var/lib/postgresql/data" \
  postgres:16 -c listen_addresses='' >/dev/null
ready=0
for i in $(seq 1 60); do
  # The official image uses a temporary server during initialization.
  # PID 1 must be the final postgres process before probing.
  if docker exec "$db" sh -c 'test "$(cat /proc/1/comm)" = postgres && pg_isready -h /var/run/postgresql -U probe -d probe' >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 1
done
[[ "$ready" == 1 ]] || { echo "Disposable database not ready" >&2; exit 1; }
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user 65534:65534 \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$vol:/probe-socket:ro" \
  -v "$PWD/local_postgres_probe.py:/probe/local_postgres_probe.py:ro" \
  -v "$PWD/dev_authz_rollback_runner.py:/probe/dev_authz_rollback_runner.py:ro" \
  "$image" python /probe/local_postgres_probe.py
