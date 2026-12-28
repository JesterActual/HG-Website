#!/usr/bin/env bash
# Manual-only synthetic catalog compatibility. Never invoke in CI.
set -euo pipefail
umask 077
[[ $# -eq 3 || $# -eq 4 ]] && [[ "$1" == --reviewed-head && "$2" =~ ^[0-9a-f]{40}$ && "$3" == --approve-local-catalog-compatibility ]] || {
  echo "HOLD: exact reviewed head and local acknowledgement required" >&2; exit 2;
}
reviewed="$2"
args=(--approve-local-catalog-compatibility)
if [[ $# -eq 4 ]]; then
  [[ "$4" == --approve-local-dummy-definition ]] || { echo "HOLD: invalid separate definition acknowledgement" >&2; exit 2; }
  args+=(--approve-local-dummy-definition)
fi
cd "$(dirname "$0")/.."
root="$(git rev-parse --show-toplevel)"
[[ "$(pwd -P)" == "$root/tools/dev_authz" ]] || { echo "HOLD: unexpected checkout location" >&2; exit 1; }
[[ "$(git rev-parse HEAD)" == "$reviewed" && -z "$(git status --porcelain)" ]] || {
  echo "HOLD: reviewed clean checkout required" >&2; exit 1;
}
readonly POSTGRES_IMAGE='postgres@sha256:da65aeb3d0418e47f1939a325595e6d33d2679bba09a8b52dbca501ce9f705f6'
readonly PLATFORM='linux/amd64'
# Validate actual file bytes against the reviewed commit (not merely status).
for path in dev_readonly_preflight.py Dockerfile.review-runtime requirements-live.lock verify_local_builder.py \
    catalog_compat/run_local_catalog_compat.sh catalog_compat/local_catalog_compat.py catalog_compat/fixture.sql; do
  [[ -f "$path" && ! -L "$path" && "$(git hash-object --no-filters "$path")" == "$(git rev-parse "$reviewed:tools/dev_authz/$path")" ]] || {
    echo "HOLD: reviewed file identity mismatch" >&2; exit 1;
  }
done
printf '%s  %s\n' \
  ae048b584ca77580f7e2fbcda269541d248643fa4650b89126d21c9b6be3b1f2 dev_readonly_preflight.py \
  aa35593db58dd940b5644db360a629fc1c8e2ee031fa4460c1d615291e0d55cd Dockerfile.review-runtime \
  e1241b65be82b20333f796a1322d044a1fea70a54ae1fed0c4c68f8e491ed090 requirements-live.lock | sha256sum -c -
[[ "$(git rev-parse "$reviewed:tools/dev_authz/verify_local_builder.py")" == 4a1d27f3bd755ea7de816c68a909d0d7b2129152 ]] || {
  echo "HOLD: builder verifier mismatch" >&2; exit 1;
}
# No inherited remote daemon/builder, alternate CLI configuration or libpq
# overrides. Docker credentials from the user's permanent config are not read.
for var in DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_DEFAULT_PLATFORM DOCKER_API_VERSION DOCKER_CLI_PLUGIN_EXTRA_DIRS BUILDX_BUILDER BUILDX_CONFIG BUILDKIT_HOST DOCKER_BUILDKIT; do
  [[ -z "${!var:-}" ]] || { echo "HOLD: Docker override detected" >&2; exit 1; }
done
for bin in docker timeout python3 sha256sum git; do command -v "$bin" >/dev/null; done
suffix="$(python3 -I -c 'import uuid; print(uuid.uuid4().hex)')"
[[ "$suffix" =~ ^[0-9a-f]{32}$ ]]
db="hg-catalog-db-$suffix"
client="hg-catalog-client-$suffix"
socketvol="hg-catalog-socket-$suffix"
datavol="hg-catalog-data-$suffix"
image="hg-catalog-python:$suffix"
work="$(mktemp -d /tmp/hg-catalog-compat.XXXXXXXX)"
managed=0
# All daemon operations after this point use the local default context only.
d() { timeout -k 5 "$1" docker --context default "${@:2}"; }
cleanup() {
  local rc=$? failed=0 names
  trap - EXIT
  trap '' INT TERM
  if (( managed )); then
    d 30 rm -f "$client" "$db" >/dev/null 2>&1 || true
    d 30 volume rm "$socketvol" "$datavol" >/dev/null 2>&1 || true
    d 30 image rm "$image" >/dev/null 2>&1 || true
    if names="$(d 15 ps -a --format '{{.Names}}')"; then
      if grep -Fxq -e "$client" -e "$db" <<< "$names"; then failed=1; fi
    else failed=1; fi
    if names="$(d 15 volume ls --format '{{.Name}}')"; then
      if grep -Fxq -e "$socketvol" -e "$datavol" <<< "$names"; then failed=1; fi
    else failed=1; fi
    if names="$(d 15 image ls --format '{{.Repository}}:{{.Tag}}')"; then
      if grep -Fxq "$image" <<< "$names"; then failed=1; fi
    else failed=1; fi
  fi
  # Only the generated directory, never a repository or user configuration.
  chmod u+w "$work/client" 2>/dev/null || true
  rm -rf -- "$work" || failed=1
  [[ ! -e "$work" ]] || failed=1
  if (( failed )); then
    echo "HOLD: cleanup unverified; inspect only resource suffix $suffix" >&2
    exit 1
  fi
  if (( managed )); then echo "PASS named Docker resources absent (base images/build cache may remain)"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export DOCKER_CONFIG="$work/docker-config"
mkdir -m 0700 "$DOCKER_CONFIG"
printf '{"auths":{}}\n' > "$DOCKER_CONFIG/config.json"
[[ "$(timeout -k 5 15 docker context show)" == default ]] || { echo "HOLD: local default Docker context required" >&2; exit 1; }
endpoint="$(timeout -k 5 15 docker context inspect default --format '{{.Endpoints.docker.Host}}')"
[[ "$endpoint" == unix:///* && -S "${endpoint#unix://}" ]] || { echo "HOLD: local Unix Docker socket required" >&2; exit 1; }
[[ "$(d 15 info --format '{{.OSType}}|{{.Architecture}}')" == 'linux|x86_64' ]] || { echo "HOLD: Linux amd64 Docker engine required" >&2; exit 1; }
builder="$(LC_ALL=C d 25 buildx inspect default)"
printf '%s\n' "$builder" | python3 -I verify_local_builder.py "$endpoint"
# Confirm the random names were absent BEFORE enabling scoped cleanup.
names="$(d 15 ps -a --format '{{.Names}}')"
if grep -Fxq -e "$db" -e "$client" <<< "$names"; then exit 1; fi
names="$(d 15 volume ls --format '{{.Name}}')"
if grep -Fxq -e "$socketvol" -e "$datavol" <<< "$names"; then exit 1; fi
names="$(d 15 image ls --format '{{.Repository}}:{{.Tag}}')"
if grep -Fxq "$image" <<< "$names"; then exit 1; fi
managed=1
# Acquisition only: official digest and reviewed hash-locked wheels.
mkdir -m 0700 "$work/build" "$work/client"
cp -- Dockerfile.review-runtime "$work/build/Dockerfile"
cp -- requirements-live.lock "$work/build/requirements-live.lock"
cp -- dev_readonly_preflight.py catalog_compat/local_catalog_compat.py "$work/client/"
cp -- catalog_compat/fixture.sql "$work/fixture.sql"
chmod 0444 "$work/client/"*.py "$work/fixture.sql"
chmod 0555 "$work/client"
# Recheck staged bytes against the approved Git objects before any build/run.
for pair in "Dockerfile.review-runtime:$work/build/Dockerfile" \
    "requirements-live.lock:$work/build/requirements-live.lock" \
    "dev_readonly_preflight.py:$work/client/dev_readonly_preflight.py" \
    "catalog_compat/local_catalog_compat.py:$work/client/local_catalog_compat.py" \
    "catalog_compat/fixture.sql:$work/fixture.sql"; do
  path="${pair%%:*}"; staged="${pair#*:}"
  [[ "$(git hash-object --no-filters "$staged")" == "$(git rev-parse "$reviewed:tools/dev_authz/$path")" ]] || {
    echo "HOLD: staged file identity mismatch" >&2; exit 1;
  }
done
d 300 pull --platform "$PLATFORM" "$POSTGRES_IMAGE"
d 300 buildx build --builder default --load --platform "$PLATFORM" --pull -t "$image" "$work/build"
d 30 volume create "$socketvol" >/dev/null
d 30 volume create "$datavol" >/dev/null
# Synthetic bootstrap-only secret; no live credentials, no published port,
# no host data mount. Trust local Unix auth inside the disposable socket only.
d 30 create --platform "$PLATFORM" --name "$db" --network none \
  -e POSTGRES_USER=postgres -e POSTGRES_DB=postgres \
  -e "POSTGRES_PASSWORD=synthetic-$suffix" -e POSTGRES_HOST_AUTH_METHOD=reject \
  -e 'POSTGRES_INITDB_ARGS=--auth-local=trust --auth-host=reject' \
  --mount "type=volume,source=$socketvol,target=/var/run/postgresql" \
  --mount "type=volume,source=$datavol,target=/var/lib/postgresql/data" \
  "$POSTGRES_IMAGE" -c listen_addresses='' >/dev/null
inspect_isolated() {
  [[ "$(d 15 inspect --format '{{.HostConfig.NetworkMode}}|{{len .HostConfig.PortBindings}}|{{.HostConfig.Privileged}}' "$1")" == 'none|0|false' ]] || {
    echo "HOLD: container isolation mismatch" >&2; return 1;
  }
}
inspect_isolated "$db"
d 30 start "$db" >/dev/null
ready=0
for ((i=0;i<60;i++)); do
  if d 5 exec "$db" sh -c 'test "$(cat /proc/1/comm)" = postgres && pg_isready -h /var/run/postgresql -U postgres -d postgres' >/dev/null 2>&1; then ready=1; break; fi
  sleep 1
done
[[ "$ready" == 1 ]] || { echo "HOLD: disposable database not ready" >&2; exit 1; }
# Fixed bootstrap identity checked BEFORE sending the synthetic fixture.
guard="$(d 15 exec "$db" psql -X -qAt -v ON_ERROR_STOP=1 -h /var/run/postgresql -U postgres -d postgres -c "SELECT current_setting('server_version_num')||'|'||current_setting('listen_addresses')||'|'||(inet_server_addr() IS NULL)::text||'|'||(to_regclass('hg_local_compat.disposable_marker') IS NULL)::text")"
[[ "$guard" == '160016||true|true' ]] || { echo "HOLD: disposable PostgreSQL bootstrap identity mismatch" >&2; exit 1; }
# Only this reviewed synthetic DDL is provided to psql, never repository SQL.
d 45 exec -i "$db" psql -X -q -v ON_ERROR_STOP=1 -h /var/run/postgresql -U postgres -d postgres -f - < "$work/fixture.sql" >/dev/null
d 30 create --platform "$PLATFORM" --name "$client" --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
  --mount "type=volume,source=$socketvol,target=/probe-socket,readonly" \
  --mount "type=bind,source=$work/client,target=/probe,readonly" \
  "$image" python -I -B -u /probe/local_catalog_compat.py "${args[@]}" >/dev/null
inspect_isolated "$client"
[[ "$(d 15 inspect --format '{{.HostConfig.ReadonlyRootfs}}|{{.Config.User}}|{{json .HostConfig.CapDrop}}' "$client")" == 'true|65534:65534|["ALL"]' ]] || {
  echo "HOLD: unprivileged client isolation mismatch" >&2; exit 1;
}
# Bound total client execution; explicitly remove/reap before independent
# observation, even on timeout or a failed compatibility result.
rc=0
d 180 start -a "$client" || rc=$?
if (( rc == 0 )); then
  state="$(d 15 inspect --format '{{.State.Status}}|{{.State.ExitCode}}' "$client")"
  [[ "$state" == 'exited|0' ]] || rc=1
fi
d 30 rm -f "$client" >/dev/null
names="$(d 15 ps -a --format '{{.Names}}')"
if grep -Fxq "$client" <<< "$names"; then echo "HOLD: client still present" >&2; exit 1; fi
# Separate server-side observer includes every original and verifier tag,
# even if the Python client timed out before it could record exact identity.
absent=0
for ((i=0;i<10;i++)); do
  count="$(d 5 exec -e 'PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=1000 -c lock_timeout=500' "$db" psql -X -qAt -v ON_ERROR_STOP=1 -h /var/run/postgresql -U postgres -d postgres -c "SELECT current_setting('transaction_read_only')||'|'||count(*)::text FROM pg_catalog.pg_stat_activity WHERE application_name LIKE 'hg-preflight97-%'")" || break
  if [[ "$count" == 'on|0' ]]; then absent=1; break; fi
  sleep 1
done
[[ "$absent" == 1 ]] || { echo "HOLD: independent backend cleanup not verified" >&2; exit 1; }
echo "PASS independent server observer: all compatibility backend tags absent"
exit "$rc"
