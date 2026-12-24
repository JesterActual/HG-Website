# Step 50d.74 — disposable PostgreSQL driver probe

Review only. No automatic CI execution. Do not run until separately approved.

Requires a trusted local Linux Docker daemon, Bash, GNU timeout and Python 3.
The manual command is `bash tools/dev_authz/run_local_postgres_probe.sh --approve-local-synthetic-probe`.
Before execution, independently review and supply HG_PROBE_POSTGRES_IMAGE
(postgres@sha256:...), HG_PROBE_PYTHON_IMAGE (python@sha256:...),
HG_PROBE_PSYCOPG_SHA256 and HG_PROBE_BINARY_SHA256 (wheel SHA-256 hashes for
Psycopg 3.2.9 and psycopg-binary 3.2.9 on the selected platform).
No default digests or hashes are provided: actual values remain to be verified.
The build requires hashes for all dependencies and fails if any are missing.
Review platform-specific transitive dependencies before execution.
Record image digests, platform, server and libpq versions in the run report.

Both runtime containers use --network none and a dedicated Unix socket volume;
no ports are published. Only the baseline query is patched to refer to a synthetic
table. No authorization SQL file is mounted, loaded or executed. No Supabase
credentials are supplied. Registry access is needed for acquisition/build only.
Individual Docker operations and the client run have time limits.
Cleanup checks named containers, volumes and generated image tag for absence.
Base images and build cache may remain. Daemon failure, asynchronous build
completion or forced termination may require manual inspection; do not claim
cleanup verified when the daemon cannot be queried.

Five scenarios: successful multi-result handling, SQL error, failed summary,
missing summary and duplicate summary. Independent row-content checks follow each.
This is not a test of authorization SQL, JWTs, permissions, Supabase configuration
or nontransactional effects. The driver and environment remain unvalidated at runtime.
Keep PR #52 and PR #57 unmerged pending separate approval.
