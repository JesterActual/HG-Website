# Step 50d.72 — disposable PostgreSQL driver probe

Review only. No automatic CI execution is configured. Do not run until separately approved.

Requires a trusted local Linux Docker daemon, Bash and Python 3. The manual command
is `bash tools/dev_authz/run_local_postgres_probe.sh`. It builds a Python image
with psycopg[binary]==3.2.9, starts a disposable PostgreSQL 16 instance and runs
three synthetic scenarios using the existing runner's run_session function.
Only the baseline query is patched to refer to a synthetic table. No authorization
SQL file is mounted, loaded or executed. No Supabase credentials are supplied.
Both runtime containers use --network none; communication uses a dedicated Unix
socket volume. No host ports are published. Image acquisition and dependency
installation require registry access before runtime. Cleanup is attempted on exit;
if the daemon fails or the shell is forcibly killed, inspect and remove only the
uniquely named hg-probe resources from that invocation.

Expected: successful multi-result handling; rejected SQL error and failed summary;
all connections closed; independent row-content checks confirm rollback.
The probe does not validate real authorization SQL, JWTs, permissions, Supabase
configuration, or nontransactional effects. PostgreSQL and Python image tags are
major/minor pins, not immutable digests; record actual image digests and server/libpq
versions during execution. The driver pin is proposed, not yet validated. No
production or DEV changes are authorized. Keep PR #52 unmerged.
