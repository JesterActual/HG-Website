# Step 50d.64 — DEV rollback runner (offline review)

**Status: review-only. No Supabase SQL execution or production changes.**

This directory holds the fail-closed test runner and fake-connection unit tests for PR #52. The runner validates the exact reviewed SQL Git blob by default and refuses to connect to a database unless separate execution approval flags and the correct HostileGround-DEV connection configuration are provided.

Run the **offline-only** unit tests:

```sh
cd tools/dev_authz
python -m unittest -v test_dev_authz_rollback_runner.py
```

No SQL has been executed against Supabase. The 14 offline tests use fake connections and check cleanup after success, SQL errors, rollback failures, assertion failures, baseline mismatches, and unsafe connection settings. Fake tests are not proof of real Psycopg execution, PostgreSQL syntax, JWT security, or concurrent requests.

**Do not** run the database execution mode as part of this PR. Do not enable administrative writes or grant EXECUTE to application roles. Keep PR #52 unmerged and production unchanged. The full technical review and original locally tested artifact are in the Step 50d.64 review package.
The dedicated GitHub Actions workflow (`DEV rollback runner offline tests`) runs only Python syntax checks and fake-connection tests. It contains no database credential, no live execution flag and no remote SQL step. The runner rejects unexpected libpq parameters and inherited `PG*` environment options; a separate approval is required before any live run.


## Step 50d.69 — offline result-set compatibility tests

Ten additional simulated cursor tests cover multi-result statement streams (including
statements without row results), summary placement, missing/duplicate/malformed summaries,
and errors from `nextset()` or `fetchall()`. They assert that cleanup sends
`ROLLBACK`, closes the connection, and checks baseline counts even when the
driver-shaped cursor fails. The existing GitHub workflow runs these alongside the
original 14 fake-connection tests, without a DSN or live database.

**Important limitations:** These tests model a Psycopg-like cursor contract, but
do not install or exercise a pinned Psycopg build. They do not establish PostgreSQL
protocol compatibility, SQL syntax correctness, server-side rollback completion,
signed JWT behavior, or absence of nontransactional side effects (including sequence
advancement). A real driver probe and full DEV execution require separate review and
explicit authorization. PR #52 remains unmerged and no database permissions or flags
should be changed as part of this testing-only PR.

## Step 50d.82 — strengthened DEV rollback execution controls (review-only)

The PR #52 SQL artifact is unchanged. The runner now checks both its Git blob
and independently calculated SHA-256, requires a separately reviewed live
RPC fingerprint, and refuses live mode unless the existing approval/project
flags, explicit DEV preflight confirmation, and sequence-side-effect
acknowledgement are supplied. No live execution is authorized by this change.

- **F-81-01:** check libpq transaction state before BEGIN, after BEGIN and result
  draining, then require the ROLLBACK command acknowledgement, IDLE state,
  post-read IDLE state and confirmed connection closure. SQL errors still
  trigger a fresh ROLLBACK. Any uncertain cleanup is a failure.
- **F-81-02:** DEV mode compares counts and ordered SHA-256 row-set fingerprints
  of ten fixed tables (users, sessions, MFA factors, role grants, overrides,
  revisions, audit events, catalog, role defaults, member profiles). The
  database returns only counts and hashes, not source rows; hashes remain
  in local process memory and are not printed. Baseline and postcheck each
  use a separate read-only connection/process, in addition to the test
  connection's own pre/post snapshots. A changed count, same-count content
  change, missing/malformed snapshot, or drift before BEGIN blocks success.
- **F-81-03:** live connection setup requires CPython 3.12.16 on Linux x86_64,
  Psycopg and psycopg-binary 3.2.9 (binary implementation), libpq 17.5
  (170005), typing-extensions 4.15.0. See `requirements-live.lock` and
  the already verified Python image digest and wheel details in LOCAL_PROBE.md.
  Install only the reviewed hash-locked wheels in a trusted isolated
  environment; runtime metadata alone cannot attest installed bytes.
- **F-81-04:** direct DEV host, port, database, postgres user, verify-full TLS
  and permitted DSN settings remain mandatory; GSS encryption is disabled
  to avoid silently substituting it for TLS. A fixed operator-independent
  application name and fixed connection options are set by the runner.
  Server settings are checked (5s connect, 35s statement, 3s lock,
  45s idle-in-transaction; UTC, ISO/YMD and explicit search path).
  Read-only verification sessions enforce transaction_read_only=on.
  Parent process watchdogs bound the before/test/after result waits to
  50/180/50 seconds, with up to 5 seconds each for interrupt, terminate,
  and kill escalation, plus bounded exit waits. An interrupted/expired
  test remains failed even if the subsequent independent verification
  succeeds. Hard termination is not proof of rollback. The after session
  checks the unique mutation backend tag is absent, and a failed or
  incomplete postcheck requires independent operator inspection, never
  an automatic retry. A hard kill of the parent or machine loss can
  prevent local cleanup; no guaranteed end-to-end wall-clock claim.
- **F-81-05:** every snapshot checks the intended RPC is SECURITY DEFINER,
  current/session users are postgres, anon/authenticated lack effective
  EXECUTE, and PUBLIC lacks EXECUTE (including default ACL). The SHA-256
  of function definition, owner, configuration and ACL must match the
  independently reviewed preflight fingerprint and remain unchanged.
  This is not verification of every database object or privilege.

### Operational gates (future, separately authorized)

Do not submit the SQL to a SQL editor or migration tool. Before a future
live-run approval, arrange a quiet DEV window (including background jobs
and session updates), verify the exact PR #52 blob, trusted runtime and
CA/DNS/project isolation, confirm the installed function and schema
against reviewed definitions, review triggers/functions/webhooks/other
nontransactional effects on all affected tables, and independently
review the RPC fingerprint using the exact PRIVILEGE_SQL expression in
the runner. Do not discover or trust a fingerprint merely from the
mutation run itself. Confirm administrative writes stay disabled and
EXECUTE is not exposed to application roles. The runner has no ability
to attest the full deployed configuration. Keep credentials out of
command lines, logs, repository, and screenshots.

The preflight must be separately approved; no procedure here authorizes
a Supabase connection. The execution mode additionally needs explicit
`--confirmed-dev-preflight`, `--acknowledge-sequence-side-effects` and
`--expected-rpc-fingerprint` inputs in addition to the prior flags; a
reviewed fingerprint is deliberately not embedded before live metadata
review. Never set flags just to bypass a safety gate. PostgreSQL sequence
advances and any external trigger effects are not undone by rollback.
Equal table digests cannot detect transient effects or changes outside
the listed tables. Full-table hashing is intended only for small, quiet
DEV data volumes and may fail safely on timeout.

The original synthetic Docker probe still exercises run_session using
its synthetic row counts plus independent row-content checks; it does
not mount or execute PR #52 or exercise connection to DEV. Because the
shared runner changed, a new separately approved local synthetic
regression (including real transaction-state and ROLLBACK acknowledgement
compatibility) is required before live readiness. The new fingerprint
queries, independent read-only connections, timeout supervision and
live driver gates are offline simulated only in this step.

Offline validation: 58 fake-connection/worker and metadata tests plus
11 builder text-fixture tests (69 total); Bash parse and five Python
compilations. The exact PR #52 SQL passed the offline-only artifact
validation using both hashes. No driver installation, Docker execution,
authorization SQL execution, Supabase connection, grants, write activation
or production change was performed.
