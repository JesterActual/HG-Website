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

## Step 50d.84 — worker, identity, snapshot and runtime hardening

Review-only. This supersedes the earlier worker protocol and snapshot
description for future execution. PR #52's exact SQL bytes and both approved
hashes are unchanged. No actual authorization SQL or local integration
harness has been run for this step.

- **F-83-01:** a private Linux AF_UNIX SOCK_SEQPACKET channel uses bounded,
  atomic JSON messages and an absolute monotonic deadline per phase. No
  child may connect before explicit parent START; EOF, invalid message or
  handshake timeout blocks it. After the mutation connection returns its
  backend identity, only the parent's separate MUTATE message permits the
  test transaction. Parent start/interruption handling closes control first,
  checks for a known PID even if start did not return normally, and defers
  INT/TERM while terminating/reaping a known worker. Timeout or uncertain
  cleanup is always failure; no automatic retry. No claim of guaranteed
  cleanup on SIGKILL, uninterruptible OS state, or host loss.
- **F-83-02:** the parent retains the server PID, UTC backend start timestamp,
  and session tag *before* releasing MUTATE. The backend PID is cross-checked
  against libpq. Before and after verifiers query for the tag OR the exact
  PID/start timestamp, so a mutable application-name change alone cannot
  hide a lingering test backend. The PID/start are safe session identifiers
  printed for independent operator inspection; no credentials or content
  fingerprints are printed. If mutation identity was not retained, execution
  cannot succeed; no MUTATE message was authorized.
- **F-83-03:** the server computes data digests and the function/ACL observation
  in one statement (one statement snapshot). The mutation path begins a
  REPEATABLE READ transaction and verifies its actual isolation level and
  a coherent snapshot against the independent preflight before executing
  the immutable test body. The boundary check and body share the transaction
  data snapshot; catalog changes and external side effects still require a
  reviewed quiet window. This is single-session rollback testing, not proof
  of concurrent READ COMMITTED application's behavior; serialization errors
  fail closed. The old isolated driver-only scenarios retain ordinary BEGIN.
- **F-83-04:** Dockerfile.review-runtime pins the independently verified
  linux/amd64 Python manifest and consumes the single existing
  requirements-live.lock. The recipe verifies the lock SHA-256 before a
  hash-enforced wheel-only install, runs pip check, and selects a non-root
  runtime. The local harness uses a temporary context containing exactly the
  Dockerfile and lock (no project files or credentials), verified default
  local builder, fixed platform, and network-none runtime containers. The
  live connector checks the baked lock bytes before importing Psycopg,
  then enforces the existing runtime versions. A baked lock is not a host
  or image attestation; require a trusted build, reviewed image ID/digest,
  and trusted local runtime before a separately approved live session.
  Do not use mutable tags or install packages during a live test. The recipe
  is prepared, not built or run in Step 50d.84.

### Expanded local regression (prepared, not executed)

The isolated synthetic probe still exercises all five prior scenarios. Its
expanded fixture uses only disposable unrelated tables, two NOLOGIN roles,
and a trivial dummy function (never invoked). Default PUBLIC EXECUTE on the
dummy is revoked in its local setup transaction; no EXECUTE grant is issued.
The SQL under PR #52 is never mounted or loaded. A fixed Unix socket, exact
PostgreSQL 16.16, network-none runtime, and absence of PG*/DEV DSN variables
remain mandatory.

The additional cases exercise real coherent row fingerprints including a
same-count update and restoration, dummy definition/ACL fingerprint and
effective denial, independent read-only mode (write must fail), PID/start
verification after changing a synthetic session tag, supervised success
and failure using distinct local connections/processes, and transaction
boundary drift rejection. The runtime recipe and exact driver checks are
also exercised by the local probe. Pure offline tests separately exercise
start interruption, withheld mutation authorization, malformed identities,
packet bounds, snapshot mismatch, watchdog timeout and forced child reaping
using harmless spawned workers with private local IPC only; no driver or
database is imported or connected in the real IPC tests.

Offline validation at Step 50d.84: 77 runner/worker/metadata tests and 11
builder-parser tests (88 total), Bash parse and Python compilation. The
existing offline CI invokes these tests with an empty DEV DSN. No dependency
installation, Docker build, container launch, integration harness execution,
authorization SQL execution, Supabase connection, grants, write activation
or production modification was performed. A new separately approved
technical/security review and local regression of the exact reviewed head
are required. Live metadata/preflight, actual RPC, trigger/external effect
review, quiet window and separate authorization remain mandatory.

The PR #52 artifact was independently rehashed as bytes (18,432 bytes):
Git blob `cd50eab19d42916991d23a4d03fe0d934988ea05` and SHA-256
`e9bb20ac49221123c344321bf2634936ac9135b93ed023b1e4b866ec717921f6`.
No runner invocation with the real artifact was necessary for this
static comparison.

## Step 50d.86 — precise negative evidence and connected watchdog preparation

Review only. Addresses the four Step 50d.85 findings; the revised probe has
not been run. The PR #52 SQL artifact, hashes, runtime lock, Dockerfile,
network-none isolation, builder selection and DEV execution gates are unchanged.

- **F-85-01:** a fixed allowlist distinguishes a verified negative test
  (`body_division_by_zero`, `summary_failed`, `summary_missing`,
  `summary_duplicate`, `transaction_entry_drift`) from any other failure.
  Recognition of SQLSTATE 22012 is confined to the test body/result stage;
  the worker must observe the aborted transaction (or open transaction for
  assertion failures), explicit ROLLBACK acknowledgement, IDLE, unchanged
  baseline and closed connection. The worker sends only the category, not
  driver text, credentials, rows or fingerprints. The supervisor accepts it
  only after the mutation handshake and clean worker exit. All such results
  are still failures in DEV mode; the synthetic tests require the exact
  expected category and independent contents/backend verification.
- **F-85-02:** replace the artificial boundary mismatch with a local-only
  committed same-count update made on an independent connection after the
  initial baseline and before BEGIN. The actual transaction snapshot must
  match the independently changed state and differ from the original. A
  test-only connection trace must show zero body submissions, acknowledged
  ROLLBACK, IDLE and closure. The independent change must remain visible
  after rollback (the runner rejects the mismatched post-baseline); restore
  the known fixture row separately and verify the original full fingerprint.
- **F-85-03:** prepare a local-only watchdog case using the normal
  START/READY/MUTATE gates, real transaction-entry snapshot and an
  uncommitted insert into the unrelated synthetic table. A private second
  socketpair carries a fixed marker only after INTRANS and the inserted row
  are observed in the worker's own transaction. The worker then deliberately
  stalls and ignores soft signals; the fixture parent uses a 12-second
  deadline and existing interrupt/terminate/kill escalation. Success of
  this *negative fixture* requires the distinct watchdog timeout, marker,
  retained backend identity, reaped worker, independent backend absence
  and matching contents/privilege snapshot. No ROLLBACK acknowledgement is
  claimed after forceful termination. The live watchdog limits are unchanged.
- **F-85-04:** preflight still rejects a present backend immediately. After
  the test, the read-only verifier accepts a fresh zero count within an
  8-second observation window, polling at most every 250 ms when presence
  is observed. Every query must start/end IDLE; malformed results, errors,
  or a late observation fail closed. Server statement and overall worker
  deadlines separately bound a stalled query; the observation window is not
  a promise that a blocked query returns within eight seconds. There is no
  database termination command or automatic mutation retry.

Offline validation: 93 runner/worker/metadata tests (including harmless
private-IPC spawned workers) plus 11 builder-parser fixtures, **104 total**;
Bash syntax parsing and five Python compilations. No Docker build, container
start, probe execution, authorization SQL execution, driver installation,
Supabase connection, EXECUTE grant, administrative write activation, or
production modification. The new real database cases and image runtime
require separate approval and local evidence; no hard-kill rollback ACK or
guarantee of nontransactional side-effect rollback is implied.

## Step 50d.89 — reviewed runtime lock accessibility (offline correction)

The Step 50d.88 operator regression at reviewed head
`97b298348c39cfba9f230c80b2b0a39d845f4f59` built the locked image and
installed the hash-verified wheels; the root build-stage hash check and
pip check passed. The runtime stopped during initial fixture setup, before
the probe's first fixture connection, at `Reviewed runtime lock missing`.
The previous exception handler used that message for every OSError,
including permission failures. The exact filesystem cause was not captured:
the former recipe relied on implicit directory creation during COPY of a
0444 file, and never checked access with the eventual unprivileged identity.

The correction explicitly creates the root-owned 0755 lock directory before
COPY, explicitly sets the lock owner to 0:0 and mode to 0444, and adds a final
fail-closed build-stage check **after** USER 65534:65534. The gate checks
effective UID:GID, /opt traversal and non-writability, expected directory/file
ownership and modes, directory traversal, lock readability/non-writability
and the exact SHA-256 again as the unprivileged identity. The root-stage hash
check and hash-locked binary-wheel install remain. A failed gate stops the
build before the harness creates database resources. The runtime independently
reads and hashes the same path on connection preparation; no host lock mount,
privilege elevation, alternate path or hash bypass is introduced.

Fixed, sanitized diagnostics now differentiate a missing lock, denied access,
other read failures and byte mismatch. The DEV connection helper preserves
the fixed lock category while retaining generic handling of unexpected
runtime errors; the supervised worker still reports generic failure and never
transmits filesystem or driver error text. Driver import/connection cannot
proceed after a failed lock check.

Offline validation: 99 runner/worker/metadata tests plus 11 builder-parser
fixtures (110 total), Bash parse, five Python compilations, and parse-only
checks of all three Dockerfile RUN shell instructions. New tests cover recipe
ordering, the unprivileged gate and exact hash, missing/denied/other read
errors, and rejection before driver verification/connection. Lock bytes,
Python and PostgreSQL image manifest digests, wheel hashes, the probe shell,
synthetic probe source and the separately reviewed PR #52 SQL artifact are
unchanged. No image build, container launch, integration harness execution,
authorization SQL execution, Supabase access, grants, administrative writes
or production modification occurred in Step 50d.89. The actual runtime
permission fix is pending a separately approved local build and complete
expanded regression at the next exact reviewed head.
