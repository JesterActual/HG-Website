# Step 50d.112 — candidate corrections to the Step 50d.109 local catalog compatibility harness

**HOLD for exact-head technical/security review and separate approval to execute.**
This candidate branch descends from the original local harness commit
`65c88448c618a4e24922502ea1aad8886d93da64`, based on reviewed PR #59
commit `b8306310571ceb8f98f7819030ddd8bd11a097f2`. Those original refs
and source remain unchanged. The candidate collector has narrowly scoped
Step 50d.112 query/validation corrections and new source/query hashes;
it is not the original reviewed collector and must be reviewed separately.
The rollback runner, original local probe, runtime Dockerfile, wheel lock
and synthetic fixture remain byte-identical. PR #52's separate reviewed
authorization SQL is not copied into the build, container, or fixture.
See [Step 50d.111 evidence and diagnosis](STEP_50D111_EVIDENCE.md).

## Test contract and limits

- The test uses only a fresh PostgreSQL 16.16 linux/amd64 database container
  pinned by the previously verified official manifest
  `sha256:da65aeb3d0418e47f1939a325595e6d33d2679ba09a8b52dbca501ce9f705f6`
  and the unchanged reviewed Python runtime Dockerfile and complete
  wheel-hash lock. No database or container is launched by CI. Registry and
  PyPI access are permitted only during reviewed image acquisition/build.
- Exactly 46 immutable structural statements are checked with the original
  collector's real row validation functions. Each statement gets a separate
  repeatable-read, read-only transaction, and success requires explicit
  rollback ACK and IDLE state. Query/shape failures may advance to the next
  key only after rollback; uncertain transaction state stops the probe.
  The per-query diagnostics are **not** treated as a coherent inventory.
- Only if all 46 query/shape diagnostics pass does a coherent new
  repeatable-read snapshot use the candidate collector's full structural
  contract. This can discover genuine catalog/privilege or deparser gating
  incompatibilities; failures are HOLD, not permission to loosen a guard.
- The fixture contains empty tables with only the required catalog names,
  roles without login, local enums, primary/FK/UNIQUE INCLUDE, CHECK
  single/multiple/no-column cases, identity sequence, partial/expression
  index, RLS policy, and WHEN trigger. Nothing is imported from DEV or
  production. No fixture rows are inserted. The exact-signature dummy RPC's
  entire body raises a fixed exception, has no authorization behavior and
  is never called. The default PUBLIC function privilege is revoked before
  any dummy is created; no EXECUTE privilege is expressly granted.
- Structural-only mode is the default approved mode. An explicitly
  separately approved `--approve-local-dummy-definition` acknowledgement
  can request the definition stage. This still requires a successful
  coherent structural receipt, original backend absence, a distinct fresh
  connection, the same inventory digest, exact expected dummy body in the
  fresh transaction, the original `approve_definition` guard, and matching
  definition OID/ACL/owner/config/fingerprint/body. Only the reviewed single
  definition query is permitted. No dummy invocation or authorization SQL.
- The exact candidate collector is loaded by file hash from an isolated Python
  runtime and the query-set digest verified. The DEV connector, TLS target
  validation, CLI, and evidence paths are never called or overridden. The
  local-only adapter uses a literal Unix socket path, fixed postgres login
  and database, exact version, read-only session settings, empty listener,
  Unix transport checks and disposable marker. It has no DSN, network host,
  credential input or environment-derived endpoint. No Supabase connection.

## Isolation and evidence

Run later only on the previously established trusted Windows Docker
Desktop/WSL2 Linux amd64 workstation. Use a clean detached checked-out
exact reviewed head from this branch and a quiet local Docker environment;
trust the local Docker CLI/daemon and filesystem, not merely the shape of
the endpoint. The wrapper checks Git file bytes (including staging copies),
pins, clean checkout, local default Unix socket and single-node running
default Docker builder. It rejects connection/build overrides and uses
a fresh private Docker CLI config to avoid Desktop credential-helper issues.
The temporary config is not a change to the usual Docker configuration.

The database and non-root Python client both use `--network none`. Neither
publishes a port; PostgreSQL has no TCP listener and host auth is reject.
They share only a uniquely named temporary Unix-socket volume; the client
mounts it read-only with a two-file, read-only source directory, no Docker
socket, no host repository or secret file, no capabilities and
`no-new-privileges`. The disposable data volume and generated client image
are uniquely named. Only the two pinned build inputs are copied into the
build context. The fixture is sent by stdin to the checked disposable
server and is not built into an image. Bootstrap DDL runs as that local
instance's postgres owner, not a DEV or application user.

Each original trusted backend must close and be independently observed
absent by exact PID/start/tag using a distinct read-only verifier and
bounded polling. The outer launcher independently reaps the client and
checks all compatibility session tags absent from the disposable database
before removing the database. Watchdog/timeout or abnormal exit is HOLD:
absence or container removal does not prove rollback ACK. Docker command
timeouts and exit/signal cleanup remove only the generated container/volume/
image names; independent listings confirm absence and private temporary
directory removal. Hard kill, daemon loss, host outage or uninterruptible
I/O can prevent verification. Preserve the suffix and inspect only those
resources; do not globally prune. Pinned base images and build cache may
remain for repeatability; unrelated resources are untouched.

Console evidence: per-query fixed key, row count and status, sanitized
failure category and collector line number, coherent inventory fingerprint,
optional dummy-definition fingerprint, rollback and independent absence/
Docker cleanup messages, and actual nonzero/zero exit. No raw catalogs,
function definitions, DSN, password or credential output is needed.
A structural-only pass is not a definition pass. A real local catalog
pass is not attestation of Supabase configuration, role policy,
production side effects, image integrity on an untrusted host or DEV
authorization readiness.

## Future invocation (not approved in Step 50d.112)

After a separate exact-head review and user execution approval, run only
the launcher from the clean local checkout using Bash. Replace
`<reviewed-commit>` with the exact approved commit. For structural-only:

```bash
bash tools/dev_authz/catalog_compat/run_local_catalog_compat.sh \
  --reviewed-head <reviewed-commit> --approve-local-catalog-compatibility
```

Only when separately approved for the dummy definition, append
`--approve-local-dummy-definition`. The second stage is withheld on any
failed query, structural contract, original-backend cleanup or digest/body
drift. Stop on HOLD; preserve the output and review before any change or
retry. Do not copy real SQL, load actual authorization function bodies,
grant EXECUTE, connect to Supabase, or deploy anything.

## Offline checks only

`bash -n` for the wrapper, Python compile-only checks, offline unittest
fixtures for all 46 query dispatches, acknowledgement and fixed socket
restriction, marker/version, negative query and rollback, coherent
structural receipt, real reviewed gate on fake rows, drift/body/result
rejection, and independent verifier/cleanup. No test invokes the launcher,
main entrypoint, Psycopg driver, Docker, psql, real SQL, or integration
harness. PostgreSQL-specific DDL, real catalog layouts, runtime image
accessibility and Docker isolation/cleanup are deliberately unverified
until the separate approved local test.

Local results for Step 50d.112: 23 mocked compatibility tests (14 original,
nine targeted) plus the existing 257 offline regressions. No integration
execution. CI for this branch runs only syntax checks and offline fixtures.
No merge. The new SQLSTATE/validation categories and acknowledged
rollback status help pinpoint a failed query without disclosing its
statement or catalog contents.
