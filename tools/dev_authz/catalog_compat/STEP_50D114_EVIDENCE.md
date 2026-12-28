# Step 50d.114 — structural compatibility PASS / Step 50d.115 definition-stage readiness

Recorded 2026-12-28 (America/Chicago).

**Decision:** PASS for the completed isolated structural-only regression.
Ready for a separately approved, isolated dummy-function definition
compatibility test at the same exact candidate commit, subject to repeating
all runtime, isolation, structural, receipt and cleanup gates. No actual
definition-stage execution is approved by this record. Neither DEV
collection nor authorization SQL testing is authorized.

## Provenance and preserved artifacts

- Operator's trusted Windows Docker Desktop / Ubuntu WSL2 environment,
  clean detached checkout of branch
  `test/step-50d112-catalog-compat-corrections`, commit
  [a701b95df3a202aba530fb22cf5b0156129be860](https://github.com/JesterActual/HG-Website/commit/a701b95df3a202aba530fb22cf5b0156129be860).
- Evidence source: four operator-supplied screenshots (checkout,
  preflight, harness outcome, independent Docker/Git postflight).
  Workstation log basename: `hg-step-50d114.NFfBy1.log`. Keep the
  original log and screenshots. This transcription is not the raw log
  and does not independently attest host integrity or log bytes.
- The original compatibility branch still points to
  `65c88448c618a4e24922502ea1aad8886d93da64`. Retain
  [Step 50d.111 failure evidence](STEP_50D111_EVIDENCE.md) unchanged.
- PR #59 remains open/draft/unmerged into dev at
  `b8306310571ceb8f98f7819030ddd8bd11a097f2`.
  Original collector Git blob `518d9a356c83096cd8643c899419437bb47e6000`.
  Candidate collector Git blob `4b22f58840be3dfbdbd7c2c8fb804ae82c7c7a9b`
  is separately reviewed, not silently substituted into PR #59.
- PR #52 remains open/draft/unmerged into dev at
  `78cba1f6b6dfd7c49544723d5ed56a8f4992d1f6`.
  Its `docs/sql/tests/step-50d62-authz-rollback-tests.sql` Git blob
  remains `cd50eab19d42916991d23a4d03fe0d934988ea05`.
  Reviewed SHA-256 from prior artifact review:
  `e9bb20ac49221123c344321bf2634936ac9135b93ed023b1e4b866ec717921f6`.
  This SQL is not in the compatibility fixture/build context.
- GitHub dev `ea05fc555d1b81e80cfbed75f7df1eee96524482` and main
  `751dd9871db06f3196decdfe4a94e5eb487de85e` as observed before evidence
  publication. Evidence is a separate documentation-only child commit;
  no candidate or original reviewed ref is advanced.

## Reviewed preflight and immutable dependencies

Operator output: exact checkout/Bash syntax PASS; default local builder
PASS; Unix socket `unix:///var/run/docker.sock`; Linux x86_64 engine;
empty container and volume inventories; all three file hash checks OK.
The successful harness outcome entails its configured local identity,
runtime and reviewed file-byte gates completed without HOLD. The
screenshots do not include every earlier image acquisition/build line.

| Reviewed pin | Value |
|---|---|
| Candidate collector SHA-256 | `ae048b584ca77580f7e2fbcda269541d248643fa4650b89126d21c9b6be3b1f2` |
| Fixed query manifest SHA-256 | `10934a9b8599f3d0aa270087393c33079178c373aa7dd31aa0de74aabdaf77b3` |
| Runtime Dockerfile SHA-256 | `aa35593db58dd940b5644db360a629fc1c8e2ee031fa4460c1d615291e0d55cd` |
| Wheel lock SHA-256 | `e1241b65be82b20333f796a1322d044a1fea70a54ae1fed0c4c68f8e491ed090` |
| PostgreSQL 16.16 amd64 manifest | `sha256:da65aeb3d0418e47f1939a325595e6d33d2679bba09a8b52dbca501ce9f705f6` |
| Python amd64 manifest | `sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7` |

Runtime enforcement: CPython 3.12.16, Linux x86_64, isolated interpreter,
UID/GID 65534, root-owned non-writable lock (0444) and traversable parent
directory (0755), lock hash, psycopg/psycopg-binary 3.2.9, binary libpq
170005, typing-extensions 4.15.0. Complete wheel hashes are in the unchanged
lock; build checks pip dependencies. The reviewed runtime, lock, fixture
and previous offline tests have identical Git blobs to the original
compatibility branch.

## Individual structural results

Every row below is the operator's reported diagnostic result, each in
its own repeatable-read, read-only transaction. Each explicitly reported
acknowledged rollback. These independent diagnostics are not themselves
the coherent snapshot.

| ID | Structural query | Rows | Result | Rollback |
|---:|---|---:|---|---|
| 1 | `rpc` | 1 | PASS | Acknowledged |
| 2 | `schema_acl` | 3 | PASS | Acknowledged |
| 3 | `rpc_acl` | 1 | PASS | Acknowledged |
| 4 | `roles` | 19 | PASS | Acknowledged |
| 5 | `server_version` | 1 | PASS | Acknowledged |
| 6 | `role_paths` | 361 | PASS | Acknowledged |
| 7 | `database` | 1 | PASS | Acknowledged |
| 8 | `graph_counts` | 1 | PASS | Acknowledged |
| 9 | `memberships` | 3 | PASS | Acknowledged |
| 10 | `relations` | 10 | PASS | Acknowledged |
| 11 | `columns` | 53 | PASS | Acknowledged |
| 12 | `types` | 639 | PASS | Acknowledged |
| 13 | `casts` | 229 | PASS | Acknowledged |
| 14 | `routine_catalog` | 3302 | PASS | Acknowledged |
| 15 | `relation_catalog` | 448 | PASS | Acknowledged |
| 16 | `namespaces` | 7 | PASS | Acknowledged |
| 17 | `languages` | 4 | PASS | Acknowledged |
| 18 | `enums` | 3 | PASS | Acknowledged |
| 19 | `constraints` | 13 | PASS | Acknowledged |
| 20 | `indexes` | 9 | PASS | Acknowledged |
| 21 | `index_catalog` | 180 | PASS | Acknowledged |
| 22 | `dependency_columns` | 53 | PASS | Acknowledged |
| 23 | `triggers` | 9 | PASS | Acknowledged |
| 24 | `rules` | 0 | PASS | Acknowledged |
| 25 | `policies` | 1 | PASS | Acknowledged |
| 26 | `routines` | 8 | PASS | Acknowledged |
| 27 | `event_triggers` | 0 | PASS | Acknowledged |
| 28 | `inheritance` | 0 | PASS | Acknowledged |
| 29 | `dependencies` | 1819 | PASS | Acknowledged |
| 30 | `shared_dependencies` | 0 | PASS | Acknowledged |
| 31 | `extensions` | 1 | PASS | Acknowledged |
| 32 | `foreign_servers` | 0 | PASS | Acknowledged |
| 33 | `foreign_tables` | 0 | PASS | Acknowledged |
| 34 | `preload` | 1 | PASS | Acknowledged |
| 35 | `publications` | 0 | PASS | Acknowledged |
| 36 | `publication_relations` | 0 | PASS | Acknowledged |
| 37 | `publication_schemas` | 0 | PASS | Acknowledged |
| 38 | `subscriptions` | 0 | PASS | Acknowledged |
| 39 | `target_acl` | 91 | PASS | Acknowledged |
| 40 | `target_acl_counts` | 73 | PASS | Acknowledged |
| 41 | `table_rights` | 190 | PASS | Acknowledged |
| 42 | `column_rights` | 1007 | PASS | Acknowledged |
| 43 | `sequences` | 1 | PASS | Acknowledged |
| 44 | `sequence_catalog` | 1 | PASS | Acknowledged |
| 45 | `catalog_ids` | 18 | PASS | Acknowledged |
| 46 | `activity` | 0 | PASS | Acknowledged |

- **46/46 PASS**, zero HOLD diagnostics.
- **PASS coherent structural contract; rollback acknowledged** in a new
  separate repeatable-read, read-only transaction.
- Synthetic inventory SHA-256:
  `a98e5371a30a4f6b9fd2d6fe9e3efed660ed3ae35af7ba2b17f9e439a349bd8a`.
- The inventory receipt excludes activity by design; a later run must
  obtain its own fresh receipt, not assume stable fixture OIDs across
  separately created databases.
- `Definition stage withheld: separate acknowledgement absent`.
  No separately gated `pg_get_functiondef` request was made. The structural
  registry does contain raw catalog routine metadata used internally for
  exact harmless-fixture checks, but no definition text was printed.

## Resolution of F-111-01 through F-111-03

| Finding | Original HOLD | Corrected result | Integrity retained |
|---|---|---|---|
| F-111-01 | dependencies / result_invalid | 1,819 rows PASS | Only full seven-field physical dependency-row multiplicity is allowed; raw counts and receipts retain every row; relationship validation remains mandatory. |
| F-111-02 | target_acl / query_failed | 91 rows PASS | Native column ACL fallback for NULL attributes only; explicit ACLs retained. |
| F-111-03 | target_acl_counts / query_failed | 73 rows PASS | Same native column ACL fallback with independent counts and effective rights/grant-option reconciliation. |

All three observed failures are resolved for this synthetic PG16.16
fixture; coherent validation also passed. Source-supported diagnosis
remains in the earlier evidence file. The former run did not record an
exact offending duplicate tuple or actual SQLSTATE, so this result does
not retrospectively establish either. The new bounded diagnostic detail
and SQLSTATE sanitizer were covered offline, not exercised by any failing
query in this successful run. Two libpq warnings indicated that the
explicit `/dev/null` passfile is not a plain file; no credential fallback
or failed identity check was reported. Do not change the passfile to a
real credential file or suppress safety checks to hide the warning.

## Independent cleanup and exit evidence

Harness reports, in order:

- PASS independent exact backend absence; verifier closed.
- Definition stage withheld: separate acknowledgement absent.
- PASS local catalog compatibility (requested stages only).
- PASS independent server observer: all compatibility backend tags absent.
- PASS named Docker resources absent (base images/build cache may remain).
- Harness exit code 0; log recording exit code 0.

Independent operator postflight: zero containers (including stopped
containers), zero volumes; unchanged five image references/IDs and only
the three original default networks:

| Pre-existing image | Short ID |
|---|---|
| adobe/s3mock:5.2.3 | ab01a6946750 |
| motoserver/moto:5.2.3 | 91fd602a21f4 |
| odin-r2-synthetic-verifier:latest | eceb6f7d5f6b |
| postgres:18-bookworm | d010eedf02d9 |
| Pinned PostgreSQL 16.16 digest (above) | da65aeb3d041 |

| Default network | ID |
|---|---|
| bridge | 16a2ef9534f5 |
| host | e124e011281d |
| none | f4c33c9b9863 |

Postflight HEAD still exactly a701b95df3a202aba530fb22cf5b0156129be860;
empty Git status. No unrelated ODIN or other resource cleanup requested.
Build cache may remain. The success case does not exercise a forced
watchdog expiry or demonstrate recovery from host/daemon loss.

## Step 50d.115 offline technical/security review

Reviewed the exact candidate adapter, launcher, fixture, collector
registries and definition guard, runtime/lock, earlier evidence, and
offline tests. Verified 20 locally available reviewed files by Git blob
hash against GitHub's exact candidate tree. No Docker or live SQL used
in this review.

| Gate | Offline decision | Reviewed enforcement |
|---|---|---|
| Authorization boundary | PASS | Exact local approval flag and separate dummy definition flag. Structural-only approval cannot request the definition query. |
| Trusted host and immutable inputs | PASS | Clean exact HEAD; actual source and staged-byte checks; source/query SHA checks; pinned linux/amd64 manifests, wheel-only hashes, non-root lock check. |
| Connection isolation | PASS | Local default Unix Docker socket/builder, no remote overrides, private temporary CLI config, separate network-none server/client, no ports/TCP, fixed socket and exact PG16.16 identity/marker. Client non-root, read-only mounts/rootfs, no capabilities, no-new-privileges; no live DSN or secrets. |
| Disposable fixture | PASS | Empty synthetic tables and local roles; exact-signature stub whose entire body raises a fixed exception; default PUBLIC EXECUTE revoked before dummy creation; explicit revocation for named roles. No invocation, authorization SQL, grants or imported operational schema/data. Local postgres fixture owner is not a DEV principal. |
| Structural prerequisite | PASS | All 46 fixed structural diagnostics plus coherent inventory; explicit rollback and independent exact backend absence precede any optional definition stage. |
| Fresh snapshot and integrity | PASS | Fresh tagged connection, repeated complete structural collection in one repeatable-read/read-only transaction, exact dummy raw body, digest equality against the receipt from that same run, full contract and privilege/dependency reconciliation. Drift blocks the definition query. |
| Deparser guard | PASS (static/mocked) | Exact RPC signature/OID/declaration, five restricted NULL defaults, trusted expected language and pinned built-in declaration types/internal I/O routines, no SQL-body AST or alternate binary. Single fixed `rpc_definition` query via connection-bound internal gate; never invokes dummy or arbitrary deparsers. |
| Result reconciliation | PASS (static/mocked) | Exactly one row; matching OID, owner, config, ACL and expected harmless body; server-calculated SHA-256 of canonical definition/owner/config/ACL; fingerprint format checked. Only fingerprint/status output, no raw definition. |
| Transaction and failure closure | PASS (static/mocked) | Explicit BEGIN, state/identity/read-only/isolation verification, explicit ROLLBACK ACK and IDLE; failure blocks continuation; 5s connection, 35s statement, 3s lock, 45s idle-transaction limits; tighter verifier timeouts; 180s bounded client attach plus explicit reap and separate server observer before disposal. Hard-kill/daemon loss may still require manual scoped cleanup. |
| Evidence confidentiality | PASS | Fixed query names/counts, restricted diagnostic categories and SQLSTATE shape, source line and hashes only; no raw server errors, catalog values or function definition printed. |
| Cleanup | PASS | Each phase exact PID/start/tag observed absent independently after close, verifier closed; outer observer detects all tagged sessions; scoped Docker removals plus separate inventories. No cleanup-only claim substitutes for rollback ACK. |

The gate remains conditional on a trusted local CLI/daemon/host and is not
a general-purpose DEV authorization to deparse. DefinitionGate is an
internal call-path control, not a security sandbox for arbitrary Python
code. Its construction in the reviewed adapter follows validation in the
same snapshot; no other entry point is authorized.

## Offline verification

- Bash syntax parsed, all reviewed Python files AST-parsed.
- 23 mocked compatibility tests PASS (including approval, exact socket,
  46 read-only diagnostic transactions, rollback failure, coherent
  receipt, gate on fake data, drift/body mismatch, result mismatch,
  identity/cleanup, dependency multiplicity, native ACL and safe
  diagnostics).
- Existing 257 mocked/static regressions PASS; total 280.
- Exact candidate [GitHub offline CI run 52229508898](https://github.com/JesterActual/HG-Website/actions/runs/52229508898)
  completed successfully; job and both test steps successful. Its workflow
  is syntax + offline unit fixtures only. No integration run or new
  definition collection during Step 50d.115.

## Next controlled gate (separate approval required)

Recommend an operator-run local-only definition compatibility regression
on the **unchanged candidate commit**, using the existing trusted WSL2
environment. Both existing explicit acknowledgement flags are necessary
only after approval. Recheck clean detached HEAD, exact source and runtime
hashes, local builder/socket, quiet Docker inventory and pins. Repeat all
46 structural diagnostics, coherent inventory and independent closure;
then start the separately gated fresh transaction to re-collect the
structural contract and compare the fresh receipt, verify the harmless
dummy fixture and built-in type gate, and collect exactly the dummy
definition fingerprint. Require explicit rollback, independent backend
absence for both phases, all-tag server observer, named resource absence,
exit 0 and independent unchanged Docker/Git postflight. Preserve the
prior structural evidence and the new sanitized log separately.

A real definition-stage PASS is still outstanding; mocked validation and
the prior structural run cannot prove actual PostgreSQL deparser/NULL
default compatibility, receipt equality across the two real snapshots,
or actual definition-query rollback/cleanup. A HOLD, timeout, mismatch or
uncertain cleanup must stop the procedure; no loosening gates, invoking the
dummy, retrying against a changed commit or using any real database.

No integration harness build or execution, dummy definition collection,
authorization SQL execution, Supabase connection, EXECUTE grant,
administrative write enablement, merge, or production modification in
Step 50d.115.
