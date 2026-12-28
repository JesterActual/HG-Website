# Step 50d.116 — isolated structural and dummy-definition compatibility PASS

Recorded 2026-12-28 (America/Chicago), under Step 50d.117.
**Disposition: PASS for the separately approved synthetic PostgreSQL 16.16
regression and scoped cleanup. No DEV collection or live authorization test
is approved.** See the [offline reconciliation review](STEP_50D117_RECONCILIATION.md).

## Provenance and immutable inputs

Operator-run test in the established trusted Windows Docker Desktop /
Ubuntu WSL2 environment; exact clean detached checkout of
[test/step-50d112-catalog-compat-corrections at a701b95df3a202aba530fb22cf5b0156129be860](https://github.com/JesterActual/HG-Website/commit/a701b95df3a202aba530fb22cf5b0156129be860).

The four operator screenshots cover checkout, Docker preflight, complete
per-query and definition outcome, and independent Docker/Git postflight.
The operator separately confirmed the additional ODIN image described
below. Preserve all screenshots and the original workstation log
(`hg-step-50d116.Gc4sIw.log` as displayed). This is a transcription, not
the raw log or an independently computed hash of the raw log. The
earlier [Step 50d.111 HOLD](STEP_50D111_EVIDENCE.md) and
[Step 50d.114 structural-only PASS](STEP_50D114_EVIDENCE.md) are retained
as distinct historical evidence; neither was overwritten.

Checkout confirms the requested remote branch HEAD, Bash syntax, clean
status and actual SHA-256 verification of the collector, runtime Dockerfile
and wheel lock. Preflight confirms the local default Unix socket
`unix:///var/run/docker.sock`, Linux x86_64 engine and verified default
local builder. No Docker connection override was reported.

| Reviewed artifact | SHA-256 / pinned image digest |
|---|---|
| Candidate collector | `ae048b584ca77580f7e2fbcda269541d248643fa4650b89126d21c9b6be3b1f2` |
| Query inventory (46 structural + 1 definition) | `10934a9b8599f3d0aa270087393c33079178c373aa7dd31aa0de74aabdaf77b3` |
| Runtime Dockerfile | `aa35593db58dd940b5644db360a629fc1c8e2ee031fa4460c1d615291e0d55cd` |
| Wheel lock | `e1241b65be82b20333f796a1322d044a1fea70a54ae1fed0c4c68f8e491ed090` |
| Python linux/amd64 manifest | `sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7` |
| PostgreSQL 16.16 linux/amd64 manifest | `sha256:da65aeb3d0418e47f1939a325595e6d33d2679bba09a8b52dbca501ce9f705f6` |

Harness success is contingent on the reviewed file/staging hashes, pinned
runtime, non-root lock accessibility, binary driver/libpq version and
fixed Unix-socket/fixture identity checks. The screenshots do not show
every earlier image-build detail. The runtime lock, Dockerfile and
synthetic fixture have unchanged Git blobs. No live credentials or
database connection settings are included in this report.

## All 46 structural results

Every individual diagnostic succeeded and explicitly acknowledged
rollback; each used its own read-only repeatable-read transaction. The
coherent inventory was collected separately. Counts match all 46
corresponding Step 50d.114 screenshot results.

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

F-111-01 (`dependencies`): 1,819 rows PASS.
F-111-02 (`target_acl`): 91 rows PASS.
F-111-03 (`target_acl_counts`): 73 rows PASS.
No HOLD diagnostics. These confirm the corrections in the reviewed
synthetic fixture; the precise original offending dependency tuple and
original SQLSTATE were not recorded. Do not retroactively assert them.

## Separately gated definition and cleanup evidence

The operator explicitly approved both local compatibility and local dummy
definition acknowledgement flags for this run. The console reports in order:

1. `PASS coherent structural contract; rollback acknowledged`.
2. Synthetic inventory SHA-256:
   `a98e5371a30a4f6b9fd2d6fe9e3efed660ed3ae35af7ba2b17f9e439a349bd8a`.
   This matches the prior Step 50d.114 fingerprint, but was generated fresh,
   not reused as an approval. The protected digest excludes activity by design.
3. `PASS independent exact backend absence; verifier closed`.
4. `PASS separately acknowledged dummy definition; rollback acknowledged`.
5. Synthetic definition SHA-256:
   `c5b5d2bb0c783e96f0da06eebb0d869e9b98c0823a6700d2c8d78ff1a696cad9`.
6. `PASS independent exact backend absence; verifier closed`.
7. `PASS local catalog compatibility (requested stages only)`.
8. `PASS independent server observer: all compatibility backend tags absent`.
9. `PASS named Docker resources absent (base images/build cache may remain)`.
10. Harness exit code 0; log recording exit code 0.

At the reviewed commit, the definition-stage success path requires a
distinct newly tagged connection after structural closure, complete
fresh structural recollection in the same read-only repeatable-read
transaction as the definition query, inventory equality to the fresh
structural receipt, exact harmless dummy raw body, full contract/ACL
and type/deparser gate, exactly one fixed definition record with matching
OID/owner/config/ACL/body, and explicit rollback acknowledgement before
fingerprint output. The fixed server-side fingerprint covers the
definition, owner, config and ACL representation. The second independent
absence check then requires the exact backend absent and verifier closed.
Neither the raw definition nor its catalog inventory is in the
screenshots; the digest is transcribed, not independently recomputed over
definition bytes. The adapter does not invoke the dummy body or real
authorization RPC. The fixture contains only disposable synthetic DDL,
with default PUBLIC EXECUTE revoked and explicit revocation for the named
principals; the real authorization SQL is never loaded or executed.

Four libpq warnings indicated that the explicit `/dev/null` passfile
is not a plain file. Successful connection/identity gates and rollback
checks followed; no credential fallback or query failure was reported.
This is not a reason to use a credential file or change any safety gate.

## Independent Docker and Git postflight

| Resource | Preflight | Postflight |
|---|---|---|
| All containers (including stopped) | 0 | 0 |
| Volumes | 0 | 0 |
| Image references | 5 | 6 (one unrelated ODIN image; see below) |
| Default networks | 3 | Same 3; same IDs |
| Reviewed Git HEAD | a701b95df3a202aba530fb22cf5b0156129be860 | Same |
| Git working tree | Clean | Clean |

All five original image references and IDs are unchanged:

| Image | Short ID |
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

Additional postflight image: `odin-backup-step10d:review`,
short ID `4fa90a22b77d`, displayed disk usage 889 MB. The operator
explicitly confirmed this is expected from separate ODIN development
work. Its attribution is operator-confirmed, not independently attested
by the image's build history. The tested HG image with the generated
`hg-catalog-python:` name is absent, along with its named containers and
volumes. Do not delete/prune the unrelated image. The complete Docker
inventory is therefore **not identical**, but scoped HG cleanup passed
and the delta was reconciled. Build cache may remain; no claim it is empty.

## Limits and disposition

Step 50d.116 PASS: actual isolated structural compatibility, one restricted
dummy-definition collection, rollback and independent cleanup at the
unchanged candidate head. Definition collection is not function invocation.
This is not evidence of managed DEV catalog identity, installed RPC
fingerprint or actual authorization policy, data/seed integrity, real
nontransactional effects, platform hooks, egress or credentials. The
synthetic receipt cannot be substituted for a DEV receipt or reused as
live approval. Successful execution did not exercise a forced timeout,
daemon outage or adverse live endpoint. The separately reviewed DEV
worker/credential/evidence/TLS path was not executed by this adapter.

No harness build/execute, definition collection, function invocation,
authorization SQL, Supabase connection, privilege grant, administrative
write enablement, merge or production modification during Step 50d.117.
