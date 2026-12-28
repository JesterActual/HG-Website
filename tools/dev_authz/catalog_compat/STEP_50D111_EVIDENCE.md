# Step 50d.111 — local structural-only compatibility evidence (HOLD)

Recorded from the operator-provided terminal screenshots of the approved
Windows Docker Desktop/Ubuntu WSL2 run. This is an evidence summary, not a
copy of the original workstation log; keep that log and the screenshots.
No integration run was performed by the development executor.

- Original branch: `test/step-50d109-local-catalog-compatibility`.
- Exact harness commit: `65c88448c618a4e24922502ea1aad8886d93da64`.
- Original collector/PR #59 head: `b8306310571ceb8f98f7819030ddd8bd11a097f2`.
- Original collector SHA-256:
  `efcb46719395af1e0ae690396404bb6a7e970aedfdbbdbad43d79cc24693e816`.
- Original query inventory SHA-256:
  `364251fbe0aede97a80d839640c2bc049b1211b8de70e36f1693dd6352886ceb`.
- Original pinned PostgreSQL 16.16 manifest:
  `da65aeb3d0418e47f1939a325595e6d33d2679bba09a8b52dbca501ce9f705f6`.
- Local log basename: `hg-step-50d111.D3wcA1.log`.
- Local default Unix socket; Linux x86_64; clean detached checkout.

## Recorded result

43 of 46 structural query diagnostics succeeded with acknowledged rollback.
The remaining three reported:

| Finding | Query | Category | Original collector line |
|---|---|---|---:|
| F-111-01 | dependencies | result_invalid | 699 |
| F-111-02 | target_acl | query_failed | 716 |
| F-111-03 | target_acl_counts | query_failed | 716 |

The original collector did not record SQLSTATE or a duplicate-row sample.
The run stopped with `contract_mismatch` and harness exit 1; log recording
exit 0. Coherent inventory and dummy definition collection were not reached.
A benign libpq warning about the non-regular /dev/null passfile was observed;
the explicit local socket/identity checks succeeded. It is not evidence of
credential access.

Independent exact backend absence, verifier close, independent all-tag
server observation, and named Docker resource absence were reported PASS.
Operator postflight separately showed zero containers and volumes, unchanged
five pre-existing local image references and three default network IDs, and
the same reviewed detached commit with clean status. Base image/build cache
may remain. A failed compatibility run is not a DEV readiness attestation.

No authorization test SQL, external database, EXECUTE grant, administrative
write enablement, merge or production change was authorized or requested.

## Source-supported diagnosis (Step 50d.112, offline)

Reference source is the official PostgreSQL **REL_16_16** tag, matching the
reviewed local server patch version:

- [pg_depend.c](https://github.com/postgres/postgres/blob/REL_16_16/src/backend/catalog/pg_depend.c),
  blob `470584f70c443ad85fab92eab2eaea9265ef8d18`:
  `recordMultipleDependencies` permits duplicate dependency entries.
- [pg_depend.h](https://github.com/postgres/postgres/blob/REL_16_16/src/include/catalog/pg_depend.h),
  blob `30dde6f8aa2e050da975fdc0167ac3de6521618a`:
  the two supporting indexes are not unique and no seven-field unique key
  is defined.
- [arrayfuncs.c](https://github.com/postgres/postgres/blob/REL_16_16/src/backend/utils/adt/arrayfuncs.c),
  blob `2834df9a3b50084d2fdabff775b3d38461764aed`:
  empty array input is converted to a zero-dimensional array.
- [acl.c](https://github.com/postgres/postgres/blob/REL_16_16/src/backend/utils/adt/acl.c),
  blob `8dc1766e828dc7a79c6823465686b36ffac0098e`:
  `aclexplode` calls `check_acl` which rejects arrays not one-dimensional;
  native column `acldefault` allocates a one-dimensional empty ACL.

The dependency failure line is the original non-null/unique key check.
PostgreSQL's legitimate identical dependency rows conflict with this
assumption. We did not capture the exact repeated tuple, so the observed
row-level cause remains to be confirmed in the next separately approved run.
For both ACL statements, ordinary NULL column ACLs take the previous
zero-dimensional literal fallback; PG16.16 source proves that this input
is invalid for `aclexplode` (expected SQLSTATE 22023). The original
suppressed server error means the actual SQLSTATE is not claimed observed.

## Candidate corrections — separate Step 50d.112 branch

- Only the immutable `dependencies` registry entry may accept repeated
  complete seven-field tuples. All rows remain in evidence and row limits,
  raw graph counts and inventory digest; only the existing relationship
  analysis uses distinct edge sets. Every other query retains unique-key
  enforcement. Missing or inconsistent edges still block definitions.
- Both target ACL statements substitute native `acldefault('c',c.relowner)`
  only when the column ACL is NULL. Their independent enumeration/counts
  and raw ACL/effective grant-option reconciliation remain mandatory.
- Separate fixed validation categories and strictly shaped SQLSTATE values
  are reported; no server message, SQL text, credentials or raw values are
  printed. Failure diagnostics appear only after acknowledged rollback
  in the individual diagnostic loop.
- The candidate collector and query registry have new independent SHA-256
  pins. Original reviewed source/receipt remain tied to original commit;
  no candidate may reuse a prior approval or evidence as if inventories
  were identical. Runtime Dockerfile, dependency lock, fixture, original
  probe, and authorization SQL are unchanged. The candidate branch is
  not authorization to run DEV collection.

HOLD for a new exact-head review, then separate local structural-only
execution approval. No real catalog statements, Docker build/run, or
integration harness execution during Step 50d.112.
