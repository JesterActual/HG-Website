# Step 50d.117 — offline reconciliation of the tested PostgreSQL 16 collector with draft PR #59

Recorded 2026-12-28 (America/Chicago).

**PASS for preparing a separate, narrowly scoped incorporation step;
HOLD for modifying the PR #59 collector until new approval, and HOLD for
any DEV read-only collection, live authorization test, merge or deployment.**
The [Step 50d.116 evidence](STEP_50D116_EVIDENCE.md) confirms the isolated
candidate passed both the structural and dummy-definition stages.

## Exact artifacts compared

| Artifact | Reviewed identity |
|---|---|
| PR #59 | Open, draft, unmerged into dev; head `b8306310571ceb8f98f7819030ddd8bd11a097f2` on `test/step-50d95-dev-readonly-preflight` |
| Original collector Git blob | `518d9a356c83096cd8643c899419437bb47e6000` |
| Original collector SHA-256 | `efcb46719395af1e0ae690396404bb6a7e970aedfdbbdbad43d79cc24693e816` |
| Original query inventory SHA-256 | `364251fbe0aede97a80d839640c2bc049b1211b8de70e36f1693dd6352886ceb` |
| Tested candidate | `a701b95df3a202aba530fb22cf5b0156129be860` on `test/step-50d112-catalog-compat-corrections` |
| Candidate collector Git blob | `4b22f58840be3dfbdbd7c2c8fb804ae82c7c7a9b` |
| Candidate collector SHA-256 | `ae048b584ca77580f7e2fbcda269541d248643fa4650b89126d21c9b6be3b1f2` |
| Candidate query inventory SHA-256 | `10934a9b8599f3d0aa270087393c33079178c373aa7dd31aa0de74aabdaf77b3` |
| Prior failed test branch | `65c88448c618a4e24922502ea1aad8886d93da64` |
| Prior evidence branch | `8e3d3073283e29f0b590ef39ecec8955f3babe67` |
| PR #52 | Open, draft, unmerged into dev at `78cba1f6b6dfd7c49544723d5ed56a8f4992d1f6` |
| PR #52 protected SQL blob | `docs/sql/tests/step-50d62-authz-rollback-tests.sql` = `cd50eab19d42916991d23a4d03fe0d934988ea05` |
| Previously verified PR #52 SQL SHA-256 | `e9bb20ac49221123c344321bf2634936ac9135b93ed023b1e4b866ec717921f6` |
| DEV | `ea05fc555d1b81e80cfbed75f7df1eee96524482` |
| main | `751dd9871db06f3196decdfe4a94e5eb487de85e` |

The GitHub refs/trees and both PR statuses were read, the two local source
files matched their exact Git blob SHA-1 and source SHA-256, and Python ASTs
were parsed without importing or invoking the collectors. The PR #52 SQL
blob matches the prior reviewed blob; no SQL executed. The previous
documentation blob `842b2f8ff1602af4ac38ad72f1258fcf990681be` also
matches the prior evidence tree.

Tree comparison (PR #59 head to candidate): **one existing file changed**
(`tools/dev_authz/dev_readonly_preflight.py`), seven files added (the
isolated harness directory's six files and its dedicated offline CI
workflow), zero files removed. The changed collector has +62/-19 lines.
The unchanged original tests, immutable runtime/lock, rollback runner,
earlier probe, builder verifier, PR #59 documentation and existing
workflows match by blob.

## Exact collector changes to carry forward (not implemented here)

The following are the complete tested source delta.

| Finding / change | Exact locations in collector | Required behavior |
|---|---|---|
| F-111-01: legitimate duplicate physical pg_depend entries | `Query`, `spec`, immutable `STRUCTURAL_QUERIES["dependencies"]`, `validated_rows` | Default `duplicate_full_rows=False`; opt in only for the singleton registry entry with all seven fields as the key. Preserve every physical row, all type/null/range/shape/size and row limit checks, raw count and stable inventory fingerprint. Retain strict uniqueness for every other query, including shared dependencies and all ACL/right matrices. |
| F-111-02: native column ACL fallback | `STRUCTURAL_QUERIES["target_acl"]` | Replace `coalesce(a.attacl,'{}'::pg_catalog.aclitem[])` only in the column branch with `coalesce(a.attacl,pg_catalog.acldefault('c',c.relowner))`; join `pg_catalog.pg_class c ON c.oid=t.oid` to get the same relation owner. Preserve live-column scope, table/schema expressions, types, keys and limits. |
| F-111-03: independent count uses compatible ACL | `STRUCTURAL_QUERIES["target_acl_counts"]` | Same native fallback and relation owner join in the independent count branch; retain independent enumeration/counts, explicit ACLs, scope, limits and effective privilege reconciliation. |
| Sanitized diagnostics, already tested with corrections | `QUERY_DETAILS`, `QueryIssue`, `safe_sqlstate`, `require_result`, `one`, `validated_rows`, `query_metadata` | Preserve existing `Blocked` codes; fixed categorical detail and shape-limited SQLSTATE only. No raw exception text, driver diagnostics, values, SQL or path emission. In the DEV worker/CLI retain existing sanitized category-only reporting; do not copy local console diagnostics into live evidence. |
| Manifest and prior evidence integrity | `query_digest` | Hash `duplicate_full_rows` explicitly for every fixed query along with its existing SQL/fields/min/max/key policy; no compatibility alias or old-hash fallback. |

AST comparison: 46 to 46 structural entries; precisely `dependencies`,
`target_acl`, and `target_acl_counts` change specifications. Only the
two ACL queries change SQL text; the dependency query text is identical,
with the full-row multiplicity policy added. One to one definition
query, AST unchanged. Changed top-level definitions: `Query`,
`spec`, `one`, `validated_rows`, `query_metadata`, `query_digest`.
New top-level definitions: `QueryIssue`, `safe_sqlstate`,
`require_result`; new fixed `QUERY_DETAILS` constant. No removed
top-level definitions.

All other top-level functions/classes are AST-identical, including
`review_contract`, dependency/constraint and effective-rights analysis,
`approve_definition`, `collect_catalogs`, `DefinitionGate`,
`validate_prior`, `provenance`, runtime and connection validation,
transaction/rollback checks, worker supervision, interruption handling,
independent backend verification and private evidence finalization.

### Security rationale and remaining checks

- The original duplicate-key validator was incompatible with PG16's
  legitimate physical duplicate `pg_depend` rows. The candidate does not
  deduplicate evidence or treat a repeated partial key as equivalent:
  the exact singleton query object must opt in and the key includes all
  seven fields. The existing raw graph counts equal collected row counts;
  the logical-edge sets used for graph reconciliation still validate
  required relationships. Repeated rows cannot substitute for a missing
  required edge. All raw repeated rows remain in the canonical inventory
  receipt and under its existing size/row limits. No generalized uniqueness
  relaxation, SQL DISTINCT, or weakening of graph checks.
- Native PG16 `acldefault('c',c.relowner)` supplies the correct empty
  default ACL shape when `attacl` is NULL; the old empty literal has a
  zero-dimensional representation rejected by `aclexplode`. The
  independently collected raw column ACL and NULL/default expansion,
  actual exploded rows, counts, table/schema scopes and effective
  column/table grant options must still agree. A non-NULL explicit ACL
  is selected literally by COALESCE, not erased. No privilege changes.
  Local successful fixtures do not prove arbitrary managed ACLs; fail
  closed for unexpected catalog shapes. The prior source-supported diagnosis
  and limits are in Step 50d.111 evidence.
- `QueryIssue` is a `Blocked` subclass. `code_of` (unchanged) extracts
  its existing controlled category; worker packets/status schemas and
  parent output still use those categories. The new detail/state are safe
  for local fixed-format diagnostic rendering only; do not log exception
  objects or tracebacks. Python may retain suppressed internal exception
  context, so never serialize it. A successful integration run did not
  exercise real negative SQLSTATE paths; mock tests did. New live-path
  unit tests should demonstrate category-only propagation and cleanup
  invariants for both `one` and `query_metadata`.
- No change to fingerprint SQL, default parsing, built-in type gate,
  privilege restrictions or separate approval. The actual successful
  local definition test exercised the candidate's deparser gate on the
  harmless fixture. The real DEV launcher and protected provenance/
  receipt workflow remain offline-only. The local adapter's approval flags
  are not substitutes for independent DEV stage acknowledgements.
- The original `provenance()` embeds reviewed commit, verified file
  hash and query-set hash. `validate_prior()` enforces exact full
  provenance and recomputes row validation, coherent contract and receipt
  integrity, and requires clean collection/verifier evidence. Thus old
  PR #59 source/query receipts must fail closed on the new identity.
  A later approved DEV collection must start fresh at stage A using the
  incorporated/reviewed head and its independently validated runtime and
  baseline. No receipt migration/relabeling; never use the synthetic
  inventory/definition digests as a DEV baseline or installed fingerprint.
  Prior historical evidence and commits remain valid descriptions of
  those specific versions only.

## Proposed next approved implementation scope

1. Reconfirm both draft PR heads, dev/main, the tested candidate and all
   evidence refs before any write. Stop on unexpected drift.
2. On the existing PR #59 branch, fast-forward by a new commit (never
   force or merge). Replace only the collector with the exact tested
   candidate blob `4b22f58840be3dfbdbd7c2c8fb804ae82c7c7a9b`
   and preserve the original commit/blob in history. Do not hand-edit the
   tested source or cherry-pick a whole harness commit.
3. Port candidate's nine targeted compatibility test behaviors into
   `tools/dev_authz/test_dev_readonly_preflight.py` using existing fake
   connection/catalog helpers and AST/source policy checks. Tests must
   not import/invoke the Docker harness, local connection adapter or
   fixture entry point. Add explicit old/new provenance rejection and
   DEV sanitized worker-report/cleanup propagation tests. If tests expose
   a source defect, stop and review separately rather than change the
   tested collector beyond this exact-source scope.
4. Append a dated reconciliation and validation section to existing
   `tools/dev_authz/READONLY_PREFLIGHT.md`; keep prior hashes/results as
   historical, record new exact source/query hashes and cite the immutable
   two evidence records. Keep DEV access HOLD. The new PR head is a
   distinct reviewed commit, despite matching tested collector bytes.
5. Use existing offline-only workflow
   `.github/workflows/dev-authz-rollback-runner.yml` (push trigger covers
   PR #59 branch) to run syntax, mocked collector/runner/builder tests.
   Verify local offline results and CI at the exact updated head, review
   changes again and confirm PRs remain draft/unmerged.

Only three PR #59 files proposed for modification in that next step:
collector, existing mocked collector test file, and existing preflight
documentation. No local synthetic SQL fixture, launcher/adapter, local
CI workflow, runtime pins or PR #52 artifact copied or modified. The
seven additions on the isolated candidate are intentionally not included.
Retain evidence in its own immutable docs branch lineage. If there is an
explicit future need to bring the local harness into dev, make that a
separate review; no blanket merge/cherry-pick.

### Regression test acceptance matrix

Port these nine existing candidate test behaviors into the core offline
suite (names in `catalog_compat/test_local_catalog_compat.py`; no
dependency on its LocalFake harness adapter):

| Candidate test suffix | Required core evidence |
|---|---|
| `dependencies_exact_duplicates_retained_with_count_and_receipt` | Both physical rows retained, count and receipt include multiplicity. |
| `dependency_duplicates_cannot_hide_count_or_missing_relationship` | Raw count mismatch and same-count missing required relationship reject; no definition request. |
| `full_row_duplicate_exception_is_exact_registry_only` | Reject partial keys, forged opt-ins, non-null/type/range/row-limit failures. |
| `other_duplicate_catalog_keys_still_rejected` | Role, ACL/count, effective rights and shared-dependency keys remain unique. |
| `native_column_acl_fallback_in_both_fixed_queries` | Exact native default in both SQL strings and expected zero-row NULL scope checks; no unsafe literal. |
| `explicit_column_acl_and_grant_option_still_reconciled` | Explicit grant-option metadata survives; missing or contradictory exploded row, count or effective right fails. Fake metadata only, no actual grant. |
| `safe_sqlstate_and_rollback_diagnostics` | Controlled query errors, strict rollback/IDLE behavior; no raw exception material or subsequent definition query after failure. |
| `malformed_diagnostic_values_are_withheld` | Reject arbitrary or malformed SQLSTATE/detail, throwing attribute; unchanged parent packet shape/category-only DEV reporting. |
| `duplicate_detail_and_failure_never_definition` | Rejected non-dependency duplicate blocks coherent or definition stage; no success receipt. |

Additional mandatory negatives: copied/mismatched old commit/source/query
identity even with internally consistent hashes, multiplicity-only receipt
drift between stages, worker/control-query category and cleanup reporting
on exception/rollback uncertainty, and no definition on pre-provenance
failure. Preserve all existing prior-receipt, role-path, type/deparser,
connection, watchdog, descriptor, failure and interruption regressions.
Assert exact 46+1 registry and new manifest digest, source bytes and
unchanged runtime/SQL blob and hashes. No weakening or skipped test allowed.

## Offline evidence and readiness

Step 50d.113/115 candidate evidence: 23 mocked compatibility tests +
257 existing offline regressions = 280 PASS. The existing tests consist
of 147 collector + 99 rollback runner + 11 builder cases.
[GitHub run 52229508898](https://github.com/JesterActual/HG-Website/actions/runs/52229508898)
was rechecked as completed/success at exact candidate head during this
review. Step 50d.116 ran the isolated harness only on the operator's
approved local host and passed. During Step 50d.117, no tests that import
or execute collectors/harnesses were rerun; static AST comparison, full
Git tree comparison and exact file hashes are newly checked. Prior
offline results are historical exact-candidate evidence, not results
for the future incorporated PR head. No new implementation claim.

No blocker found in carrying the exact tested source delta into the
next separately authorized offline incorporation. Managed environment
catalog differences, real installed fingerprint and privileges, full
nontransactional side-effect/quiet-window and hook assessment, live
TLS/endpoint/runtime trust, and private evidence/operational approvals
remain separately gated. No readiness attestation for actual DEV
definition collection or rollback-only authorization test.

Step 50d.117 modifies only documentation on a dedicated evidence branch
based on the previous evidence commit. It does not modify the collector,
merge PR #59/#52, build or execute the integration harness, collect
definitions, invoke functions, execute authorization SQL, connect to
Supabase, grant EXECUTE, enable administrative writes or modify production.
