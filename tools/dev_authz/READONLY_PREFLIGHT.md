# Step 50d.97 — staged DEV metadata preflight collector (HOLD)

**Draft; offline implementation and review only. Do not run live mode, build or execute the integration harness, or merge either PR #59 or PR #52.** This separate collector is not a mutation runner or a migration. The current approval does not authorize Supabase access, authorization SQL, EXECUTE grants, administrative writes or production changes.

Reviewed starting head: `87de6408dcdfdd294fe9ad069737b69868cfadd3`; DEV base: `ea05fc555d1b81e80cfbed75f7df1eee96524482`. PR #52 stays unmerged at `78cba1f6b6dfd7c49544723d5ed56a8f4992d1f6`. Protected SQL: `docs/sql/tests/step-50d62-authz-rollback-tests.sql`, 18,432 bytes, blob `cd50eab19d42916991d23a4d03fe0d934988ea05`, SHA-256 `e9bb20ac49221123c344321bf2634936ac9135b93ed023b1e4b866ec717921f6`. The reviewed mutation runner, local probe, immutable Dockerfile/image and wheel pins and CI workflow remain unchanged.

## F-96-01 — separately authorized structural and definition collection

Stage A has 40 fixed named, row/type/key/size-bounded structural catalog queries. No general expression/definition deparser, object description or type formatting helper is permitted. It collects raw catalog fields, raw node trees, OIDs, primitive types, bounded role/ACL/relationship graphs and selected routine sources. No application relation rows, credentials/connection-info columns, sequence values, target/application routine calls or arbitrary SQL. A separate approved structural server/catalog and hook-safety baseline is required before any connection. Fixed SELECT and READ ONLY do not themselves prove absence of hooks or side effects.

Stage B is a separate connection and approval, tied to the prior independently reviewed structural run ID, inventory, metadata and status SHA-256 receipts and confirmation of clean exit. Prior evidence and provenance are verified before credential entry. Stage B re-collects the same inventory in a fresh repeatable-read read-only transaction and refuses drift (privacy-minimized activity counts are volatile, not part of stable inventory). It permits only the single exact RPC definition query: one materialized definition and the reviewed fingerprint of that definition, owner, config and ACL. It checks the selected OID and metadata again. A narrow primitive-type/internal I/O and exact NULL-Const default contract gates this deparser; unknown/custom types, defaults, scope, or incomplete graphs block. Other expression definitions are deliberately not deparsed. This is a conservative restriction, not a proof that live DEV meets the expected layout. A different catalog version, default representation, routine or type requires a separate offline review; do not relax it or grant extra rights to make it work.

## F-96-02 — fail-closed target identity and cleanup

No verifier reconnect following runtime, CA, target, TLS, server settings, IPC identity, or uncertain worker-reap trust failure. A fresh independently approved verification connection is eligible only after retained exact original PID/backend start/tag, CONTINUE, trusted identity and confirmed worker reap, including eligible trusted mid-collection failures. Without eligibility the operator must investigate separately; report preconnection refusal only when proven, otherwise mark uncertain cleanup. No automatic retries, alternate hosts or remote backend termination. Preserve original and cleanup failures separately; no successful collection inferred from backend absence.

The future runtime contract is Linux x86_64 CPython 3.12.16, isolated Python, UID/GID 65534:65534, binary Psycopg 3.2.9/libpq 170005 and typing-extensions 4.15.0, reviewed root-owned 0755 lock directory and 0444 hash-pinned lock. Base Python image remains `sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7`; lock SHA-256 `e1241b65be82b20333f796a1322d044a1fea70a54ae1fed0c4c68f8e491ed090`. No dependency install in live mode. Explicit fixed DEV project, direct port 5432 and login/database postgres, verify-full TLS, independently hash-verified root-owned CA, no DSN, no environment/alternate connection override, no pooler or fallback. Validate live connection identity, read-only and isolation settings and transaction state, on each operation. The image identity and egress/quiet-window/storage/catalog-safety prerequisites require independent operator review: acknowledgements and recorded digests are not attestation of actual image, firewall, DNS, server hooks or quiet-window integrity. Never reuse a production or service-role credential. No live mode in CI. The local network-none synthetic probe is unchanged and must not be repurposed.

## F-96-03 — effective privileges and completeness

Require all expected platform/login/app role records (including service_role and authenticator), complete role/membership inventory including custom roles, normalized raw/default ACL and owner/grantor identities. Reconcile effective RPC EXECUTE, grant options and schema USAGE/CREATE, with transitive inheritance, SET ROLE, owner/admin and predefined PostgreSQL role semantics. Reconcile independently counted schema/table/column normalized ACL rows with effective rights for every collected role and scoped relation/column, including grant options. Refuse missing roles, incomplete results, inconsistent effective rights and prohibited PUBLIC/anon/authenticated direct or reachable exposure. Report privilege-capable platform/custom roles for separately approved expected access; no blanket assumption that all privileged platform roles must lack EXECUTE. Catalog rights are not proof of application authorization or RLS outcomes. Human review of role policy, managed privileges and role paths remains required.

## F-96-04 — dependency boundaries and review ledger

Inventory target relations and columns, raw defaults/constraints/indexes/triggers/policies/rules, routines and overloads, types including I/O/casts/base/element/composite, support routines, bounded global dependency/ownership graph and counts, scoped FK/inheritance/extra relation boundaries, sequences owned or referenced (never values), extension/preload settings, foreign mappings without connection options, publications and scoped filter/column metadata, subscription presence and privacy-minimized activity. Explicitly report unresolved dynamic SQL/wrappers, additional relation/trigger scopes, extension hooks, external jobs/webhooks, publication paths, identity sequence effects, unproved quiet window and migration/seed/data integrity. Unknown/incomplete inventory, unexpected partition/foreign relation or unsafe type boundary means HOLD. A closed catalog graph is not evidence all runtime dependencies or external effects are known.

If the review ledger identifies additional scope, first compare installed metadata and separately reviewed source/migrations against Step 50d.94. Propose a new fixed literal OID/name-and-relation scoped allowlist for missing FK/inheritance relation fields, associated triggers, wrapper/type/cast dependencies, publication filters, sequence references or extension/job manifests. Review SQL and deparser input safety offline and obtain separate read-only approval for that inventory; never auto-expand scope or accept arbitrary SQL. Use independently reviewed operational configuration to assess external effects and quiet-window requirements. Any subsequent fixed migration-record/seed/data snapshot collector needs separate design and approval. Do not collect user rows or call functions to fill gaps. No privilege escalation or authorization testing permitted by this collector.

## F-96-05 — protected evidence and provenance

Private Linux local-filesystem root and per-run directory mode 0700; checked non-writable trusted ancestors, directory descriptor anchoring, no symlink traversal, local-filesystem allowlist. Files are exclusive mode 0600, opened nonblocking/no-follow, verified regular, owner, link count and integrity; fd transfer uses anonymous local socketpair, no listener. Supervise directory opening and evidence reading/digesting/writing/verification separately (10-second evidence phase plus bounded termination grace). Fail closed on substituted path/FIFO/shared permissions, incomplete or missing status. No automatic cleanup or deletion of arbitrary files.

Bind private evidence to unique run ID, exact reviewed commit and checked source/query-set digests, dependency lock/base image and reviewed runtime image, verified CA, both stages and prior receipts, approval prerequisites and complete worker/identity/rollback/closure/reap/absence outcomes. The source file hash is checked against separately supplied reviewed hash; claimed commit/image ID still needs independently verified deployment identity. Record only fixed categories on console, plus safe run and status receipt; never print raw errors, DSN/password, raw metadata or operator paths. The evidence can include sensitive literals in raw definitions and must be kept private. Review/redact before sharing even status.json. Password confined to hidden terminal input and local process/worker launch memory, not arguments to the CLI or evidence; Python cannot guarantee zeroization. Filesystem checks do not prove physical storage/host security.

## F-96-06 — bounded supervision and independent backend absence

Collector defaults: connect 5s, statement 35s, lock 3s, idle transaction 45s; 50s supervised collection phase, 10s handshake and 5s interrupt/terminate/kill graces. Distinct verifier: statement 1s, lock 500ms, idle transaction 3s; bounded 8s fresh absence observation with 250ms polls, 18s supervised phase. Check IDLE before BEGIN REPEATABLE READ READ ONLY; verify INTRANS/read-only/isolation/login prior to metadata queries, exact rollback acknowledgement, IDLE and close. Independently verify original exact PID/start/tag absent from a separate trusted checked backend, fresh read-only observation transactions and distinct verifier identity. Local worker reap, backend absence, rollback ACK and evidence finalization are distinct. A killed worker has no rollback ACK; never infer rollback from absence alone. Preserve original/cleanup failure categories; deferred interrupt flags prevent reconnect across phases and any interrupted or incomplete receipt remains HOLD. Require both final receipt and actual process exit 0. The staged CLI keeps its SIGINT/SIGTERM handlers installed until exit, and a terminal-phase interruption invalidates any earlier receipt; do not embed the CLI in a long-lived process. OS/kernel I/O, host loss or parent hard kill can defeat user-space deadlines/cleanup; require separate operator inspection rather than retrying.

## Validation and disposition

The default CLI is nonconnecting. No live command is provided. Offline validation only: stdlib fake-connection and in-memory catalog fixtures, harmless local spawned IPC tests, source/CLI/transaction state and protocol checks, Bash syntax parsing and Python compilation. Includes negative metadata/deparser/default/role/ACL/drift/identity/provenance dependencies, scope limits, evidence substitution, initial and post-identity watchdog, evidence timeout and interruption tests; no real driver connections.

```sh
cd tools/dev_authz
python3 -m py_compile dev_readonly_preflight.py test_dev_readonly_preflight.py
python3 -m unittest -v test_dev_readonly_preflight.py
```

Real PostgreSQL parsing/catalog compatibility, actual managed role semantics, effective installed permissions, RPC fingerprint, server hooks, live egress/runtime identity, full dependency closure, rollback safety and seed/data state have not been validated. Fixed result caps and server timeouts do not prove an absolute resource bound against a hostile server. A successful future collection is STRUCTURAL_PENDING_REVIEW or DEFINITION_PENDING_REVIEW, never authorization for SQL execution. All unresolved uncertainty remains HOLD. Next gate: new exact-head technical/security review, offline; separate approval needed for any later synthetic integration test or DEV read-only connection. PR #59 and PR #52 remain unmerged.

Local Step 50d.97 evidence: 66 collector tests + 99 rollback runner tests + 11 builder tests = **176 passed**. Bash syntax and Python compilation passed. All eight existing runtime/runner/probe/test file blobs were compared with the reviewed starting head; the protected PR #52 SQL was read/hash-verified only. Collector source SHA-256: `cfdcfbfbb8154b5e2c93d0cf225efa95dd0933e77559a8fbcc3962da59dde4b2`; fixed query-set SHA-256: `bdbf782d0bbd567cdc15fa68222cddd6bfd487016556a222558af28e88d64e8a`. GitHub offline CI is verified independently after synchronization.

## Step 50d.99 — F-98 remediation (2026-12-26)

**HOLD for new exact-head security review. Offline validation only.** The preceding sections and Step 50d.97 evidence are retained as history; this section supersedes the affected implementation details. No live command is provided.

- **F-98-01:** The 42 structural queries now include the exact integer server version (stable inventory) and independent role-path inquiries; the single definition query is unchanged. Both stages require the same independently reviewed exact PostgreSQL 16 server version and baseline SHA-256 receipt (`--reviewed-server-version`, `--reviewed-server-baseline-sha256`). The latter identifies the separately reviewed catalog/endpoint/server-hook baseline, not an automated attestation. The server version must match the reviewed value in both collection and verifier before proceeding, and the catalog version must agree with the connection. Stage B binds prior provenance and fresh inventory. Exact builtin UUID/text/int8/jsonb OIDs, owner 10, namespace 11, type layout and I/O identifiers/signatures, internal language 12, strict/immutable/parallel and other routine flags are checked against the PostgreSQL 16 catalog baseline. The existing five-NULL-default constraint remains. This assumes the approved Linux x86_64 layout; unknown differences are HOLD, never a reason to relax the check. Source: PostgreSQL REL_16_STABLE catalog pg_type.dat, pg_proc.dat, pg_proc.h and pg_language.dat.
- **F-98-02:** Reconcile the complete bounded role-by-role MEMBER, USAGE, SET and MEMBER WITH ADMIN OPTION matrix against separate graph closures, including implicit database owner. For anon/authenticated reject reachable elevated attributes, sensitive predefined roles (including server file/program access), grant/regrant/owner paths and administrative options, including SET-followed-by-INHERIT. Record platform and custom role paths for explicit policy review; do not infer application authorization or require a privileged managed role to be unprivileged.
- **F-98-03:** Independently query scoped schema USAGE/CREATE, seven table privileges and four column privileges, including each grant option. Check raw ACL text or NULL/default expansion against normalized entries, independent counts, shared schema agreement and effective owner/PUBLIC/predefined-role semantics. PUBLIC grant option or inconsistent input is refused. All effective scoped rows and SET reachability are included in restricted metadata. Rights outside the exact RPC and scoped relations (including overload/wrapper routines) remain explicitly unresolved, requiring separately approved literal scope. A table grant option is not by itself proof of an actual prohibited production grant; policy review is still required.
- **F-98-04:** Add independent scoped object counts, cross-check FK/trigger/index/sequence and inheritance relationships and scoped relation identity, validate shared dependency database/role references and reachable ownership, and explicitly anchor referenced additional relations/sequences. Reachable extension references must resolve. Report additional relation and routine privilege scope and reachable shared dependency rows, not a complete runtime-effect map. Extra relation triggers, routine bodies/dependencies, extension hooks, jobs/webhooks and external effects still need separately reviewed follow-up.
- **F-98-05:** Require canonical exact prior metadata and status schemas, digest and project/run/stage/provenance agreement, same reviewed server version and session flags, complete clean collection and distinct verifier identity/phase/rollback/close/reap/absence evidence, chronological UTC timestamps and recomputed catalog contract/analysis. The actual prior exit 0 remains an independent operator prerequisite; hashes establish file integrity only, not authenticity.
- **F-98-06:** Preserve sanitized primary, cleanup and evidence-finalization categories if the final receipt cannot be written. A missing receipt is HOLD regardless of preceding success. Parent preconnection checks have a 15-second cancellable signal deadline and bounded regular source read; hidden credential input has a 120-second cancellable deadline before any connection. Descriptor validation is performed in supervised receiving workers, and known interruption blocks START/CONTINUE. Bounded workers and grace windows remain; user-space timeouts cannot guarantee behavior during kernel I/O hangs, host loss or hard kill.

Local offline evidence: **83 collector + 99 unchanged rollback runner + 11 unchanged builder = 193 passed**; Bash syntax and Python compilation passed. Seventeen new tests cover exact type/I/O flags and signatures, patch-version drift, SET/INHERIT/admin paths, independent role matrix mismatch, grant-option/ACL consistency, FK/trigger/owner/count relationships, contradictory receipt, finalization failure and preconnection/START cancellation. Collector source SHA-256: `96a63cf70610409941e249392bb867bcd018b224203ee9956a58b4a77b85ef43`; query-set SHA-256: `f24701f967c87c8fbaf34e946430673c0968867ecb237e952ffc9821784691e5`. Only collector, offline test file and this documentation change. Preserve original reviewed SQL artifact and immutable dependency/runtime files. Neither integration harness nor Docker build nor authorization SQL nor any database connection was performed. Real PostgreSQL catalog parsing/semantics, managed layout, installed RPC, actual privilege policy, rollback and nontransactional effects remain unproved. Keep PRs #59/#52 draft and unmerged.

## Step 50d.101 — F-100 remediation (2026-12-26)

**HOLD for fresh exact-head technical/security review. Offline validation only.** The earlier sections are retained as historical evidence. Reviewed starting head: `4a2ae30ce54794e478b78f4c9a2d2fa066e93f39`.

- **F-100-01:** Require exact agreement among the selected RPC, scoped routine and generic routine catalog records, including return/argument OIDs, flags, configuration, names and source metadata. Independently anchor namespace and language records, the PL/pgSQL call handler, builtin internal I/O signatures and cstring pseudo-type, plus PostgreSQL 16 catalog relation OIDs. The empty search-path and nonvariadic contract is literal; unknown or inconsistent metadata fails closed. No additional definition-deparser query.
- **F-100-02:** The fixed structural inventory expands to 46 queries, adding namespace, language, index catalog and dependency-column metadata. Reconcile scoped index ownership and relation identity; FK constraints, trigger endpoints, referenced index and column/subobject dependencies (including reverse/self FK); owned sequence identity, type and column edges; and scoped shared owner, ACL and policy relationships. Account for PostgreSQL 16 pinned role dependency exceptions and PUBLIC/owner ACL exclusions. Additional unresolved relation/routine scopes remain in the review ledger, not silently cleared. The baseline is PostgreSQL REL_16_STABLE catalog headers and data, pg_constraint.c and pg_shdepend.c; live managed catalog compatibility is unproved.
- **F-100-03:** Validate strict timezone-aware UTC backend start timestamps and canonicalize equivalent UTC spellings. Compare normalized PID/start pairs, not strings, at the verifier worker before proceeding, supervisor before CONTINUE, final parent status and prior receipt validation. Same backend identity is refused even when its timestamp has different formatting.
- **F-100-04:** Preserve typed timeout/interruption and other primary failure categories while independently recording cleanup uncertainty. Bound worker terminate/kill/reap attempts, continue cleanup after individual failures, close descriptors and sockets independently, preserve timer restoration and evidence finalization failures, and disallow successful receipts on uncertain cleanup. User-space deadlines cannot guarantee cleanup during OS I/O hangs, host loss or hard kill.

Collector source SHA-256: `32475278138d378c14dba8064889a476e1357f93b4114e1936e6d0420761ba18`; fixed query-set SHA-256: `a88a9a6bb3deabffd21393e645f5e8ccb4dfe655ab515a0b946cfe8f92b6ee7c`. The reviewed PR #52 SQL and immutable runtime/dependency/probe/runner files are unchanged. No Docker build, integration harness, authorization SQL or real database connection is authorized or performed. Offline fixtures and IPC tests do not establish live database safety, actual RPC fingerprint, effective installed privilege policy, hooks, complete dependency closure or nontransactional effects. Separately reviewed commit/image/baseline digests are evidence identifiers, not attestations. PRs #59 and #52 remain unmerged.

Local offline evidence: **107 collector + 99 unchanged rollback runner + 11 unchanged builder = 217 passed**; Bash syntax and Python compilation passed. Twenty-four added regression tests cover contradictory overlapping RPC fields and catalog identities; FK/index/trigger, sequence, shared dependency and subobject reconciliation; normalized backend identity and prior receipt checks; typed preconnection interruption and deadline handling; bounded escalation, exceptional resource close/reap and retention of primary and cleanup outcomes. GitHub offline CI is checked separately after synchronization. The next gate is offline review of the new exact commit; neither a merge nor any live collection is approved.

## Step 50d.103 — F-102 remediation (2026-12-27)

**HOLD for fresh exact-head technical/security review. Offline validation only.** Reviewed starting head: `f2e2c5c41c42029b23856b8ed51e405400d3d149`. Earlier sections are historical evidence; this section supersedes the affected checks.

- **F-102-01:** Verify the precise PostgreSQL 16 standard PL/pgSQL call handler, inline handler and validator signatures, flags, ownership and standard symbol/library match using bounded catalog predicates (no arbitrary C library path or symbol is returned). Check the independently enumerated language/extension metadata, exact normal language-to-function and extension membership edges, shared ownership (including pinned-role exceptions), declared language_handler pseudo-type and exact internal I/O anchors. Include the language, handler routines, referenced types and extension in reachable dependency evidence without expanding all users of the language. Require standard PL/pgSQL 1.0 in pg_catalog, with superuser-owned C routines and a language owner matching the extension owner; any managed variant requires further review, not a bypass. Source baseline: PostgreSQL REL_16_STABLE pg_proc.dat, pg_proc.h, pg_type.dat, pg_language.dat, proclang.c, plpgsql--1.0.sql and plpgsql.control. These are catalog identity checks, not evidence that the definition deparser invokes a PL handler or that server binaries/hooks are trustworthy.
- **F-102-02:** Require automatic ordinary-index dependencies for every directly indexed or included column, or the owning-table edge for expression-only indexes; reconcile constraint-owned indexes separately. Require complete scoped FK check/action trigger sets with precise builtin procedure identities, events, action and deferral flags, paired endpoints, index and internal constraint edges. Self and reverse FKs are supported within ordinary relation scope. Verify global internal-edge counts for offscope FK endpoints but explicitly report their uncollected trigger metadata as unresolved. Reconcile deferrable unique/primary/exclusion recheck triggers. Ordinary triggers require independent owning-table, relevant unpinned function and specified column dependencies; reject missing rows still anchored by scoped table edges, conflicting internal/reverse constraint edges, and unexpected function edges without a WHEN clause. User-specified constraint triggers and partition/foreign/inherited expansion remain HOLD pending separately reviewed scope. Source baseline: PostgreSQL REL_16_STABLE index.c, tablecmds.c, trigger.c and pg_proc.dat. No function is called and no definition-deparser query is added.
- **F-102-03:** On malformed SCM_RIGHTS transfer or directory-verification failure, independently close every received descriptor once; do not retry an uncertain close or allow a later failure to replace the original sanitized category. Propagate cleanup uncertainty through the worker report, evidence failure packet and directory-open handshake. A descriptor-open success requires the sending worker's explicit local-close acknowledgement and clean reap. Independently close both directory descriptors and return final worker/evidence results only after local descriptor closure; socket failure cannot establish normal worker exit. Bounded supervision remains in force.
- **F-102-04:** Defer the positive terminal status receipt, completion message and exit decision until parent descriptor closes and signal-handler restoration complete. A late SIGINT or SIGTERM, descriptor-close failure or handler-restoration failure yields HOLD and nonzero exit. An earlier persisted private pending-review status is not valid without the final terminal receipt and actual exit 0; never rewrite or treat it as clean authorization. User-space cannot guarantee finalization after a hard kill, loss of host or uninterruptible OS I/O.

Local offline evidence: **125 collector + 99 unchanged rollback runner + 11 unchanged builder = 235 passed**. Eighteen added targeted tests (including multiple subcases) cover exact language routine/type/extension/ownership anchors, positive and negative ordinary/index and FK/recheck trigger relationships, missing and relabeled metadata, offscope/reverse/self FK, malformed descriptor packets, every-close attempts and IPC cleanup propagation, and SIGINT/SIGTERM with and without late close failure. Bash syntax and Python compilation passed. Structural query count remains 46; definition query count remains one. Collector source SHA-256: `e71753249f38408ae6d0bcda99c6acdf73ed19f938192c0395cf30e65a7e1434`; query-set SHA-256: `364251fbe0aede97a80d839640c2bc049b1211b8de70e36f1693dd6352886ceb`.

Only the collector, its offline test module and this document change. The reviewed PR #52 SQL artifact is preserved, as are immutable dependency, image and existing runner/probe files. No Docker build, integration harness, authorization SQL or real database connection is authorized or performed. Live PostgreSQL parser/catalog compatibility, installed RPC fingerprint, actual effective privilege policy, runtime/hook integrity, dependency side effects and backend cleanup on a real database remain unproved. The next gate is offline review of the new exact head; no merge, live collector, integration regression or authorization testing is approved by this step. PRs #59 and #52 remain draft and unmerged.


## Step 50d.105 — F-104 remediation (2026-12-27)

Reviewed starting head: `5d5032cf360cac47706bb19549e7773c2e0ce201`. Offline implementation on the existing draft preflight review branch only. The following changes supersede the corresponding historical Step 50d.103 descriptions; no live execution is approved.

- **F-104-01:** Verify all projected declaration type layout and I/O fields for PostgreSQL 16 `void`, `internal` (reviewed 64-bit baseline), and `oid`, plus `bytea` (binary I/O return type). Reconcile their actual builtin input/output/receive/send routine OIDs, symbols, full signatures and flags using the existing fixed catalog rows. The internal input routine's non-strict flag and absence of binary I/O are explicit. Existing `cstring` and RPC type/deparser checks still apply before the definition query. The suppressed default fields for non-target types are not independently collected; no function or type I/O routine is invoked. Baseline: PostgreSQL REL_16_STABLE `pg_type.dat`, `pg_proc.dat`, `pg_proc.h`. Managed variants that disagree remain HOLD.
- **F-104-02:** Reconcile constraint-owned primary/unique/exclusion indexes with the actual automatic constraint-to-owning-relation subobject edges, including INCLUDE columns (index attributes rather than only conkey). Follow PostgreSQL's dependency-batch deduplication of whole-object address when positive column addresses exist; expression-only exclusion ownership retains the whole relation address. Plain index automatic edges are exact unless a real expression/predicate is present; constraint-owned indexes cannot fabricate direct plain-index auto ownership. Validate all outgoing scoped index/constraint/trigger source subobjects and relation references against independent physical columns (whole-relation address 0 is distinguished); reject missing, wrong-direction, malformed and incompatible additional edges. CHECK/FK ownership follows catalog semantics; ordinary triggers without WHEN require exact relation dependencies, with WHEN allow valid normal expression dependencies. Additional referenced whole relations remain in the unresolved review ledger; uncollected external column or unsupported system/partition scope fails closed. Opaque expressions are not executed or deparsed and their semantic completeness is not proved. Baseline: PostgreSQL REL_16_STABLE `index.c`, `pg_constraint.c`, `dependency.c`, `trigger.c`.
- **F-104-03:** Eliminate raw-to-buffered file descriptor handoff for private evidence and bounded source digest. Explicitly own raw descriptors with one close attempt, bounded chunked reads, short-write handling, file fsync then directory fsync; preserve primary sanitized error and cleanup uncertainty through collection reports and evidence IPC, with no successful digest/status on failed close. Never retry an uncertain close, never delete partial exclusive evidence automatically, and never treat an invalid receipt as authorization. 
- **F-104-04:** Reject inherited blocked SIGINT/SIGTERM before runtime. Replace inherited ignored/custom dispositions before preconnection work; preserve bounded preconnection deadlines and cooperative interrupt handling through all worker and descriptor cleanup. Do not restore inherited handlers before returning from the staged CLI. After cleanup switch the same handler to a nonzero process-exit decision, including during receipt/completion output and the return-to-SystemExit window. Tests calling main restore their own dispositions outside the CLI. Any persisted status or printed receipt remains invalid without the actual clean process exit. Hard kill, host loss, interpreter/kernel shutdown and uninterruptible I/O cannot be guaranteed by user-space; independently verify uncertain cleanup.

Local offline validation: **141 collector + 99 unchanged rollback runner + 11 unchanged builder = 251 passed** (16 targeted tests, many subcases). Bash parse and Python compile passed. Tests cover all four reproduced counterexamples, exact declaration type and I/O negatives, PK/unique INCLUDE/exclusion/check/FK and ordinary/WHEN trigger positive and negative dependencies, direct raw file read/write fault injection, close uncertainty and worker propagation, ignored/custom/blocked inherited signals, preconnection restoration, terminal output interruption and the return-to-exit handoff. Test connections are fake; temporary local filesystem and IPC only. No Docker build or integration harness, authorization SQL, Supabase connection, EXECUTE grant, administrative write enablement, merge, or production modification.

Collector source SHA-256: `e358fb47681b0eaed61b6c69e9579cd3e1d6b8e9bb039f5040ab19c3287f9d3b`. Fixed query-set SHA-256 remains `364251fbe0aede97a80d839640c2bc049b1211b8de70e36f1693dd6352886ceb` (46 structural + one definition query). Runtime lock SHA-256 remains `e1241b65be82b20333f796a1322d044a1fea70a54ae1fed0c4c68f8e491ed090`. PR #52 artifact is preserved separately and not executed. GitHub CI evidence to be independently checked at the new head. Next gate: exact-head offline technical/security review; no merge or real database work.

## Step 50d.107 — F-106-01 remediation (2026-12-27)

Reviewed starting head: `f2520904b7ace72c59da44e71a96c3c8c17d5ad2`. Only the existing draft preflight branch is changed. This supersedes the CHECK-specific part of F-104-02 without adding queries or changing other constraint types, connection procedures, runtime pins or evidence handling.

- Require a non-null, nonblank stored CHECK expression and a canonical distinct positive-column conkey (NULL for no column references). PostgreSQL 16 `heap.c:StoreRelCheck` derives conkey from distinct Vars in the stored expression; `pg_constraint.c:CreateConstraintEntry` independently registers automatic ownership and normal expression dependencies.
- Require every declared owning-table column's normal dependency, independently of the mandatory automatic ownership edges. Exactly reconcile owning-table positive normal subobjects with conkey. Reject additional positive references outside that supported scope, missing dependencies, or a redundant owning-table whole-object normal edge when positive columns already exist (PostgreSQL's dependency batch deduplicates that whole address). No-column expressions retain automatic whole-table ownership and may have a valid normal whole-relation reference separately. Additional valid normal references to other relations remain in the unresolved review ledger; they cannot substitute for a required owning-table column.
- No opaque expression is parsed, evaluated or deparsed by this correction. It verifies presence and independent catalog relationships, not expression semantics or completeness of all possible custom composite-field references. Such unexplained owning-table positive references are deliberately unsupported (HOLD pending separate review).
- Six new offline tests exercise single and multiple column checks, reversed key order, constant/no-column checks, valid whole-relation references, absent/blank expression, missing/substituted/extra/invalid normal edges, and noncanonical duplicate or empty conkey. For each negative fixture, both structural and definition stages must reject with `dependency_unresolved`; even with matching inventory digest and affirmative simulated approval no mock definition query may be requested.

Local validation: **147 collector + 99 unchanged rollback runner + 11 unchanged builder = 257 tests passed**, including all six new targeted tests and their subcases. Bash parse and all seven Python compile-only checks passed. All test connections are simulated; no Docker build or integration harness was run. No authorization SQL execution, Supabase connection, grant EXECUTE, administrative write enablement, merge or production modification.

Collector source SHA-256: `efcb46719395af1e0ae690396404bb6a7e970aedfdbbdbad43d79cc24693e816`. Fixed query-set SHA-256 remains `364251fbe0aede97a80d839640c2bc049b1211b8de70e36f1693dd6352886ceb` (46 structural + one definition). Runtime lock SHA-256 remains `e1241b65be82b20333f796a1322d044a1fea70a54ae1fed0c4c68f8e491ed090`; reviewed Dockerfile SHA-256 remains `aa35593db58dd940b5644db360a629fc1c8e2ee031fa4460c1d615291e0d55cd`. The separate PR #52 reviewed SQL blob remains `cd50eab19d42916991d23a4d03fe0d934988ea05`. GitHub CI must be checked against the resulting exact head. Next gate: separate exact-head offline technical/security review, then a separately authorized isolated local catalog compatibility test preparation; no live database execution approved.

## Step 50d.118 — incorporate locally verified PostgreSQL 16 compatibility corrections (2026-12-28)

**HOLD for separate exact-head technical/security review. No live DEV
collection or authorization testing is approved.** Starting draft PR #59
head: `b8306310571ceb8f98f7819030ddd8bd11a097f2`. Incorporated collector
byte-for-byte from the successfully tested isolated review commit
`a701b95df3a202aba530fb22cf5b0156129be860`; no harness, adapter, synthetic
SQL fixture, workflow or runtime changes are incorporated.

- F-111-01: retain exact physical pg_depend row multiplicity only for
  the immutable full-row dependencies registry entry. Preserve independent
  raw counts, inventory fingerprints, existing dependency relationship
  reconciliation, bounds, typed non-null keys and uniqueness of other
  metadata; a duplicate cannot replace a missing required relationship.
- F-111-02/F-111-03: both fixed target ACL and independent count queries
  use PostgreSQL 16 native column ACL defaults via
  `acldefault('c',c.relowner)`; preserve the independently scoped ownership,
  dropped-column exclusion, explicit column ACL entries, effective rights
  and grant-option reconciliation. Missing or inconsistent evidence fails
  closed. No privilege is granted.
- Whitelist diagnostic detail and five-character SQLSTATE only for local
  diagnostic consumers; DEV worker/parent reporting remains category-only,
  with the original failure and independent rollback/close uncertainty
  retained. No raw driver error, SQL, credential or definition is logged.
- The query manifest now fingerprints the explicit multiplicity policy.
  Prior structural receipts tied to old commit/source/query identity must
  be rejected even when otherwise internally consistent. Start any future
  separately approved real DEV stage A with newly reviewed provenance;
  do not migrate, relabel or reuse old or synthetic receipts as DEV
  baseline evidence. Stage B still requires separate approval, clean
  prior evidence, fresh matching inventory and exact definition safety
  checks before the sole fixed definition query.

Immutable identifiers:

| Artifact | Identifier |
|---|---|
| Incorporated collector Git blob | `4b22f58840be3dfbdbd7c2c8fb804ae82c7c7a9b` |
| Collector SHA-256 | `ae048b584ca77580f7e2fbcda269541d248643fa4650b89126d21c9b6be3b1f2` |
| Query inventory SHA-256 (46 structural + 1 definition) | `10934a9b8599f3d0aa270087393c33079178c373aa7dd31aa0de74aabdaf77b3` |
| Runtime Dockerfile SHA-256 | `aa35593db58dd940b5644db360a629fc1c8e2ee031fa4460c1d615291e0d55cd` |
| Runtime lock SHA-256 | `e1241b65be82b20333f796a1322d044a1fea70a54ae1fed0c4c68f8e491ed090` |
| Separate PR #52 SQL Git blob (not executed) | `cd50eab19d42916991d23a4d03fe0d934988ea05` |

Historical isolated evidence (not DEV evidence): [Step 50d.114
structural regression](https://github.com/JesterActual/HG-Website/blob/8e3d3073283e29f0b590ef39ecec8955f3babe67/tools/dev_authz/catalog_compat/STEP_50D114_EVIDENCE.md)
and [Step 50d.116 separately gated dummy-definition regression](https://github.com/JesterActual/HG-Website/blob/61ef8451609bf38cef89871fd4d424d048e7897c/tools/dev_authz/catalog_compat/STEP_50D116_EVIDENCE.md)
document successful 46-query structural compatibility, coherent inventory,
rollback acknowledgements, independent backend/Docker cleanup and the
separately gated dummy definition check. The unrelated ODIN image change
was confirmed by the operator. See the [Step 50d.117 reconciliation](https://github.com/JesterActual/HG-Website/blob/61ef8451609bf38cef89871fd4d424d048e7897c/tools/dev_authz/catalog_compat/STEP_50D117_RECONCILIATION.md)
for the precise scope and limitations. Original reviewed commits and
evidence branches are retained.

Offline validation: **158 collector + 99 rollback runner + 11 builder =
268 passing tests**; Bash syntax and all seven Python compile-only checks
passed. Eleven new tests cover the nine compatibility behaviors (including
negative relationship/count, ACL and diagnostic subcases), exact source
and manifest, stale receipt provenance including pre-credential/preconnect
CLI rejection, and multiplicity-only cross-stage drift. Mocked collection
and independent verifier reports exercise sanitized failure propagation
and cleanup uncertainty, HOLD with no success receipt, and definition
withholding. Existing tests remain intact. No test imports the isolated
harness or uses a database driver/connection; all catalog metadata is
synthetic. GitHub offline CI is checked separately at the resulting exact
PR head, using the unchanged existing workflow.

Only the collector, existing offline test module and this document are
changed. PR #59 and PR #52 remain draft/unmerged. No Docker build or
integration harness execution, definition collection, database-function
invocation, authorization SQL execution, Supabase connection, EXECUTE
grant, administrative write enablement or production modification. Local
compatibility does not attest managed server hooks, actual effective
privileges, installed RPC fingerprint, runtime trust or nontransactional
effects. Those remain separately gated.

## Step 50d.124 — PostgreSQL 17 compatibility candidate (2026-12-31)

**HOLD for live use.** The operator reported the DEV management dashboard
version `17.12.0.002` during Step 50d.123. The candidate is restricted to
the single anticipated PostgreSQL 17.12 integer `170012` and profile
`postgresql-17.12-linux-amd64-v1`; the managed build-to-integer mapping is
**not independently attested by this offline implementation**. No
connection is authorized to establish it. The reviewed PG16 collector
and all PG16 regression evidence remain at
`b19ae853df1950332843a272e4f3a38b40d560ba` and the prior reviewed refs.
All earlier sections are historical records, not instructions or approval
to run the new candidate. PR #52 remains unmerged. The fixed DEV project,
direct endpoint, TLS validation, evidence privacy, immutable runtime
and SQL artifact checks remain unchanged.

### Exact contract and preconnection gate (F-123-01, F-123-03)

- Both collection and independent verification require the exact reviewed
  PG17 profile and server integer before their first application-issued
  SQL. A TLS/libpq handshake is **not** proof that login is harmless.
  The server-version catalog result must independently match.
- Before credentials or worker START, require distinct confirmations of
  independently reviewed provider build mapping, no login/auth/startup
  hook risk, and replication/collation baseline, plus the existing
  runtime, egress, quiet-window, private storage and catalog assurance
  gates. New profile inputs are `--reported-provider-version`,
  `--confirmed-provider-version-mapping`,
  `--confirmed-no-login-event-or-startup-hooks`,
  `--confirmed-replication-collation-baseline`,
  `--reviewed-locale-sha256` and `--reviewed-preload-sha256`.
  These are mandatory evidence-linked assertions, **not automated
  attestation**; unknown, stale or conflicting evidence is HOLD.
  Independent existing records must cover the managed binary, provider,
  extension and preload identities, authentication/session hooks,
  role/database defaults, TLS/CA/egress and operator quiet window.
- Each prior receipt binds the exact commit/source, profile/provider
  version, current integer, manifest (including query order and control
  statements), immutable lock and image, reviewed CA, protected baseline
  digests and confirmations. New run identifiers use
  `hg-preflight124-`; PG16 or other-profile receipts are not reusable.
  A different managed patch/build or major version requires new review.
- The fixed `database` query adds `dathasloginevt`, provider/locale/
  collation fields and an independent default collation anchor.
  `event_triggers` adds owner. Event, preload and subscription metadata
  are checked early, before any selected raw routine source or deparse.
  The login flag must be false; only disabled login events with no tags
  are structurally admissible, and owners/functions/states/counts must
  resolve. Enabled login or contradictory flags are HOLD, never worked
  around by disabling triggers. No login trigger fixture may be
  activated under this approval.

### Fixed 46-query inventory, rights, and dependencies (F-123-02, F-123-05, F-123-06)

The named structural inventory remains exactly 46 queries and the
definition allowlist remains exactly one query. Changes to existing
structural contracts:
- `database`: exact nonsecret locale/provider, recorded collation version,
  default collation OID/name/namespace/owner/provider; no arbitrary
  settings or new query parameters.
- `graph_counts`: independent count of current-database subscriptions.
  `event_triggers`, `preload`, and `subscriptions` are ordered before
  detailed routine inventory; `subscriptions` adds `subfailover`.
- `columns`, `dependency_columns`: independently match type/identity/
  collation; `indexes`: exact key collation vector checked against the
  independent key count and corresponding direct columns.
- `table_rights`: explicit MAINTAIN and MAINTAIN WITH GRANT OPTION.
  The raw privilege code is `m` for tables only. Both native ACL/count
  queries retain PostgreSQL default expansion and native column ACL
  fallback. No column MAINTAIN exists; table owner grant options remain
  independent of revoked ordinary rights. The expected predefined
  `pg_maintain` role is OID 6337, with guarded flags, and inherited
  ordinary MAINTAIN but no implicit maintenance grant option from that
  role alone. Reconcile all roles/table results with native raw ACL,
  exploded ACL, count and membership graph. Direct, PUBLIC, inherited,
  SET+INHERIT and ADMIN paths involving prohibited identities cause HOLD
  where maintenance or privileged role reachability is exposed.
- Unclassified dependency relationships remain review-only; unknown
  dependency kinds and malformed OID/subobject fields are rejected.
  Preserve duplicate physical pg_depend rows and exact counts, strict
  CHECK expression/column edges, ordinary/constraint-owned indexes and
  INCLUDE, trigger/FK endpoints, sequences, shared dependencies,
  pinned roles, language/declaration/handler OIDs and strict five typed
  NULL default nodes. No generic deparse or custom-function invocation.
- Locale digest is canonical sorted JSON SHA-256 of precisely the fixed
  locale/default-collation anchor fields defined by `LOCALE_FIELDS`
  (not the database OID, owner or login flag); preload digest is the
  canonical JSON SHA-256 of the one-row fixed preload inventory.
  Neither digest may be derived for approval by connecting to the
  unreviewed server. Only noncollatable (0) and reviewed database-
  default (100) scoped column/index/graph collations are supported.
  Unknown/other collations, inconsistent types/columns/indexes, enabled
  or failover subscriptions, missing count or unresolved publication
  relations/schema links HOLD. Disabled subscription metadata is still
  inventory, not replication safety clearance. Publication and other
  dependency data must be reviewed for later mutation readiness.
- Nontransactional sequence advances, foreign relations, replication,
  dynamic SQL, extension/custom types, jobs/webhooks, triggers and
  managed hooks require independent review; catalog inventory is not
  side-effect clearance.

### Transactions, definition stage, and evidence (F-123-04, F-123-05)

Retain the fixed 35s/3s/45s collection statement/lock/idle transaction
limits and 1s/500ms/3s verifier limits. Add a 48s collection transaction
timeout and 4s verifier timeout; keep the existing outer supervisor
50s/18s ceilings, 10s handshake, 8s absence window, 5s stop grace and
10s evidence bound. Exact effective version, timeout controls,
read-only, role/search-path, enabled event-triggers control and
repeatable-read state are checked before/after catalog queries. No
trigger toggle, COMMIT, reconnect fallback or remote backend termination.
Each verifier poll uses a fresh bounded read-only transaction, checks
safe startup/locale/preload/subscription consistency and exact backend
identity absence, and must independently acknowledge rollback and close.
A timeout or absent backend without rollback ACK remains HOLD. Preserve
primary failure and cleanup category; no raw driver message or private
catalog result in public status. Real server timing and compatibility
remain untested; the additional checks intentionally fail closed if
they cannot fit the fixed budgets.

Definition collection remains a separately approved fresh transaction
after a coherent same-profile structural inventory and verified prior
receipt. It rechecks full matching inventory (activity is separately
reviewed), exact RPC identity, deparse-safe declaration and dependencies.
The fixed single RPC definition result additionally returns the exact
server JSONB fingerprint input. Before accepting the fingerprint, the
client parses and reconciles its four elements (definition, owner,
fixed proconfig, ordered raw ACL items) and recomputes SHA-256 of its
UTF-8 bytes. The redundant raw input is removed before persistence.
No other definition is requested, no function is invoked, and no
previous PG16 fingerprint constitutes PG17 approval. Native PG17
serialization and fingerprint construction must be tested later on a
harmless separately gated local dummy fixture.

### Offline evidence and next gate

Only these three files change; reviewed PG16 source and all previously
recorded evidence remain available unchanged in the base commit.
Candidate source SHA-256:
`c546ebca0635202b764d6ab90471c6e8a013b7eea2193d6bf6b906313e2b7c8d`.
Versioned query/control manifest SHA-256:
`3f85ef939e766c50783455478a9ad00298d3d1745529276290a8fc3f68040e53`.
The existing offline tests retain the prior fixture behaviors and extend
them with targeted negatives (nine new test methods, 277 passing tests across
the offline suite; Bash parse and seven Python compile checks passed) for
exact handshake/receipt profile, native
MAINTAIN ACL/option and role paths, login metadata and startup HOLD,
timeout/rollback uncertainty, strict dependencies and independent
fingerprint recomputation, locale/replication baseline drift and
sanitized failure propagation. Fake connections and local stdlib IPC/
filesystem tests only; no actual definitions, database functions or
SQL are executed. Exact-head offline CI is verified separately.

Next: independent technical/security review of the exact draft head,
then a separately approved isolated, pinned PostgreSQL 17 compatibility
harness design and structural-only test. Separately gated dummy
definition testing requires further approval. Only after successful
local compatibility, evidence review and a separately approved
managed DEV baseline reconciliation may live-readiness be reconsidered.
No production access, Supabase connection, integration build/execution,
authorization SQL, grants, administrative writes or PR merges under
Step 50d.124.

## Step 50d.126 — bounded preconnection evidence and early event catalog gate (2027-01-01)

This candidate supersedes the Step 50d.124 profile for **PostgreSQL
17.12 only**; the previous review record above is historical. No live
collector, PostgreSQL server, container or integration harness was
executed. The reviewed PG16 history and authorization artifact remain
unchanged. The profile is now `postgresql-17.12-linux-amd64-v2` and new
run IDs start with `hg-preflight126-`. Earlier receipts are not reusable.

### F-125-01 — independent preconnection login-event evidence

The previous broad startup confirmation is necessary but insufficient.
Before requesting a password, starting a worker, or calling libpq, the
operator must independently establish the **actual DEV database OID and
an explicitly false PostgreSQL 17 database login-event catalog flag**
(`dathasloginevt`), not infer absence from an enabled/disabled event
list, a UI checkbox, a successful TLS connection or the collector's
own postconnection observations. An authoritative existing independent
record or separately authorized evidence source must bind that fact to
the exact DEV project, direct endpoint, database, server version and
quiet-window interval. Unknown, unverified, true, stale or conflicting
information is HOLD; do not connect to obtain the missing evidence.
A hash or an operator assertion alone does not establish authenticity.

Retain the existing profile confirmations and exact immutable runtime,
CA, baseline, locale and preload requirements. The additional mandatory
receipt inputs for **each** staged run are:

- `--reviewed-startup-database-oid` (positive unsigned PostgreSQL OID)
- `--reviewed-login-event-flag false` (the literal false; no default)
- `--reviewed-login-event-evidence-sha256` (independently reviewed record)
- `--reviewed-quiet-window-evidence-sha256` (separate independently reviewed record)
- `--reviewed-baseline-observed-at-utc`, `--reviewed-quiet-start-utc`,
  `--reviewed-quiet-end-utc` (canonical ISO-8601 UTC, explicit +00:00)
- `--reviewed-startup-receipt-sha256` (reviewed canonical envelope digest)

Store the original independent evidence and reviewed envelope privately,
outside the repository. The envelope schema is the fixed pure
`startup_receipt_payload` constructor; hash its canonical JSON bytes
(`canon`: sorted keys, no insignificant whitespace, UTF-8). Its fields
are project, direct_host, database, database_oid, server_profile,
server_version, provider_version, reviewed_commit, source_sha256,
query_inventory_sha256, runtime_image, ca_sha256, server_baseline_sha256,
locale_sha256, preload_sha256, has_login_event (JSON boolean false),
login_flag_evidence_sha256, quiet_window_evidence_sha256, observed_at_utc,
quiet_start_utc and quiet_end_utc. The two evidence digests must differ.
Compute and independently review the receipt offline; never fabricate
it or substitute current collector results. The digest binds the
arguments to the independently reviewed envelope, not to a signed
provider attestation. Keep evidence records and any endpoint data
private; only sanitized categories/receipt digests appear publicly.
No real DEV receipt is approved or established by these changes.

### F-125-02 — bounded freshness and approval consistency

Require trusted UTC time and independently verified quiet-window
continuity. The interval must contain the observation and current time;
it may not exceed 3,600 seconds, accept future observations, accept an
expired endpoint, or extend an old observation. No clock-skew allowance.
Both evidence sources must support the same actual quiet window; any
change to the reviewed server, endpoint, login flag, runtime, CA, roles,
settings or quiet-window assurance invalidates approval. The bound is a
conservative operational limit, not a guarantee against concurrent
server changes or host-clock manipulation. If review cannot be completed
within it, HOLD and seek independent refreshed evidence and new approval.

Reserve at least 88 seconds before collection and 33 seconds before
independent verification, using the existing supervisor, evidence and
stop bounds. Recheck before/after password entry, worker launch and
START, immediately before the connector/libpq, at structural and
verifier inventory checks, before finalized evidence and the terminal
success receipt. Expiry never authorizes a new connection, retry or
backend termination. Roll back/close an already-connected session and
report HOLD if completion or independent absence cannot be proven
within the approved interval. An actual exit 0 plus final receipt is
still required; a previously persisted status alone is insufficient.
Prior structural metadata and status timestamps must be ordered,
no earlier than the independent observation, no later than current UTC
and within the **same** unexpired receipt. Refreshing the receipt
requires a new structural stage. This intentionally prevents using
stale or mismatched evidence for a definition stage.

### F-125-03 — early event-trigger declaration reconciliation

Before the selected raw-source `routines` query, require early
database/role/event/preload/subscription checks and reconcile the
actual database OID and false login flag against the reviewed receipt.
For each event trigger, the preceding structural catalogs independently
resolve function identity, owner, namespace, language, exact no-argument
non-set-returning `event_trigger` declaration, builtin type/I/O OIDs
and symbols, matching normal dependency edge, any extension references,
and applicable shared ownership dependency. Counts, orphan records,
wrong function/return type/language/owner/namespace or missing,
substituted or duplicate required edges fail closed. The pinned role
ownership exception is retained. Disabled login events must have no
tags; this is not permission to enable or execute an event. The
independent absence verifier performs the same early startup checks
and, if events exist, the bounded structural declaration/dependency
checks before accepting absence. No selected user routine source or
definition is read by that verifier. The fixed allowlist remains 46
structural queries plus the one separately gated definition query;
only the order of the existing selected raw-source query changes.

Targeted offline regressions use synthetic fake connections, catalog
records, and local stdlib process/file mocks. They cover missing and
mismatched receipt fields, wrong flag types, malformed/future/expired
timestamps, phase time reserves, expiry during setup or credential
entry, refusal before worker launch and verifier connection, terminal
receipt suppression, mismatched database flag/OID, valid and
inconsistent event declaration/dependency anchors before routine
source, independent verifier withholding and stale prior evidence.
No actual database definitions or functions were collected/invoked.
Retain the established PostgreSQL 17 compatibility, privilege, ACL,
transaction, dependency, fingerprint, runtime and cleanup restrictions.

Candidate source SHA-256:
`993100c3a25eff14271762f92a3968cf93cc200b8b2e34fcaca1be417164ca1d`.
Versioned query/control manifest SHA-256:
`81af0251156c951c1bbea3abb8904a3c240641b7b06b757524db41a2f93340e4`.

Next gate: independent technical/security review of the exact draft
head and its exact-head offline CI evidence before considering a
separately approved isolated PostgreSQL 17 compatibility test design.
Managed DEV access remains HOLD; neither the receipt gates nor offline
tests establish a live server baseline or database compatibility.

Offline implementation validation: eight added targeted test methods
(with multiple negative subcases), 285 total passing stdlib unit tests
(11 local-builder, 99 rollback-runner and 175 preflight), Bash syntax
parse and all seven Python source compile checks passed. Git tree
reconciliation against updated DEV head
`37b9b57e7e6751471742d63d8061f8de7a59c841` found only the two
INTEL-004 HTML files changed since reviewed base
`b19ae853df1950332843a272e4f3a38b40d560ba`; neither overlaps the
three candidate files. The candidate is a fast-forward of the existing
draft review branch, without rebasing or importing content changes.
The reviewed runtime Dockerfile and requirements lock blobs remain
identical to the reviewed base and updated DEV. Exact-head GitHub CI
is checked separately after the commit.

## Step 50d.128 — protected startup evidence and continuous freshness (draft)

**Offline preparation only.** This section supersedes the Step 50d.126
receipt intake, profile and early event gate requirements. It does not
approve any database connection, collection, invocation, integration
harness or authorization SQL. Starting reviewed head:
`d92b1b753ed271215385b8e09cc9854ad90e2cbe`. The PostgreSQL 16 collector,
prior evidence and PR #52 SQL artifact remain preserved. The exact
candidate profile is `postgresql-17.12-linux-amd64-v3`, with a new
`hg-preflight128-` run identity prefix; older structural receipts cannot
authorize this candidate's definition stage.

### F-127-01 — protected evidence and timestamp binding

In a future separately approved procedure, the private, locally trusted
evidence root must already contain two independent, reviewed canonical
UTF-8 JSON records named `login_event_evidence.json` and
`quiet_window_evidence.json`. They must be distinct regular files owned
by the runtime effective UID, mode 0600, singly linked, at most 4096
bytes, with no symlink or writable ancestor; the root itself must be
mode 0700 on the already reviewed local filesystem. They are opened
read-only through the same anchored directory descriptor used for
subsequent run folders, with bounded reads and before/after stat checks.
Output writing remains restricted to the original per-run output names.

Each exact record has these common fields from the reviewed startup
receipt (no additional fields or omitted keys):

- project, direct_host, database, database_oid, server_profile,
  server_version, provider_version;
- reviewed_commit, source_sha256, query_inventory_sha256, runtime_image,
  ca_sha256, server_baseline_sha256, locale_sha256, preload_sha256;
- observed_at_utc, quiet_start_utc, quiet_end_utc.

The login record additionally has `kind: "login_event_flag"` and
`has_login_event: false` (JSON boolean); the quiet record additionally
has `kind: "quiet_window"` and `quiet_window_confirmed: true`. All
timestamps must use the exact canonical UTC representation already
required by the receipt. The independently reviewed record SHA-256
values supplied in the existing CLI evidence-digest fields must match
the actual canonical bytes; the startup receipt binds both of those
digests and all exact record fields. Both records are retained inside
private provenance, not printed. Reusing older evidence hashes with
renewed timestamps, substituting another project or baseline, altering
record types or extra fields, missing/unreadable/unprotected records or
a malformed receipt all withhold credentials and connection. Prior-stage
validation continues to compare complete canonical provenance.

The normalized records are an independent human-reviewed evidence
contract, **not** cryptographic provider attestation. The independent
reviewer must obtain, retain and authenticate the underlying authority
and approve the exact record digests outside the collector; do not
generate purported evidence from an operator checkbox, from this
document, from a new timestamp, or from the collector's own
postconnection checks. No actual DEV evidence files were obtained or
created in this step. A future evidence review must establish whether
the authoritative login flag and quiet-window evidence are obtainable.
Absent that evidence, live DEV remains HOLD.

### F-127-02 — continuous UTC and monotonic freshness

A single transient deadline is anchored when startup provenance first
validates, using the lesser of remaining quiet-window duration and
the one-hour maximum evidence age. A conservative monotonic sample
precedes the UTC sample; the parent transfers the original immutable
anchor to each spawned collection/verifier worker and refuses a worker
START without it. The monotonic deadline is never refreshed at a phase
boundary and is not persisted or compared across separate invocations.
Each admission reserve remains a minimum, not a promise that final
cleanup fits within the interval.

Recheck before/after control and structural catalog query dispatch,
before read-only BEGIN, after connection identity handoff, before the
selected raw routine source and separately approved definition query,
after catalog validation, before independent verifier connection and
absence polling, after metadata write and before final status receipt.
UTC must remain inside the independently reviewed bounds and not
precede the original UTC sample; monotonic elapsed time cannot extend
the deadline even when wall time is held back. Existing bounded
timeouts and rollback/close/reap finalization are retained. Expiry
withholds new data collection and new connections; rollback, descriptor
closure and bounded worker cleanup remain permissible. A blocked or
late result cannot yield a valid positive terminal receipt and exit 0.
If independent cleanup could not be established by expiry, report HOLD
rather than assume absence. Prior-stage evidence still requires the
same currently valid receipt; a new independent approval requires a
new structural stage.

### F-127-03 — early event declaration and dependency reconciliation

Before selected raw routine source collection, validate exact PostgreSQL
17 projected event_trigger and cstring pseudo-type layouts, including
binary I/O, typmod, collation and projected default fields; verify the
builtin I/O identities, namespace owner, internal language declaration
and internal language validator. Native cstring binary I/O functions
are stable, not immutable (PostgreSQL REL_17_12 pg_type.dat and
pg_proc.dat). Fields suppressed by the existing fixed catalog projection
are not claimed to have been inspected. The candidate conservatively
supports only event functions using the independently reconciled
standard PL/pgSQL language/handler anchors; other languages or
unsupported dependencies HOLD. No function is invoked.

Require exact normal function namespace/language edges except for
pinned endpoints (public namespace is the special nonpinned builtin
namespace), the required normal event-to-function edge, unique
resolved optional extension edges (at most one extension membership),
and exact applicable shared owner edges for event and function;
also reconcile the scoped PL/pgSQL language/handler edges.
Well-formed nonowner unpinned shared ACL references are allowed for
the function/language; this early gate does not claim to reconstruct
an arbitrary routine ACL from a catalog that does not project it.
Duplicate copies of required or optional scoped edges fail closed,
while ordinary pg_depend row multiplicity elsewhere remains preserved.
Any unresolved or unsupported relationship withholds the selected
raw routine query and separately gated definition query. This is
structural catalog consistency, not a conclusion that event code or
server extensions are harmless.

### F-127-04 — verifier checks even an empty event inventory

The independent absence verifier always fetches dependencies,
shared_dependencies and catalog_ids, including when the event inventory
is empty. It checks physical counts and fixed class identities and
rejects orphan event-object or event-reference rows; if events exist,
the same bounded declaration and dependency checks are required before
the exact absence query. The verifier never dispatches the selected
routine-source or definition query. The additional bounded catalog
queries can cause a conservative HOLD under the existing short
verifier timeout; neither performance nor PostgreSQL 17 compatibility
has been established by the offline fixtures. The SQL allowlist still
contains exactly 46 structural and one separately gated definition
query, with unchanged SQL text and runtime pins.

Six added targeted offline test methods (multiple adverse subcases)
cover protected descriptor intake, malformed/duplicate/oversized JSON,
permissions, links, missing evidence, timestamp renewal, exact record
binding, wall and monotonic expiry before sensitive dispatch, inherited
worker deadline and phase expiry, early declaration/dependency
reconciliation, rollback/close, empty-inventory verifier consistency,
and withheld absence/definition. Existing CLI tests additionally cover
missing and altered records before password and worker start. These
tests use only synthetic objects, fake connections, and bounded
local stdlib file/IPC machinery.

Candidate source SHA-256:
`5b5e18be26d9db25b6a66c92e6fe68368f290db9ef0b1628ef3dbd261b00f7be`.
Versioned query/control manifest SHA-256:
`f8b9b5f98d0c68b321e1a977935a57045547d094e90b0cd10e41d47731ca4188`.

Next gate: independent Step 50d.129 review of this exact draft head
and exact-head offline CI before any authorization for isolated
PostgreSQL 17 compatibility testing. Managed DEV access remains HOLD.

Offline implementation validation: all 291 stdlib unit tests passed
(11 local-builder, 99 rollback-runner, 181 preflight), the existing
probe Bash syntax parse passed, and all seven Python source compile
checks passed. Only the three approved files differ from the reviewed
starting tree. The updated DEV tree at
`37b9b57e7e6751471742d63d8061f8de7a59c841` differs from the prior base
`b19ae853df1950332843a272e4f3a38b40d560ba` only in the two INTEL-004
HTML files; neither overlaps this candidate. GitHub CI is checked
separately against the exact resulting head, without a merge.
