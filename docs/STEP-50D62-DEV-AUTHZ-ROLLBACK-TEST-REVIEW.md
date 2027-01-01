# Step 50d.62 — DEV database authorization rollback test review

**Status:** Prepared for security review, **NOT EXECUTED**. This PR adds only review documents/test SQL; there is no deployable endpoint change, schema migration, user-role change, or credential change.

## Environment fence
- **Only** Supabase project `msyfebqblforuvohwxpr` — **HostileGround-DEV**.
- Source: installed `public.hg_admin_change_authorization(uuid,text,text,text,text,bigint,text)`, migration `20261211224920`.
- The function remains inaccessible to `PUBLIC`, `anon` and `authenticated`; no feature flag or `GRANT EXECUTE` is to be set.
- No production action is authorized.

## Proposed one-session transaction script
`docs/sql/tests/step-50d62-authz-rollback-tests.sql` is **not** a migration and must **never** be sent to `apply_migration`. It begins `BEGIN`, uses transaction-local `request.jwt.claims`, fixture users with `example.invalid` addresses, synthetic active sessions and verified TOTP factors, then ends in **`ROLLBACK`**. It uses the privileged SQL connection to test the installed procedure without granting the browser/normal users access.

**Blocking execution requirement:** An uncaught PostgreSQL error can stop the multi-statement request before the script's final `ROLLBACK` runs. Therefore **do not run this script directly in the Supabase SQL editor, as an `execute_sql` batch, or as a migration**. A future separately approved test runner must own a dedicated DEV database connection and guarantee a fresh `ROLLBACK` command in a `finally`/cleanup path even when SQL raises an error, times out, or is interrupted. Verify transaction closure and connection status. This requirement is **not yet implemented or runtime-tested**.

**Before any test execution**, independently approve a DEV-only test harness with the above rollback guarantee. Capture a read-only pre-run count of authorization roles, overrides, revisions, and audit events; verify the counts afterward. Do not run against production.

### Review corrections
- The SQL script now expects **exactly 29 assertion results**, instead of passing if an arbitrary minimum is reached.
- Audit checks compare the exact number of events for the relevant target/actor fixture, and explicitly verify allowed/denied outcomes; an expected revision value is also asserted.
- Static inspection of quoting and balanced delimiters has been performed. **A database parser/PLpgSQL compiler has not been run**; test syntax remains unverified by PostgreSQL execution.

### Covered cases
- AAL1 denied; expired session denied; unverified email denied; unverified TOTP denied.
- Member/Instructor cannot administer.
- Site Admin target immutable; self-edit denied; Site Admin promotion requires separate workflow.
- Role-only permission cannot be individually granted.
- Site Admin grant/deny/inherit succeeds for lower user.
- Same-effect request is a no-op; stale target revision rejected.
- Mutation and denied-request audit rows produced within the test transaction.
- Academy Admin cannot edit peers/Site Admins or grant non-Academy privileges.
- Academy Admin can deny an owned Academy permission for a lower user and promote to Instructor.
- Academy Admin cannot promote another Academy Admin.
- Academy Admin cannot delegate permission it does not hold, whether individually or indirectly through role promotion.
- Academy Admin management right can be revoked and is rechecked.

### Critical boundaries
1. **Simulation cannot prove HTTP JWT signature validity**, refresh/revocation propagation or browser/Cloudflare behavior. This must be tested separately with real test accounts once deployment is explicitly approved.
2. **A single transaction cannot test concurrent requests.** Concurrent-revision and advisory-lock tests require a separately reviewed two-connection setup. No claim of concurrency coverage is made here.
3. PostgreSQL identity **sequence counters do not roll back**, even if every fixture row and audit event does. The script is therefore rollback-only for rows/roles/grants, not perfectly side-effect-free.
4. Rollback-only success records require explicit observation **before** the final rollback; a failed SQL transaction must be cleaned up and verified.
5. The script uses fixture rows in `auth.users`, `auth.sessions`, `auth.mfa_factors`; do not adapt it to real account IDs. It creates temporary helper SQL functions and tables which roll back. A role with database-owner privilege is required to populate these tables. This is not an authorization role grant to users.
6. The SQL function's **denied-request audit behavior** could be susceptible to audit flooding if directly exposed later; address rate limiting/quotas and access-design review before any application-user EXECUTE grant.
7. The installed SQL function must undergo additional code review before activation; no tests in this PR authorize activation of that function.

### Review acceptance criteria
- A dedicated DEV runner guarantees rollback even on error; SQL syntax then parses and runs in that controlled transaction with no assertion failures and explicit final `ROLLBACK` confirmed.
- Inspect synthetic test output and check original private-table counts remain unchanged.
- After tests, recheck effective EXECUTE rights for `anon`, `authenticated`, and `PUBLIC` (all false).
- No new schema migrations, Cloudflare changes, production deployments, or persistent user/role/override/audit rows.
- Do **not** merge the test PR or execute the test SQL merely because CI passes; proceed through the regular explicit review/approval workflow.

## Remaining work after rollback testing
Design a separate, two-session concurrency test; fix any discovered SQL policy defects in a new review PR/migration; plan tightly scoped real-user tests; avoid enabling the administrative API until all findings are resolved.
