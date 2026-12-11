# Step 50d.55 — DEV administrative authorization API (SECURITY GATED)

**Review status:** Proposed DEV-only code and SQL. **NO DATABASE MIGRATION HAS BEEN APPLIED.** No Site Admin assignments or production settings have changed.

## Review scope
- `functions/api/member.js`: new `POST /api/member?action=admin_change` path. Explicit gate `HG_AUTHZ_ADMIN_WRITES_ENABLED=true` is **NOT configured**. Existing email verification, AAL2, HTTPS-origin and CSRF checks remain mandatory. Request carries a target UUID, change kind, permission/effect or role, expected revision and optional reason. It never takes caller ID, role, grants or JWT from request body.
- `docs/sql/step-50d55-admin-authorization-dev-review.sql`: separately gated, transaction-safe SECURITY DEFINER RPC. It is **only a review artifact**, under `docs/sql/`, and will **not** execute by merging this PR. The proposed migration revokes function EXECUTE from `PUBLIC`, `anon`, and `authenticated`; do NOT grant EXECUTE until an independent authorization checkpoint.
- `tests/admin-authorization-api.test.mjs`: mocked API tests for feature-off, AAL1, cross-site requests, malformed inputs, bearer-only identity, simulated denial and revision collision, and static DB safety invariants.
- GitHub Actions workflow runs new tests on changes to these files.

## Policy
1. Site Admin inherits **all registered permissions**, at all times. No permission override can target Site Admin. Existing Site Admin role changes are excluded from this general-purpose API and must have a separately reviewed, locked, auditable transition workflow.
2. Academy Admin can only administer Members and Instructors, only Academy-scoped permissions they personally possess. Cannot modify an Academy Admin peer or a Site Admin; cannot promote a target to Academy Admin. A role change is rejected if it would implicitly control any unheld permission.
3. Individual `allow`, `deny` and `inherit` (remove override) apply to non-Site-Admin users; `allow` is blocked for role-only/unassignable permissions.
4. Every accepted write uses the caller's JWT, rechecks verified email, verified TOTP factor, active Supabase session, AAL2, private role grants and overrides, then locks authorization writes, checks an optimistic revision, and commits the data change and audit entry together. Denied requests reaching the database also receive audit rows, without leaking secrets.
5. The RPC is callable directly through Supabase *if* EXECUTE is ever granted: **Cloudflare feature flag alone is not a security boundary**. Database-side checks are mandatory even for direct REST callers.

## Activation plan — separate approval required
1. Review all SQL logic and test behavior, and verify continuous integration.
2. Independently approve installing the RPC in HostileGround-DEV **with EXECUTE denied**. Confirm RLS, grants, function ownership/search path, revision/audit tables and security advisor results.
3. Run simulated JWT role/session tests inside rolled-back database transactions, including anonymous/AAL1/Member/Instructor/Academy Admin/Site Admin and cross-user attempts. Fix any logic defects and obtain review approval.
4. Independently approve a controlled DEV-only `GRANT EXECUTE TO authenticated` and opt-in Cloudflare Preview setting; re-test using real test users before enabling UI. **Do not grant public or anonymous execution.**
5. Implement a separate gated admin directory/target snapshot API for the checkbox console, with role-scoped listings and explanations from `permission_catalog`. The current PR intentionally does not expose a member directory.

## Required post-activation acceptance tests
- MFA-required and email-confirmed for every action, including Site Admin.
- Target IDOR/cross-user cases, expired sessions, duplicate and stale revisions, invalid permission keys, role-only grants, self-change, Site Admin override/role protection, peer/equal hierarchy, delegated permissions and roster scope.
- Atomic audit records for every effective mutation; no anonymous access to `app_private`; no service-role key in Pages/browser.
- Browser round trip: protected endpoint cannot act while gated off; once enabled, only approved authority can mutate other members, with audit and revision checks.
- Keep public signup/recovery disabled and production unchanged.

## Note
This is a deliberately **non-executable pull-request preview** of the DB write surface. CI mock tests cannot prove Postgres procedure behavior. A successful Cloudflare build does **not** approve a privileged RPC for execution.
