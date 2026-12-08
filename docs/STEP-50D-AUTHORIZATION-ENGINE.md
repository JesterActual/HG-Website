# Step 50d.27 — Authorization engine, first code slice

**Status:** review-only implementation on DEV feature branch. No live authorization endpoint, database mutation, new secret, public signup, or production change is included in this PR.

## Included
- `functions/_lib/authorization.mjs`: pure server-side policy evaluation taking a *fresh trusted snapshot* of roles, permission catalog, defaults and overrides.
- `tests/authorization.test.mjs`: Node built-in test-runner cases for Site Admin all-permissions inheritance, fail-closed parsing, inheritance, explicit denials, verified-email/AAL2 checks, Academy Admin hierarchy and delegation, role-bundle escalation, and admin directory eligibility.

## Trust and security boundary
This module is NOT a complete deployed authorization service. It does not query the private `app_private` schema, persist overrides, or issue role changes. It must never accept client-reported grants as authoritative. Existing `/api/member` login/profile endpoints are unmodified. The current `member.html` has no admin controls.

A future audited API needs to:
1. Validate the established DEV-only origin, secure session, email confirmation and JWT AAL2.
2. Obtain up-to-date private role grants, catalog, defaults and overrides through a trusted server-only data path. No secret or service-role credential in browser code, repository or logs.
3. For permission/role writes, lock involved rows, re-read actor/target state within the transaction, enforce the policy there, verify per-user revision, write the change and an audit record atomically. Reject self-promotion and concurrent privilege changes.
4. Keep Site Admin role changes in a separate safeguarded path; never allow individual override writes to a Site Admin.
5. Restrict Academy Admin to lower-ranked Member/Instructor targets and permissions the actor actually possesses, including permission bundles from role changes.
6. Avoid inferring real feature availability from catalog entries until every protected endpoint enforces its permissions; scope instructor rosters to assigned sessions.
7. Test server enforcement with real DEV JWTs (signed out, unverified, AAL1, AAL2, revoked, member, instructor, academy admin, site admin), modified API requests and cross-user cases before enabling writes.

## Local test command

```sh
node --test tests/authorization.test.mjs
```

CI uses Node.js 24 and GitHub Actions checkout/setup-node v7; the suite uses only the Node built-in test runner, with no npm packages.

## Deployment & migration gates
- The policy module is not imported by any Cloudflare request handler yet; cannot grant any additional live access.
- No changes to Supabase SQL, permissions, role assignments or RLS.
- This PR targets **`dev` only**.
- Review and merge this isolated policy slice, then separately approve a tightly scoped trusted data-access mechanism, audited transaction API and management UI.

## Binding implementation decisions before writes
- For Site Admin, effective access includes every key in the trusted catalog, irrespective of any old overrides. A Site Admin permission may never be denied.
- Academy Admin controls only lower users and only currently held Academy-scoped permissions. Management authority can itself be denied.
- An unassignable permission may be inherited from an approved role but is never individually granted.
- The console must explain every permission, which was previously seeded in `app_private.permission_catalog`.
- No live API should use this module alone as the write security boundary: policy reads must be inside a transaction with locked trusted state to prevent time-of-check/time-of-use races.

### Test limitations
The repository has no Node project manifest. A dedicated GitHub Actions authorization workflow now runs the unit tests for changes to the policy engine, tests or workflow. A successful Cloudflare Pages build alone does not prove these tests passed; inspect the GitHub Actions check for this PR. High-risk API work still needs integration tests.
