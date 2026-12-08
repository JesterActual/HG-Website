# Step 50d.31 — Caller-only DEV authorization snapshot integration

**Status: DRAFT / REVIEW. No database SQL executed, no live permission writes.**
Target: `dev` branch and HostileGround-DEV Supabase project only.

## Delivered
- `functions/api/member.js`: `GET /api/member?action=authorization` reuses the existing verified-email and JWT AAL2 gate. The endpoint is **off** unless `HG_AUTHZ_READ_ENABLED=true`; no environment variable is changed by this PR.
- `docs/sql/step-50d31-my-authorization-snapshot-dev-review.sql`: separately reviewed and approved SQL proposal for a **caller-only, read-only** Postgres RPC. It derives the caller from `auth.uid()`; requires JWT `aal2`, confirmed email and a non-banned account; reads private role grants and overrides *only for that account*, plus trusted catalog/defaults.
- `functions/_lib/authorization.mjs`: existing merged, tested policy engine maps snapshot to effective permissions and source/inheritance labels. Site Admin always gets all 17 catalog keys, overriding even malformed older denials.
- `tests/authorization-snapshot.test.mjs`: API mock tests for feature disabled, AAL1, email unverified, Site Admin inherit-all, member denial, malformed snapshots, upstream error and SQL access-control assertions.
- `.github/workflows/authorization-tests.yml`: runs the existing and additional Node tests.

## Security gates

1. Do not activate the flag until the SQL has been separately approved, migrated and independently verified with real AAL1/AAL2 sessions, authenticated and anonymous roles, and negative cross-user attempts.
2. **Never** put `service_role`, Supabase secret keys, JWT signing keys or user credentials in browser/Pages assets. The Pages Function forwards only the current user's access token and the established publishable API key.
3. The RPC is `SECURITY DEFINER` because direct grants on `app_private` must remain denied. It has `set search_path = ''`, explicitly qualifies every relation/function and grants EXECUTE only to `authenticated`; calls with AAL1/unverified identities fail.
4. An exposed privileged SQL function requires particular review. Verify the function cannot be used with a user-supplied UUID, cannot reveal other users' identities, and never writes any authorization data. Evaluate the Supabase security advisor results after migration. If any issue cannot be resolved, do not enable the endpoint.
5. The permission response includes `feature_available`: permissions may be inherited even if a feature has not been implemented. This endpoint reports authorization only and does not activate unfinished capabilities.
6. This RPC is an **informational self-read**. Future permission-changing operations require trusted locked state, transactionally enforced authorization, optimistic revision checking and append-only audit writes. The pure policy engine is **not** the sole write security boundary.
7. The UI has **no administration interface yet**. Creating new roles, changes to the initial DEV Site Admin, and public registration/recovery remain disabled.

## Future deployment acceptance tests
- Initial authorization request returns HTTP 503 with the flag off, and no RPC request is attempted.
- Once SQL is independently approved and verified, enable the flag only in the isolated DEV deployment.
- Anonymous, unverified and AAL1 sessions cannot retrieve permissions.
- The DEV Site Admin gets `site_admin` and **all** registered permissions, with read-only source `site_admin_inherited`.
- Members may see only their own resolved grants and overrides; no other user IDs, emails, role assignments, administrative audit data or provider error details are exposed.
- Any RPC/backend error fails closed without enabling capabilities.
- Confirm that profile display-name updates and TOTP sign-in still work, and check production remained untouched.

## Rollout checkpoints
A. PR checks and code/security review (this change). **Do not merge until passed.**
B. Merge code to `dev`; read endpoint remains disabled.
C. Review and separately approve HostileGround-DEV SQL migration.
D. Test DB grants, real user JWTs, security findings; only then separately enable `HG_AUTHZ_READ_ENABLED=true`.
E. Begin separately reviewed, transactional permission-write API and checkbox-based console.
