# Step 50d.20 — DEV Permission Schema Review

**Status: review only. No database changes.** This blueprint follows the approved PR #43 permission policy.

## Existing verified database state
- PostgreSQL 17, private schema `app_private`.
- Existing `app_private.member_role_grants` has zero role grants; it remains unchanged.
- No permission catalog, overrides, or audit tables yet.
- No `anon`/`authenticated` grants on the role table.

## Proposed foundation
See `docs/sql/step-50d-permission-foundation-dev-review.sql` (a review script, **not** an automatically executed migration). Five private RLS-enabled tables: `permission_catalog`, `role_permission_defaults`, `member_permission_overrides`, `member_permission_revisions`, and `permission_audit_events`. The starter catalog contains user-facing descriptions for each permission. Role defaults are cumulative and Site Admin is deliberately excluded from role-default records.

## Required policy
- **Site Admin** ALWAYS has every registered application permission; no deny overrides are honored or accepted for Site Admin targets.
- **Academy Admin** can manage only lower-ranked Instructor/Member users and grant only Academy permissions they personally possess, including indirect grants via roles.
- Members/Instructors/Academy Admins inherit role defaults with individually approved allow/deny overrides.
- These rules require a future **trusted server-side permission resolver and mutation API**; a database table alone does not enforce them.
- The schema has no public/client grants. New features remain marked unavailable until an API enforces their permission keys.
- Login, verified email, TOTP AAL2, RLS, CSRF, and audit requirements are mandatory even for Site Admins.

## Future gated phases
1. Review design, SQL, compatibility, and rollback.
2. Independently approve and apply a DEV migration using Supabase's migration mechanism; verify schema/RLS/table grants.
3. Bootstrap initial DEV Site Admin via a controlled, separately approved procedure.
4. Build trusted server-side authorization and delegated mutation APIs, with negative tests and append-only audit.
5. Implement checkbox administration UI with permission explanations and test all role restrictions.
6. Plan PROD rollout separately; no production migrations or open registration/recovery.

**No SQL is applied by this PR. No user roles are assigned.**