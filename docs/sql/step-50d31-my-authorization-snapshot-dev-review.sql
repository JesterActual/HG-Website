-- Step 50d.31 — REVIEW ONLY. HostileGround-DEV exclusively.
-- This SQL is NOT applied by GitHub, Cloudflare, or merging the PR.
-- Separate approval required before running a tracked Supabase migration.
--
-- Read-only, caller-scoped authorization snapshot. No caller-supplied user id.
-- The authenticated JWT provides auth.uid and MFA aal2; the function also checks
-- the verified email against auth.users. This privileged function must not
-- expose secrets or any other user's role grants / overrides.
begin;

create or replace function public.hg_my_authorization_snapshot()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $function$
declare
  v_uid uuid := (select auth.uid());
  v_result jsonb;
begin
  if v_uid is null
    or (select auth.jwt()->>'aal') is distinct from 'aal2'
    or not exists (
      select 1
      from auth.users u
      where u.id = v_uid
        and u.email_confirmed_at is not null
        and (u.banned_until is null or u.banned_until < now())
    )
  then
    raise exception 'MFA-verified account required'
      using errcode = '42501';
  end if;

  select pg_catalog.jsonb_build_object(
    'roles', coalesce((
      select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('role',g.role))
      from app_private.member_role_grants g
      where g.user_id=v_uid
    ), '[]'::jsonb),
    'catalog', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object(
          'permission_key',c.permission_key,
          'category',c.category,
          'display_label',c.display_label,
          'help_text',c.help_text,
          'academy_scoped',c.academy_scoped,
          'assignable',c.assignable,
          'feature_available',c.feature_available
        ) order by c.permission_key
      )
      from app_private.permission_catalog c
    ), '[]'::jsonb),
    'roleDefaults', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object('role',d.role,'permission_key',d.permission_key)
      )
      from app_private.role_permission_defaults d
    ), '[]'::jsonb),
    'overrides', coalesce((
      select pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object('permission_key',o.permission_key,'effect',o.effect)
      )
      from app_private.member_permission_overrides o
      where o.user_id=v_uid
    ), '[]'::jsonb)
  )
  into v_result;
  return v_result;
end;
$function$;

-- Postgres grants EXECUTE to PUBLIC on newly created functions by default.
-- Explicitly deny general execution and grant only the verified auth role.
revoke all on function public.hg_my_authorization_snapshot() from public, anon, authenticated;
grant execute on function public.hg_my_authorization_snapshot() to authenticated;

commit;

-- Security verification required after separately authorized DEV application:
-- 1. Function is SECURITY DEFINER with search_path='' and no uid input.
-- 2. No anonymous EXECUTE; authenticated EXECUTE only; private tables remain denied.
-- 3. Signed-out, unverified email, and AAL1 callers cannot retrieve any data.
-- 4. AAL2 member can retrieve ONLY their own grants/overrides plus public catalog/defaults.
-- 5. AAL2 Site Admin gets role grant, not cross-user data; effective permissions
--    resolved server-side always include every catalog key regardless of denies.
-- 6. Existing profile API and all administrator assignment/write paths unchanged.
-- 7. If database grants/functions drift, fail closed; never add service_role key to UI.
