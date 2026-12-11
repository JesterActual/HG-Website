-- Step 50d.55 — DEV-only SQL design. NOT AN APPLIED MIGRATION.
-- SECURITY GATE: This creates a callable PostgREST function definition, but
-- revokes EXECUTE from PUBLIC, anon and authenticated in the same transaction.
-- DO NOT grant authenticated EXECUTE until a separate, explicitly approved
-- rollout with real-session security tests. Cloudflare's feature flag is NOT
-- sufficient to guard a directly accessible database RPC.
--
-- All changes run in ONE database transaction and use the caller's verified
-- JWT identity. Never supply a service_role key to a browser or Pages code.
begin;

create or replace function public.hg_admin_change_authorization(
  p_target uuid,
  p_change_kind text,
  p_permission_key text default null,
  p_effect text default null,
  p_next_role text default null,
  p_expected_revision bigint default null,
  p_reason text default ''
)
returns jsonb
language plpgsql
volatile
security definer
set search_path = ''
as $function$
declare
  v_actor uuid := (select auth.uid());
  v_claim_session text := (select auth.jwt()->>'session_id');
  v_actor_rank int;
  v_target_rank int;
  v_target_role text;
  v_actor_role text;
  v_rev bigint;
  v_current_effect text;
  v_permission app_private.permission_catalog%rowtype;
  v_old_baseline boolean;
  v_new_baseline boolean;
  v_actor_holds boolean;
  v_key record;
  v_deny text;
  v_changed boolean := false;
  v_before jsonb;
  v_after jsonb;
  v_request_id uuid := pg_catalog.gen_random_uuid();
  v_audit_reason text;
  v_reason text := pg_catalog.btrim(coalesce(p_reason,''));
begin
  -- An access token must have been checked by the Supabase API, and this
  -- operation independently requires a live, verified AAL2 session.
  if v_actor is null
    or (select auth.jwt()->>'aal') is distinct from 'aal2'
    or v_claim_session is null
    or not exists (
      select 1 from auth.sessions s
      where s.id::text = v_claim_session
        and s.user_id = v_actor
        and (s.not_after is null or s.not_after > pg_catalog.now())
    )
    or not exists (
      select 1 from auth.users u
      where u.id = v_actor
        and u.email_confirmed_at is not null
        and (u.banned_until is null or u.banned_until < pg_catalog.now())
    )
    or not exists (
      select 1 from auth.mfa_factors f
      where f.user_id = v_actor
        and f.factor_type::text = 'totp'
        and f.status::text = 'verified'
    )
  then
    raise exception 'Verified MFA session required' using errcode='42501';
  end if;

  -- All authorization writers must acquire this same lock, including any
  -- future trusted role bootstrap/revocation procedures. This intentionally
  -- serializes mutations for the small DEV membership.
  perform pg_catalog.pg_advisory_xact_lock(508055);
  select coalesce(pg_catalog.max(
    case g.role when 'site_admin' then 3 when 'academy_admin' then 2
                when 'instructor' then 1 else 0 end),0)
    into v_actor_rank
    from app_private.member_role_grants g where g.user_id=v_actor;
  select coalesce(pg_catalog.max(
    case g.role when 'site_admin' then 3 when 'academy_admin' then 2
                when 'instructor' then 1 else 0 end),0)
    into v_target_rank
    from app_private.member_role_grants g where g.user_id=p_target;
  v_target_role := case v_target_rank when 3 then 'site_admin'
    when 2 then 'academy_admin' when 1 then 'instructor' else 'member' end;
  v_actor_role := case v_actor_rank when 3 then 'site_admin'
    when 2 then 'academy_admin' when 1 then 'instructor' else 'member' end;

  -- Only trusted, existing UUIDs can be targets. Every authorized change
  -- must be made by someone other than the affected user.
  if p_target is null or not exists(select 1 from auth.users u where u.id=p_target) then
    v_deny := 'target_not_found';
  elsif p_target = v_actor then
    v_deny := 'cannot_change_own_authorization';
  elsif v_target_rank = 3 then
    v_deny := 'site_admin_protected';
  elsif v_actor_rank < 2 then
    v_deny := 'administrator_role_required';
  elsif v_actor_rank = 2 and v_target_rank >= 2 then
    v_deny := 'equal_or_higher_role';
  elsif v_actor_rank = 2 and (
    not exists (
      select 1 from app_private.role_permission_defaults d
      where d.role='academy_admin' and d.permission_key='academy.permissions.manage_lower'
    )
    or exists (
      select 1 from app_private.member_permission_overrides o
      where o.user_id=v_actor and o.permission_key='academy.permissions.manage_lower'
        and o.effect='deny'
    )
  ) then
    v_deny := 'academy_management_permission_denied';
  elsif p_expected_revision is null or p_expected_revision < 0 then
    v_deny := 'expected_revision_required';
  elsif pg_catalog.length(v_reason) > 300 then
    v_deny := 'reason_too_long';
  elsif p_change_kind not in ('permission','role') or p_change_kind is null then
    v_deny := 'invalid_change_kind';
  end if;

  if v_deny is null then
    -- Seed a revision row for members who have never had an admin action.
    insert into app_private.member_permission_revisions(user_id,revision)
    values(p_target,0) on conflict(user_id) do nothing;
    select r.revision into v_rev from app_private.member_permission_revisions r
      where r.user_id=p_target for update;
    if v_rev is distinct from p_expected_revision then
      v_deny := 'revision_conflict';
    end if;
  end if;

  if v_deny is null and p_change_kind='permission' then
    if p_permission_key is null or p_effect not in ('allow','deny','inherit')
      or p_effect is null or p_next_role is not null then
      v_deny := 'invalid_permission_change';
    else
      select * into v_permission from app_private.permission_catalog c
      where c.permission_key=p_permission_key;
      if not found then
        v_deny := 'unknown_permission';
      elsif p_effect='allow' and not v_permission.assignable then
        v_deny := 'role_only_permission_cannot_be_granted';
      elsif v_actor_rank=2 then
        -- Academy Admin may control only ACADEMY permissions the actor
        -- currently possesses, whether inherited or individually granted.
        select (
          (
            exists (
              select 1 from app_private.role_permission_defaults d
              where d.permission_key=p_permission_key
                and d.role in ('member','instructor','academy_admin')
            )
            or exists(
              select 1 from app_private.member_permission_overrides o
              where o.user_id=v_actor and o.permission_key=p_permission_key
                and o.effect='allow'
            )
          )
          and not exists (
            select 1 from app_private.member_permission_overrides o
            where o.user_id=v_actor and o.permission_key=p_permission_key
              and o.effect='deny'
          )
        ) into v_actor_holds;
        if not v_permission.academy_scoped or not v_actor_holds then
          v_deny := 'cannot_manage_permission_not_possessed';
        end if;
      end if;
    end if;
  elsif v_deny is null and p_change_kind='role' then
    if p_next_role not in ('member','instructor','academy_admin')
      or p_next_role is null
      or p_effect is not null or p_permission_key is not null then
      v_deny := 'invalid_role_change';
    elsif p_next_role = v_target_role then
      v_deny := 'role_unchanged';
    elsif v_actor_rank=2 and p_next_role='academy_admin' then
      v_deny := 'academy_admin_cannot_promote_peers';
    elsif v_actor_rank=2 then
      -- Compare the *effective baseline* of before/after presets. A role
      -- transition must not indirectly grant OR remove an Academy permission
      -- that the actor does not possess. Target overrides are unchanged and
      -- therefore mask inherited differences.
      for v_key in
        select c.permission_key,c.academy_scoped
        from app_private.permission_catalog c
        where not exists(
          select 1 from app_private.member_permission_overrides o
          where o.user_id=p_target and o.permission_key=c.permission_key
        )
      loop
        select exists (
          select 1 from app_private.role_permission_defaults d
          where d.permission_key=v_key.permission_key
            and (d.role='member'
              or (d.role='instructor' and v_target_rank>=1)
              or (d.role='academy_admin' and v_target_rank>=2))
        ) into v_old_baseline;
        select exists (
          select 1 from app_private.role_permission_defaults d
          where d.permission_key=v_key.permission_key
            and (d.role='member'
              or (d.role='instructor' and p_next_role in ('instructor','academy_admin'))
              or (d.role='academy_admin' and p_next_role='academy_admin'))
        ) into v_new_baseline;
        if v_old_baseline is distinct from v_new_baseline then
          select (
            (exists(
              select 1 from app_private.role_permission_defaults d
              where d.permission_key=v_key.permission_key
                and d.role in ('member','instructor','academy_admin'))
              or exists(
                select 1 from app_private.member_permission_overrides o
                where o.user_id=v_actor and o.permission_key=v_key.permission_key
                  and o.effect='allow'
              ))
            and not exists(
              select 1 from app_private.member_permission_overrides o
              where o.user_id=v_actor and o.permission_key=v_key.permission_key
                and o.effect='deny'
            )
          ) into v_actor_holds;
          if not v_key.academy_scoped or not v_actor_holds then
            v_deny := 'role_transition_controls_unheld_permission';
            exit;
          end if;
        end if;
      end loop;
    end if;
  end if;

  if v_deny is not null then
    v_audit_reason := pg_catalog.left('code='||v_deny||'; '||v_reason,500);
    insert into app_private.permission_audit_events
      (request_id,actor_user_id,target_user_id,operation,outcome,before_state,after_state,reason)
    values (v_request_id,v_actor,p_target,'admin_authorization_denied','denied',
      null,null,v_audit_reason);
    return pg_catalog.jsonb_build_object('ok',false,'code',v_deny,'request_id',v_request_id);
  end if;

  if p_change_kind='permission' then
    select o.effect into v_current_effect
      from app_private.member_permission_overrides o
      where o.user_id=p_target and o.permission_key=p_permission_key;
    v_before := pg_catalog.jsonb_build_object(
      'kind','permission','key',p_permission_key,'effect',v_current_effect,'revision',v_rev);
    if p_effect='inherit' then
      delete from app_private.member_permission_overrides o
        where o.user_id=p_target and o.permission_key=p_permission_key;
      v_changed := found;
    else
      v_changed := v_current_effect is distinct from p_effect;
      if v_changed then
        insert into app_private.member_permission_overrides
          (user_id,permission_key,effect,changed_by,changed_at,reason)
        values(p_target,p_permission_key,p_effect,v_actor,pg_catalog.now(),v_reason)
        on conflict (user_id,permission_key) do update
          set effect=excluded.effect,changed_by=excluded.changed_by,
              changed_at=excluded.changed_at,reason=excluded.reason;
      end if;
    end if;
    v_after := pg_catalog.jsonb_build_object(
      'kind','permission','key',p_permission_key,
      'effect',case when p_effect='inherit' then null else p_effect end,
      'revision',v_rev + (case when v_changed then 1 else 0 end));
  else
    v_before := pg_catalog.jsonb_build_object(
      'kind','role','role',v_target_role,'revision',v_rev);
    v_changed := v_target_role is distinct from p_next_role
      or (select count(*) from app_private.member_role_grants g
          where g.user_id=p_target) >
         (case when v_target_role='member' then 0 else 1 end);
    if v_changed then
      delete from app_private.member_role_grants g where g.user_id=p_target;
      if p_next_role <> 'member' then
        insert into app_private.member_role_grants (user_id,role,granted_by)
        values(p_target,p_next_role,v_actor);
      end if;
    end if;
    v_after := pg_catalog.jsonb_build_object(
      'kind','role','role',p_next_role,
      'revision',v_rev + (case when v_changed then 1 else 0 end));
  end if;

  if v_changed then
    update app_private.member_permission_revisions r
      set revision=r.revision+1,updated_at=pg_catalog.now()
      where r.user_id=p_target;
  end if;
  insert into app_private.permission_audit_events
    (request_id,actor_user_id,target_user_id,operation,outcome,before_state,after_state,reason)
  values (v_request_id,v_actor,p_target,
    case when p_change_kind='permission' then 'admin_permission_change'
         else 'admin_role_change' end,
    'allowed',v_before,v_after,v_reason);
  return pg_catalog.jsonb_build_object('ok',true,'changed',v_changed,
    'revision',v_rev+(case when v_changed then 1 else 0 end),
    'request_id',v_request_id);
end;
$function$;

-- Keep the direct PostgREST RPC INACCESSIBLE until separately approved.
revoke all on function public.hg_admin_change_authorization(
  uuid,text,text,text,text,bigint,text) from public,anon,authenticated;
commit;

-- READ-ONLY POST-MIGRATION CHECKS FOR A FUTURE APPROVAL STEP:
-- has_function_privilege('anon',       'public.hg_admin_change_authorization(uuid,text,text,text,text,bigint,text)', 'EXECUTE') = false
-- has_function_privilege('authenticated','public.hg_admin_change_authorization(uuid,text,text,text,text,bigint,text)', 'EXECUTE') = false
-- Neither browser nor Cloudflare Pages receives any service_role secret.
--
-- Activating this RPC (GRANT EXECUTE TO authenticated) WILL expose it directly
-- to all authenticated JWT holders. The function's OWN database checks,
-- not the Pages feature flag, are the final enforcement boundary.
-- Perform separate approved testing with actual Member, Instructor, Academy
-- Admin and Site Admin identities before activating.
-- All future trusted role-management writers must use advisory lock 508055.
