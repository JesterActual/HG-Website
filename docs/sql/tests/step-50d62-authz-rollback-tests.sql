-- Step 50d.62 — PROPOSED ROLLBACK-ONLY DATABASE TESTS. REVIEW FIRST.
-- TARGET: HostileGround-DEV project msyfebqblforuvohwxpr ONLY.
-- THIS FILE IS NOT A MIGRATION. DO NOT RUN THROUGH apply_migration.
-- Deliberately does not GRANT EXECUTE to any application role, modify
-- the installed function, alter a live user, or change Cloudflare settings.
-- Operator MUST check the target project ID outside the SQL connection.
--
-- This suite calls the installed function AS THE PRIVILEGED SQL OPERATOR,
-- with synthetic JWT claims set in a transaction. This verifies database
-- policy branches but does NOT emulate signed JWT validation by PostgREST,
-- and does NOT prove concurrency or public endpoint security.
--
-- Side effects: All fixture rows and audit rows roll back. PostgreSQL
-- SEQUENCE increments (e.g. audit identity IDs) DO NOT roll back.
-- This is the known, narrow, persistent database counter side effect.
-- Sequence counters must not be treated as evidence of committed audit rows.
--
-- CRITICAL EXECUTION BLOCKER: PostgreSQL abandons the remainder of a
-- multi-statement query after its first uncaught ERROR, so this file's final
-- ROLLBACK MAY NEVER RUN. DO NOT paste this file into a SQL editor or submit
-- directly to execute_sql. Before any separate authorization to execute it,
-- use a client-owned, dedicated DEV session with try/finally: issue ROLLBACK
-- as a NEW command even if this script fails. Verify transaction closure.
-- Keep every statement in the same session and never issue COMMIT.

BEGIN;
SET LOCAL statement_timeout = '35s';
SET LOCAL lock_timeout = '3s';
SET LOCAL idle_in_transaction_session_timeout = '45s';

DO $preflight$
BEGIN
  IF to_regprocedure('public.hg_admin_change_authorization(uuid,text,text,text,text,bigint,text)') IS NULL THEN
    RAISE EXCEPTION 'Installed DEV authorization RPC missing';
  END IF;
  IF has_function_privilege('anon',
       'public.hg_admin_change_authorization(uuid,text,text,text,text,bigint,text)','EXECUTE')
    OR has_function_privilege('authenticated',
       'public.hg_admin_change_authorization(uuid,text,text,text,text,bigint,text)','EXECUTE')
    OR EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p
      CROSS JOIN LATERAL pg_catalog.aclexplode(
        COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
      ) a
      WHERE p.oid = 'public.hg_admin_change_authorization(uuid,text,text,text,text,bigint,text)'::regprocedure
        AND a.grantee = 0
        AND a.privilege_type = 'EXECUTE'
    )
  THEN RAISE EXCEPTION 'FAIL CLOSED: an unprivileged role can execute the RPC'; END IF;
  IF (SELECT count(*) FROM app_private.permission_catalog) <> 17 THEN
    RAISE EXCEPTION 'Unexpected DEV catalog size; review fixtures';
  END IF;
  IF current_user <> 'postgres' THEN
    RAISE EXCEPTION 'Run only through privileged, scoped DEV SQL review connection';
  END IF;
END;
$preflight$;

-- All fixtures are synthetic identities that cannot log in; this script
-- never selects or alters a real member profile or token.
CREATE TEMP TABLE hg_authz_62_fixtures (
  label text PRIMARY KEY,
  user_id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
  session_id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid()
) ON COMMIT DROP;

CREATE TEMP TABLE hg_authz_62_results (
  case_name text PRIMARY KEY,
  passed boolean NOT NULL,
  observed text NOT NULL
) ON COMMIT DROP;

INSERT INTO pg_temp.hg_authz_62_fixtures(label) VALUES
 ('site'),('other_site'),('academy'),('academy_peer'),
 ('instructor'),('member'),('subject'),('role_subject'),
 ('second_role_subject');

INSERT INTO auth.users (id,aud,role,email,email_confirmed_at,created_at,updated_at)
SELECT user_id,'authenticated','authenticated',
  'rollback-'||replace(user_id::text,'-','')||'@example.invalid',
  pg_catalog.now(),pg_catalog.now(),pg_catalog.now()
FROM pg_temp.hg_authz_62_fixtures;

INSERT INTO auth.sessions (id,user_id,created_at,updated_at,not_after)
SELECT session_id,user_id,pg_catalog.now(),pg_catalog.now(),
  pg_catalog.now()+INTERVAL '1 hour'
FROM pg_temp.hg_authz_62_fixtures;

INSERT INTO auth.mfa_factors
  (id,user_id,factor_type,status,created_at,updated_at)
SELECT pg_catalog.gen_random_uuid(),user_id,
  'totp'::auth.factor_type,'verified'::auth.factor_status,
  pg_catalog.now(),pg_catalog.now()
FROM pg_temp.hg_authz_62_fixtures;

INSERT INTO app_private.member_role_grants (user_id,role)
SELECT user_id,CASE
  WHEN label IN ('site','other_site') THEN 'site_admin'
  WHEN label IN ('academy','academy_peer') THEN 'academy_admin'
  WHEN label='instructor' THEN 'instructor' END
FROM pg_temp.hg_authz_62_fixtures
WHERE label IN ('site','other_site','academy','academy_peer','instructor');

CREATE FUNCTION pg_temp.hg_authz_62_claims(
  p_label text, p_aal text DEFAULT 'aal2'
) RETURNS void LANGUAGE plpgsql AS $$
DECLARE x record;
BEGIN
  SELECT user_id,session_id INTO STRICT x
    FROM pg_temp.hg_authz_62_fixtures WHERE label=p_label;
  -- Clear alternate claim GUCs: auth.uid()/auth.jwt() prioritize them
  -- over request.jwt.claims when a pooled SQL session has stale settings.
  PERFORM pg_catalog.set_config('request.jwt.claim.sub','',true);
  PERFORM pg_catalog.set_config('request.jwt.claim','',true);
  PERFORM pg_catalog.set_config('request.jwt.claims',
    pg_catalog.jsonb_build_object(
      'sub',x.user_id::text,
      'aal',p_aal,
      'session_id',x.session_id::text,
      'role','authenticated')::text,true);
END;
$$;

CREATE FUNCTION pg_temp.hg_authz_62_expect(
  p_name text, p_actual jsonb, p_ok boolean,
  p_code text DEFAULT NULL, p_changed boolean DEFAULT NULL,
  p_revision bigint DEFAULT NULL
) RETURNS void LANGUAGE plpgsql AS $$
DECLARE valid boolean;
BEGIN
  valid := (p_actual->>'ok')::boolean IS NOT DISTINCT FROM p_ok
    AND (p_code IS NULL OR p_actual->>'code' IS NOT DISTINCT FROM p_code)
    AND (p_changed IS NULL OR (p_actual->>'changed')::boolean IS NOT DISTINCT FROM p_changed)
    AND (p_revision IS NULL OR (p_actual->>'revision')::bigint IS NOT DISTINCT FROM p_revision);
  INSERT INTO pg_temp.hg_authz_62_results(case_name,passed,observed)
  VALUES(p_name,valid,
    CASE WHEN valid THEN 'expected response confirmed'
         ELSE pg_catalog.left(coalesce(p_actual::text,'null'),180) END);
END;
$$;

DO $tests$
DECLARE
  v_site uuid;
  v_other_site uuid;
  v_academy uuid;
  v_academy_peer uuid;
  v_instructor uuid;
  v_member uuid;
  v_subject uuid;
  v_role_subject uuid;
  v_second_role_subject uuid;
  v_out jsonb;
  v_audit_before bigint;
  v_audit_after bigint;
BEGIN
  SELECT user_id INTO v_site FROM pg_temp.hg_authz_62_fixtures WHERE label='site';
  SELECT user_id INTO v_other_site FROM pg_temp.hg_authz_62_fixtures WHERE label='other_site';
  SELECT user_id INTO v_academy FROM pg_temp.hg_authz_62_fixtures WHERE label='academy';
  SELECT user_id INTO v_academy_peer FROM pg_temp.hg_authz_62_fixtures WHERE label='academy_peer';
  SELECT user_id INTO v_instructor FROM pg_temp.hg_authz_62_fixtures WHERE label='instructor';
  SELECT user_id INTO v_member FROM pg_temp.hg_authz_62_fixtures WHERE label='member';
  SELECT user_id INTO v_subject FROM pg_temp.hg_authz_62_fixtures WHERE label='subject';
  SELECT user_id INTO v_role_subject FROM pg_temp.hg_authz_62_fixtures WHERE label='role_subject';
  SELECT user_id INTO v_second_role_subject FROM pg_temp.hg_authz_62_fixtures WHERE label='second_role_subject';

  -- MFA enforcement must throw 42501 for AAL1, even if actor has Site Admin.
  PERFORM pg_temp.hg_authz_62_claims('site','aal1');
  BEGIN
    PERFORM public.hg_admin_change_authorization(v_subject,'permission',
      'academy.catalog.view','allow',NULL,0,'rollback test');
    INSERT INTO pg_temp.hg_authz_62_results VALUES ('aal1_denied',false,'No 42501 raised');
  EXCEPTION WHEN SQLSTATE '42501' THEN
    INSERT INTO pg_temp.hg_authz_62_results VALUES ('aal1_denied',true,'42501');
  END;

  -- Supabase session existence is independent of a JWT saying aal2.
  UPDATE auth.sessions SET not_after=pg_catalog.now()-INTERVAL '1 second'
    WHERE user_id=v_site;
  PERFORM pg_temp.hg_authz_62_claims('site');
  BEGIN
    PERFORM public.hg_admin_change_authorization(v_subject,'permission',
      'academy.catalog.view','allow',NULL,0,'rollback test');
    INSERT INTO pg_temp.hg_authz_62_results VALUES ('expired_session_denied',false,'No 42501 raised');
  EXCEPTION WHEN SQLSTATE '42501' THEN
    INSERT INTO pg_temp.hg_authz_62_results VALUES ('expired_session_denied',true,'42501');
  END;
  UPDATE auth.sessions SET not_after=pg_catalog.now()+INTERVAL '1 hour'
    WHERE user_id=v_site;

  -- Email verification is mandatory for privileged writes.
  UPDATE auth.users SET email_confirmed_at=NULL WHERE id=v_site;
  PERFORM pg_temp.hg_authz_62_claims('site');
  BEGIN
    PERFORM public.hg_admin_change_authorization(v_subject,'permission',
      'academy.catalog.view','allow',NULL,0,'rollback test');
    INSERT INTO pg_temp.hg_authz_62_results VALUES ('unverified_email_denied',false,'No 42501 raised');
  EXCEPTION WHEN SQLSTATE '42501' THEN
    INSERT INTO pg_temp.hg_authz_62_results VALUES ('unverified_email_denied',true,'42501');
  END;
  UPDATE auth.users SET email_confirmed_at=pg_catalog.now() WHERE id=v_site;

  -- Verified TOTP must exist, regardless of an aal2 claim.
  UPDATE auth.mfa_factors SET status='unverified'::auth.factor_status
    WHERE user_id=v_site;
  PERFORM pg_temp.hg_authz_62_claims('site');
  BEGIN
    PERFORM public.hg_admin_change_authorization(v_subject,'permission',
      'academy.catalog.view','allow',NULL,0,'rollback test');
    INSERT INTO pg_temp.hg_authz_62_results VALUES ('unverified_totp_denied',false,'No 42501 raised');
  EXCEPTION WHEN SQLSTATE '42501' THEN
    INSERT INTO pg_temp.hg_authz_62_results VALUES ('unverified_totp_denied',true,'42501');
  END;
  UPDATE auth.mfa_factors SET status='verified'::auth.factor_status
    WHERE user_id=v_site;

  PERFORM pg_temp.hg_authz_62_claims('member');
  v_out := public.hg_admin_change_authorization(v_subject,'permission',
      'academy.catalog.view','allow',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('member_cannot_admin',v_out,false,'administrator_role_required');

  PERFORM pg_temp.hg_authz_62_claims('instructor');
  v_out := public.hg_admin_change_authorization(v_subject,'permission',
      'academy.catalog.view','allow',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('instructor_cannot_admin',v_out,false,'administrator_role_required');

  -- Site Admin target, peer role, and self authorization must remain immutable.
  PERFORM pg_temp.hg_authz_62_claims('site');
  v_out := public.hg_admin_change_authorization(v_other_site,'permission',
    'academy.catalog.view','deny',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('site_admin_target_protected',v_out,false,'site_admin_protected');

  v_out := public.hg_admin_change_authorization(v_site,'permission',
    'academy.catalog.view','deny',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('site_admin_cannot_edit_self',v_out,false,'cannot_change_own_authorization');

  v_out := public.hg_admin_change_authorization(v_subject,'role',
    NULL,NULL,'site_admin',0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('site_promotion_separately_controlled',v_out,false,'invalid_role_change');

  v_out := public.hg_admin_change_authorization(v_subject,'permission',
    'academy.permissions.manage_lower','allow',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('role_only_allow_denied',v_out,false,'role_only_permission_cannot_be_granted');

  -- Successful update + version, audit, duplicate, stale write, and reset.
  SELECT count(*) INTO v_audit_before FROM app_private.permission_audit_events
    WHERE target_user_id=v_subject AND actor_user_id=v_site;
  v_out := public.hg_admin_change_authorization(v_subject,'permission',
    'site.settings.manage','allow',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('site_grants_individual',v_out,true,NULL,true,1);

  INSERT INTO pg_temp.hg_authz_62_results
  SELECT 'override_persisted_in_transaction',
    EXISTS(SELECT 1 FROM app_private.member_permission_overrides
      WHERE user_id=v_subject AND permission_key='site.settings.manage' AND effect='allow'),
    'inside test transaction';

  v_out := public.hg_admin_change_authorization(v_subject,'permission',
    'site.settings.manage','allow',NULL,1,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('same_effect_noop',v_out,true,NULL,false,1);

  v_out := public.hg_admin_change_authorization(v_subject,'permission',
    'site.settings.manage','deny',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('stale_revision_rejected',v_out,false,'revision_conflict');

  v_out := public.hg_admin_change_authorization(v_subject,'permission',
    'site.settings.manage','deny',NULL,1,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('site_denies_individual',v_out,true,NULL,true,2);

  v_out := public.hg_admin_change_authorization(v_subject,'permission',
    'site.settings.manage','inherit',NULL,2,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('restore_inherited',v_out,true,NULL,true,3);

  INSERT INTO pg_temp.hg_authz_62_results
  SELECT 'override_removed_after_inherit',
    NOT EXISTS(SELECT 1 FROM app_private.member_permission_overrides
      WHERE user_id=v_subject AND permission_key='site.settings.manage'),
    'inside test transaction';

  SELECT count(*) INTO v_audit_after FROM app_private.permission_audit_events
    WHERE target_user_id=v_subject AND actor_user_id=v_site;
  INSERT INTO pg_temp.hg_authz_62_results
  VALUES('audit_written_for_success_and_denial',
    v_audit_after = v_audit_before+5,
    'audit rows added: '||(v_audit_after-v_audit_before)::text);

  INSERT INTO pg_temp.hg_authz_62_results
  SELECT 'audit_outcomes_exact',
    (SELECT count(*) FROM app_private.permission_audit_events
       WHERE target_user_id=v_subject AND actor_user_id=v_site
         AND outcome='allowed') = 4
    AND (SELECT count(*) FROM app_private.permission_audit_events
       WHERE target_user_id=v_subject AND actor_user_id=v_site
         AND outcome='denied') >= 3,
    '4 additional allowed rows and at least 3 denied rows in this fixture';

  INSERT INTO pg_temp.hg_authz_62_results
  SELECT 'revision_after_grant_deny_inherit',
    (SELECT revision FROM app_private.member_permission_revisions
       WHERE user_id=v_subject) = 3,
    'expected final revision 3';

  -- Academy admin may operate on lower roles and held Academy privileges only.
  PERFORM pg_temp.hg_authz_62_claims('academy');
  v_out := public.hg_admin_change_authorization(v_academy_peer,'permission',
    'academy.catalog.view','deny',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('academy_peer_denied',v_out,false,'equal_or_higher_role');

  v_out := public.hg_admin_change_authorization(v_other_site,'permission',
    'academy.catalog.view','deny',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('academy_cannot_edit_site',v_out,false,'site_admin_protected');

  v_out := public.hg_admin_change_authorization(v_member,'permission',
    'site.settings.manage','allow',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('academy_cannot_grant_site_permission',v_out,false,'cannot_manage_permission_not_possessed');

  v_out := public.hg_admin_change_authorization(v_member,'permission',
    'academy.catalog.view','deny',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('academy_denies_lower_member',v_out,true,NULL,true,1);

  v_out := public.hg_admin_change_authorization(v_role_subject,'role',
    NULL,NULL,'instructor',0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('academy_promotes_to_instructor',v_out,true,NULL,true,1);

  v_out := public.hg_admin_change_authorization(v_second_role_subject,'role',
    NULL,NULL,'academy_admin',0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('academy_cannot_promote_peer',v_out,false,'academy_admin_cannot_promote_peers');

  -- Actor's own denied permission must prevent indirect role-bundle delegation.
  INSERT INTO app_private.member_permission_overrides
    (user_id,permission_key,effect,changed_by,reason)
  VALUES(v_academy,'academy.sessions.assigned.view','deny',v_site,'rollback test fixture');

  v_out := public.hg_admin_change_authorization(v_second_role_subject,'role',
    NULL,NULL,'instructor',0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('role_bundle_unheld_permission_denied',v_out,false,'role_transition_controls_unheld_permission');

  v_out := public.hg_admin_change_authorization(v_second_role_subject,'permission',
    'academy.sessions.assigned.view','allow',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('academy_cannot_delegate_unheld_permission',v_out,false,'cannot_manage_permission_not_possessed');

  INSERT INTO app_private.member_permission_overrides
    (user_id,permission_key,effect,changed_by,reason)
  VALUES(v_academy,'academy.permissions.manage_lower','deny',v_site,'rollback test fixture');

  v_out := public.hg_admin_change_authorization(v_second_role_subject,'permission',
    'academy.catalog.view','allow',NULL,0,'rollback test');
  PERFORM pg_temp.hg_authz_62_expect('academy_management_revoked',v_out,false,'academy_management_permission_denied');
END;
$tests$;

-- Mandatory fail-closed assertion while still inside the transaction.
-- If an assertion fails, the batch aborts and PostgreSQL rolls back the
-- transaction. Operators MUST confirm the connection is no longer aborted.
DO $assert$
DECLARE n bigint;
BEGIN
  SELECT count(*) INTO n FROM pg_temp.hg_authz_62_results WHERE NOT passed;
  IF n > 0 THEN
    RAISE EXCEPTION 'DEV authorization rollback tests FAILED: % cases',n;
  END IF;
  IF (SELECT count(*) FROM pg_temp.hg_authz_62_results) <> 29 THEN
    RAISE EXCEPTION 'Expected exactly 29 test cases';
  END IF;
END;
$assert$;

-- Results are ONLY visible during this transaction; the final ROLLBACK
-- must happen before interpreting the test outcome as complete.
SELECT case_name,passed,observed
FROM pg_temp.hg_authz_62_results
ORDER BY case_name;

SELECT count(*) AS test_count,
  count(*) FILTER (WHERE passed) AS passed,
  count(*) FILTER (WHERE NOT passed) AS failed
FROM pg_temp.hg_authz_62_results;

-- ABSOLUTELY REQUIRED: no test data, role changes, audit rows or overrides
-- may be committed. Audit identity SEQUENCE consumption is not rollbackable.
ROLLBACK;
