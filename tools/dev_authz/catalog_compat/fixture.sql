-- Synthetic catalog-only fixture. Run only inside the fresh network-none PG16
-- container created by run_local_catalog_compat.sh; no imported schema/data.
BEGIN;
CREATE ROLE anon NOLOGIN;
CREATE ROLE authenticated NOLOGIN;
CREATE ROLE authenticator NOLOGIN;
CREATE ROLE service_role NOLOGIN;
CREATE SCHEMA auth;
CREATE SCHEMA app_private;
CREATE SCHEMA hg_local_compat;
CREATE TABLE hg_local_compat.disposable_marker (id integer);
-- Remove the automatic PUBLIC function privilege before creating any dummy.
ALTER DEFAULT PRIVILEGES FOR ROLE postgres REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
CREATE TYPE auth.factor_type AS ENUM ('totp');
CREATE TYPE auth.factor_status AS ENUM ('unverified','verified');
CREATE TABLE auth.users (
 id uuid PRIMARY KEY, aud text, role text, email text,
 email_confirmed_at timestamptz, created_at timestamptz, updated_at timestamptz
);
CREATE TABLE auth.sessions (
 id uuid PRIMARY KEY, user_id uuid REFERENCES auth.users(id),
 created_at timestamptz, updated_at timestamptz, not_after timestamptz
);
CREATE TABLE auth.mfa_factors (
 id uuid PRIMARY KEY, user_id uuid REFERENCES auth.users(id),
 factor_type auth.factor_type, status auth.factor_status,
 created_at timestamptz, updated_at timestamptz
);
CREATE TABLE app_private.member_role_grants (
 user_id uuid, role text, fixture_note text,
 CONSTRAINT fixture_role_unique UNIQUE (user_id, role) INCLUDE (fixture_note)
);
CREATE TABLE app_private.member_permission_overrides (
 user_id uuid, permission_key text, effect text, changed_by uuid,
 changed_at timestamptz, reason text,
 CONSTRAINT fixture_two_columns CHECK (permission_key <> effect)
);
CREATE TABLE app_private.member_permission_revisions (
 user_id uuid PRIMARY KEY, revision bigint, updated_at timestamptz,
 CONSTRAINT fixture_single_column CHECK (revision >= 0),
 CONSTRAINT fixture_constant CHECK (true)
);
CREATE TABLE app_private.permission_audit_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 request_id uuid, actor_user_id uuid, target_user_id uuid,
 operation text, outcome text, before_state jsonb, after_state jsonb,
 reason text, recorded_at timestamptz
);
CREATE TABLE app_private.permission_catalog (
 permission_key text PRIMARY KEY, category text, display_label text,
 help_text text, academy_scoped boolean, assignable boolean,
 feature_available boolean, created_at timestamptz
);
CREATE TABLE app_private.role_permission_defaults (role text, permission_key text);
CREATE TABLE public.member_profiles (user_id uuid PRIMARY KEY, display_name text, updated_at timestamptz);
CREATE INDEX fixture_expression_index ON public.member_profiles (lower(display_name)) WHERE display_name IS NOT NULL;
ALTER TABLE public.member_profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY fixture_no_access ON public.member_profiles USING (false) WITH CHECK (false);
-- Names and argument types match the literal catalog selector only. These
-- stubs have no operational authorization behavior and are never invoked.
CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql AS 'SELECT NULL::uuid';
CREATE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql AS 'SELECT NULL::jsonb';
CREATE FUNCTION public.hg_admin_change_authorization(
 uuid, text, text DEFAULT NULL, text DEFAULT NULL, text DEFAULT NULL,
 bigint DEFAULT NULL, text DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path TO '' AS $dummy$BEGIN RAISE EXCEPTION 'HG_LOCAL_COMPATIBILITY_DUMMY_NEVER_CALL'; END;$dummy$;
REVOKE EXECUTE ON FUNCTION public.hg_admin_change_authorization(uuid,text,text,text,text,bigint,text) FROM PUBLIC, anon, authenticated, authenticator, service_role;
CREATE FUNCTION hg_local_compat.fixture_trigger() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END;';
CREATE TRIGGER fixture_when BEFORE UPDATE OF display_name ON public.member_profiles
 FOR EACH ROW WHEN (OLD.display_name IS DISTINCT FROM NEW.display_name)
 EXECUTE FUNCTION hg_local_compat.fixture_trigger();
COMMIT;
