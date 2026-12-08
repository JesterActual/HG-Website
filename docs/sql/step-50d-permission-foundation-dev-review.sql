-- REVIEW ONLY — HostileGround-DEV; DO NOT EXECUTE WITHOUT SEPARATE APPROVAL.
-- Existing app_private.member_role_grants remains unchanged.
begin;
create table app_private.permission_catalog (
  permission_key text primary key check(permission_key ~ '^[a-z][a-z0-9_.]{2,95}$'),
  category text not null check(category in ('account','academy','instructor','academy_admin','site_admin')),
  display_label text not null check(length(btrim(display_label)) between 1 and 100),
  help_text text not null check(length(btrim(help_text)) between 10 and 500),
  academy_scoped boolean not null default false,
  assignable boolean not null default true,
  feature_available boolean not null default false,
  created_at timestamptz not null default now()
);
create table app_private.role_permission_defaults (
  role text not null check(role in ('member','instructor','academy_admin')),
  permission_key text not null references app_private.permission_catalog(permission_key) on delete restrict,
  primary key(role,permission_key)
);
create table app_private.member_permission_overrides (
  user_id uuid not null references auth.users(id) on delete cascade,
  permission_key text not null references app_private.permission_catalog(permission_key) on delete restrict,
  effect text not null check(effect in ('allow','deny')),
  changed_by uuid references auth.users(id) on delete set null,
  changed_at timestamptz not null default now(),
  reason text not null default '' check(length(reason)<=500),
  primary key(user_id,permission_key)
);
create table app_private.member_permission_revisions (
  user_id uuid primary key references auth.users(id) on delete cascade,
  revision bigint not null default 0 check(revision>=0),
  updated_at timestamptz not null default now()
);
create table app_private.permission_audit_events (
  id bigint generated always as identity primary key,
  request_id uuid not null,
  actor_user_id uuid,
  target_user_id uuid,
  operation text not null check(length(btrim(operation)) between 3 and 80),
  outcome text not null check(outcome in ('allowed','denied')),
  before_state jsonb,
  after_state jsonb,
  reason text not null default '' check(length(reason)<=500),
  recorded_at timestamptz not null default now()
);
create index permission_audit_target_time_idx on app_private.permission_audit_events(target_user_id,recorded_at desc);
create index permission_audit_actor_time_idx on app_private.permission_audit_events(actor_user_id,recorded_at desc);
alter table app_private.permission_catalog enable row level security;
alter table app_private.role_permission_defaults enable row level security;
alter table app_private.member_permission_overrides enable row level security;
alter table app_private.member_permission_revisions enable row level security;
alter table app_private.permission_audit_events enable row level security;
revoke all on table app_private.permission_catalog, app_private.role_permission_defaults,
 app_private.member_permission_overrides, app_private.member_permission_revisions,
 app_private.permission_audit_events from public,anon,authenticated;
insert into app_private.permission_catalog
 (permission_key,category,display_label,help_text,academy_scoped,assignable)
values
 ('profile.self.view','account','View own profile','View your own member profile after MFA verification.',false,true),
 ('profile.self.edit','account','Edit own profile','Edit your own member profile information after MFA.',false,true),
 ('academy.catalog.view','academy','View course catalog','Browse published Training Academy courses and sessions.',true,true),
 ('academy.registration.self','academy','Register for courses','Register for your own eligible Academy training sessions.',true,true),
 ('academy.sessions.assigned.view','instructor','View assigned sessions','See only training sessions assigned to this instructor.',true,true),
 ('academy.rosters.assigned.view','instructor','View assigned rosters','See only student rosters assigned to this instructor.',true,true),
 ('academy.attendance.assigned.edit','instructor','Record attendance','Record attendance at assigned training sessions only.',true,true),
 ('academy.courses.manage','academy_admin','Manage courses','Create and update Academy courses and prerequisites.',true,true),
 ('academy.sessions.manage','academy_admin','Manage sessions','Create and update Academy training sessions.',true,true),
 ('academy.enrollments.manage','academy_admin','Manage enrollments','Manage registrations, attendance lists and waitlists.',true,true),
 ('academy.instructors.assign','academy_admin','Assign instructors','Assign instructors to Academy training sessions.',true,true),
 ('academy.members.view','academy_admin','View Academy members','See member details relevant to Academy operations.',true,true),
 ('academy.permissions.manage_lower','academy_admin','Manage lower roles','Grant only possessed Academy permissions to Members or Instructors.',true,false),
 ('site.permissions.manage_all','site_admin','Manage site permissions','Administer the permissions of eligible site accounts.',false,false),
 ('site.settings.manage','site_admin','Manage site settings','Change protected site-wide configuration settings.',false,true),
 ('site.audit.view','site_admin','View security audit','Read protected permission change and access audit records.',false,true),
 ('site.admins.manage','site_admin','Manage administrator roles','Grant or revoke administrative roles through safeguarded operations.',false,false);
insert into app_private.role_permission_defaults(role,permission_key) values
 ('member','profile.self.view'),('member','profile.self.edit'),('member','academy.catalog.view'),
 ('member','academy.registration.self'),('instructor','academy.sessions.assigned.view'),
 ('instructor','academy.rosters.assigned.view'),('instructor','academy.attendance.assigned.edit'),
 ('academy_admin','academy.courses.manage'),('academy_admin','academy.sessions.manage'),
 ('academy_admin','academy.enrollments.manage'),('academy_admin','academy.instructors.assign'),
 ('academy_admin','academy.members.view'),('academy_admin','academy.permissions.manage_lower');
commit;
-- Site Admin is intentionally absent from defaults: ALWAYS inherits ALL catalog entries.
-- Site Admin per-user overrides must be ignored in the future resolver and rejected by the mutator.
-- This private-schema foundation alone does NOT grant access or enforce future API actions.
-- No UI, login, role bootstrap or permission APIs are enabled by this script.
