"""Step 50d.97 staged catalog-only DEV collector; offline review, no live approval.

Separate from the mutation runner; no test SQL path, DSN input, or arbitrary
query input. The live entrypoint requires a future explicit approval.
"""
from __future__ import annotations

import argparse
import array
from datetime import datetime, timedelta, timezone
import getpass
import ctypes
import hashlib
import importlib.metadata
import json
import multiprocessing
import os
from pathlib import Path
import platform
import re
import signal
import socket
import stat
import sys
import time
import uuid
import warnings

from dataclasses import dataclass
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
from types import MappingProxyType

RPC_SIGNATURE = "public.hg_admin_change_authorization(uuid,text,text,text,text,bigint,text)"
TABLES = (
    "auth.users", "auth.sessions", "auth.mfa_factors",
    "app_private.member_role_grants", "app_private.member_permission_overrides",
    "app_private.member_permission_revisions", "app_private.permission_audit_events",
    "app_private.permission_catalog", "app_private.role_permission_defaults",
    "public.member_profiles",
)
# Every target is a literal in this reviewed source, not a SQL input.
TARGETS = """WITH targets AS (
 SELECT c.oid, n.oid AS namespace_oid, n.nspname || '.' || c.relname AS name
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname || '.' || c.relname IN (
 'auth.users','auth.sessions','auth.mfa_factors','app_private.member_role_grants',
 'app_private.member_permission_overrides','app_private.member_permission_revisions',
 'app_private.permission_audit_events','app_private.permission_catalog',
 'app_private.role_permission_defaults','public.member_profiles')
)"""
ROUTINES = TARGETS + """, routines AS (
 SELECT p.oid FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 WHERE (n.nspname='public' AND p.proname='hg_admin_change_authorization')
    OR (n.nspname='auth' AND p.proname IN ('uid','jwt'))
 UNION SELECT g.tgfoid FROM pg_catalog.pg_trigger g JOIN targets t ON t.oid=g.tgrelid
 UNION SELECT e.evtfoid FROM pg_catalog.pg_event_trigger e
)"""
# Exact fingerprint construction from the reviewed rollback runner.
FINGERPRINT_INPUT = "pg_catalog.jsonb_build_array(r.definition, r.proowner, r.proconfig, r.acl)::text"
FINGERPRINT = f"pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to({FINGERPRINT_INPUT}, 'UTF8')), 'hex')"

@dataclass(frozen=True)
class Query:
    sql: str
    fields: tuple
    minimum: int
    maximum: int
    key_count: int
    duplicate_full_rows: bool = False

def spec(sql, fields, minimum=0, maximum=2048, key_count=1, *, duplicate_full_rows=False):
    # The limit is part of the closed, source-defined query inventory. One
    # extra row proves overflow rather than silently truncating evidence.
    return Query(sql.strip() + f"\nLIMIT {maximum + 1}",
                 tuple(tuple(f.split(':')) for f in fields.split()),
                 minimum, maximum, key_count, duplicate_full_rows)

# Exact candidate profile; the managed build-to-number mapping requires
# independent operator review. No range, auto-discovery or PG16 fallback.
SERVER_PROFILE = "postgresql-17.12-linux-amd64-v3"
SERVER_VERSION = 170012
REPORTED_PROVIDER_VERSION = "17.12.0.002"
MAINTAIN_ROLE_OID = 6337

STRUCTURAL_QUERIES = MappingProxyType({
    "rpc": spec(f"""
SELECT p.oid::bigint, o.rolname::text, l.lanname::text,
 p.prorettype::bigint, p.prokind::text,p.provolatile::text,p.prosecdef,p.proretset,p.proisstrict,
 p.proparallel::text,p.pronargs::int,p.pronargdefaults::int,p.proargtypes::text,
 p.proallargtypes::text,p.proargmodes::text,p.proargdefaults::text,p.prosqlbody::text,
 p.proargnames::text,p.procost::text,p.prorows::text,p.prosupport::oid::bigint,p.protrftypes::text,p.proleakproof,
 p.proconfig::text,p.proconfig = ARRAY['search_path=""']::text[],
 p.proowner::bigint,p.pronamespace::bigint,p.prolang::bigint,p.provariadic::bigint,
 coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))::text,p.proacl IS NULL,
 (SELECT count(*) FROM pg_catalog.aclexplode(coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner)))),
 coalesce(n.nspacl,pg_catalog.acldefault('n',n.nspowner))::text,n.nspowner::bigint,
 (SELECT count(*) FROM pg_catalog.aclexplode(coalesce(n.nspacl,pg_catalog.acldefault('n',n.nspowner)))),
 pg_catalog.has_function_privilege('anon',p.oid,'EXECUTE'),
 pg_catalog.has_function_privilege('authenticated',p.oid,'EXECUTE'),
 EXISTS (SELECT 1 FROM pg_catalog.aclexplode(
   coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
   WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles o ON o.oid=p.proowner
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
WHERE p.oid=pg_catalog.to_regprocedure('{RPC_SIGNATURE}') AND p.prokind='f'
""", "oid:i owner:s language:s return_oid:i kind:s volatility:s definer:b set_return:b strict:b parallel:s nargs:i defaults:i args:s all_args:?s modes:?s raw_defaults:?s sql_body:?s arg_names:?s cost:s rows:s support:i transforms:?s leakproof:b config:?s empty_search_path:?b owner_oid:i namespace_oid:i language_oid:i variadic:i raw_acl:s default_acl:b acl_count:i schema_acl:s schema_owner:i schema_acl_count:i anon_execute:b authenticated_execute:b public_execute:b", 1, 1),
    "schema_acl": spec(f"""
SELECT a.grantor::bigint,a.grantee::bigint,a.privilege_type,a.is_grantable
FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 CROSS JOIN LATERAL pg_catalog.aclexplode(coalesce(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) a
WHERE p.oid=pg_catalog.to_regprocedure('{RPC_SIGNATURE}') ORDER BY 1,2,3,4
""", "grantor:i grantee:i privilege:s grantable:b", 0, 2048, 3),
    "rpc_acl": spec(f"""
SELECT a.grantor::bigint,a.grantee::bigint,a.privilege_type,a.is_grantable
FROM pg_catalog.pg_proc p CROSS JOIN LATERAL pg_catalog.aclexplode(
 coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
WHERE p.oid=pg_catalog.to_regprocedure('{RPC_SIGNATURE}')
ORDER BY 1,2,3,4
""", "grantor:i grantee:i privilege:s grantable:b", 0, 2048, 3),
    "roles": spec(f"""
SELECT r.oid::bigint,r.rolname::text,r.rolsuper,r.rolinherit,r.rolcreaterole,
 r.rolcreatedb,r.rolcanlogin,r.rolreplication,r.rolbypassrls,
 pg_catalog.has_function_privilege(r.oid,p.oid,'EXECUTE'),
 pg_catalog.has_schema_privilege(r.oid,p.pronamespace,'USAGE'),
 pg_catalog.has_function_privilege(r.oid,p.oid,'EXECUTE WITH GRANT OPTION'),
 pg_catalog.has_schema_privilege(r.oid,p.pronamespace,'USAGE WITH GRANT OPTION'),
 pg_catalog.has_schema_privilege(r.oid,p.pronamespace,'CREATE'),
 pg_catalog.has_schema_privilege(r.oid,p.pronamespace,'CREATE WITH GRANT OPTION')
FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_proc p
WHERE p.oid=pg_catalog.to_regprocedure('{RPC_SIGNATURE}') ORDER BY r.oid
""", "oid:i name:s super:b inherit:b create_role:b create_db:b login:b replication:b bypass_rls:b rpc_execute:b schema_usage:b rpc_grant:b schema_usage_grant:b schema_create:b schema_create_grant:b", 3),
    "server_version": spec("""
SELECT pg_catalog.current_setting('server_version_num')::int
""", "version:i", 1, 1),
    "role_paths": spec("""
SELECT r.oid::bigint,t.oid::bigint,
 pg_catalog.pg_has_role(r.oid,t.oid,'MEMBER'),
 pg_catalog.pg_has_role(r.oid,t.oid,'USAGE'),
 pg_catalog.pg_has_role(r.oid,t.oid,'SET'),
 pg_catalog.pg_has_role(r.oid,t.oid,'MEMBER WITH ADMIN OPTION')
FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_roles t ORDER BY 1,2
""", "role:i target:i member:b inherit:b set_role:b admin:b", 9, 65536, 2),
    "database": spec("""
SELECT d.oid::bigint,d.datdba::bigint,d.dathasloginevt,d.datlocprovider::text,
 d.datcollate::text,d.datctype::text,d.datlocale,d.daticurules,d.datcollversion,
 c.oid::bigint,c.collname::text,c.collnamespace::bigint,c.collowner::bigint,c.collprovider::text
FROM pg_catalog.pg_database d CROSS JOIN pg_catalog.pg_collation c
WHERE d.datname=current_database() AND c.oid=100
""", "oid:i owner:i has_login_event:b locale_provider:s collate:s ctype:s locale:?s icu_rules:?s coll_version:?s default_collation_oid:i default_collation_name:s default_collation_namespace:i default_collation_owner:i default_collation_provider:s", 1, 1),
    "graph_counts": spec(TARGETS + """
SELECT (SELECT count(*) FROM pg_catalog.pg_roles),
 (SELECT count(*) FROM pg_catalog.pg_auth_members),
 (SELECT count(*) FROM pg_catalog.pg_depend),
 (SELECT count(*) FROM pg_catalog.pg_type),
 (SELECT count(*) FROM pg_catalog.pg_proc),
 (SELECT count(*) FROM pg_catalog.pg_class),
 (SELECT count(*) FROM pg_catalog.pg_cast),
 (SELECT count(*) FROM pg_catalog.pg_foreign_table),
 (SELECT count(*) FROM pg_catalog.pg_inherits),
 (SELECT count(*) FROM pg_catalog.pg_constraint WHERE conrelid IN (SELECT oid FROM targets) OR confrelid IN (SELECT oid FROM targets)),
 (SELECT count(*) FROM pg_catalog.pg_index WHERE indrelid IN (SELECT oid FROM targets)),
 (SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid IN (SELECT oid FROM targets)),
 (SELECT count(*) FROM pg_catalog.pg_rewrite WHERE ev_class IN (SELECT oid FROM targets)),
 (SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid IN (SELECT oid FROM targets)),
 (SELECT count(*) FROM pg_catalog.pg_event_trigger),
 (SELECT count(*) FROM pg_catalog.pg_extension),
 (SELECT count(*) FROM pg_catalog.pg_foreign_server),
 (SELECT count(*) FROM pg_catalog.pg_sequence),
 (SELECT count(*) FROM pg_catalog.pg_namespace),
 (SELECT count(*) FROM pg_catalog.pg_language),
 (SELECT count(*) FROM pg_catalog.pg_index),
 (SELECT count(*) FROM pg_catalog.pg_publication),
 (SELECT count(*) FROM pg_catalog.pg_publication_rel),
 (SELECT count(*) FROM pg_catalog.pg_publication_namespace),
 (SELECT count(*) FROM pg_catalog.pg_shdepend WHERE dbid=0 OR dbid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())),
 (SELECT count(*) FROM pg_catalog.pg_subscription s WHERE s.subdbid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database()))
""", "roles:i memberships:i dependencies:i types:i routine_catalog:i relation_catalog:i casts:i foreign_tables:i inheritance:i constraints:i indexes:i triggers:i rules:i policies:i event_triggers:i extensions:i foreign_servers:i sequence_catalog:i namespaces:i languages:i index_catalog:i publications:i publication_relations:i publication_schemas:i shared_dependencies:i subscriptions:i", 1, 1),
    "event_triggers": spec("""
SELECT e.oid::bigint,e.evtname::text,e.evtevent::text,e.evtenabled::text,
 e.evtfoid::bigint,e.evttags::text,e.evtowner::bigint FROM pg_catalog.pg_event_trigger e ORDER BY 1
""", "oid:i name:s event:s enabled:s function:i tags:?s owner:i"),
    "preload": spec("""
SELECT pg_catalog.current_setting('shared_preload_libraries'),
 pg_catalog.current_setting('session_preload_libraries'),
 pg_catalog.current_setting('local_preload_libraries')
""", "shared:s session:s local:s", 1, 1),
    "subscriptions": spec("""
SELECT s.oid::bigint,s.subname::text,s.subenabled,s.subfailover FROM pg_catalog.pg_subscription s
JOIN pg_catalog.pg_database d ON d.oid=s.subdbid WHERE d.datname=current_database() ORDER BY 1
""", "oid:i name:s enabled:b failover:b"),
    "memberships": spec("""
SELECT m.roleid::bigint,m.member::bigint,m.grantor::bigint,
 m.admin_option,m.inherit_option,m.set_option
FROM pg_catalog.pg_auth_members m ORDER BY 1,2,3
""", "role:i member:i grantor:i admin:b inherit:b set_role:b", key_count=3),
    "relations": spec(TARGETS + """
SELECT t.name,c.oid::bigint,c.relkind::text,c.relpersistence::text,
 c.relowner::bigint,c.relrowsecurity,c.relforcerowsecurity,c.relispartition,
 c.relacl::text,n.nspacl::text,n.nspowner::bigint,n.oid::bigint
FROM targets t JOIN pg_catalog.pg_class c ON c.oid=t.oid
 JOIN pg_catalog.pg_namespace n ON n.oid=t.namespace_oid ORDER BY t.name
""", "name:s oid:i kind:s persistence:s owner:i rls:b force_rls:b partition:b acl:?s schema_acl:?s schema_owner:i namespace_oid:i", 10, 10),
    "columns": spec(TARGETS + """
SELECT t.name,a.attnum::int,a.attname::text,a.atttypid::bigint,
 a.atttypmod::text,a.attnotnull,
 a.attidentity::text,a.attgenerated::text,a.attacl::text,a.attcollation::bigint,
 d.adbin::text,coalesce(d.oid,0)::bigint
FROM targets t JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid
 LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
WHERE a.attnum>0 AND NOT a.attisdropped ORDER BY 1,2
""", "relation:s number:i name:s type_oid:i typmod:s not_null:b identity:s generated:s acl:?s collation:i expression:?s default_oid:i", 10, 2048, 2),
    "types": spec(TARGETS + """
SELECT y.oid::bigint,n.nspname::text,y.typname::text,y.typtype::text,
 y.typcategory::text,y.typbasetype::bigint,y.typelem::bigint,
 y.typinput::oid::bigint,y.typoutput::oid::bigint,y.typreceive::oid::bigint,
 y.typsend::oid::bigint,y.typmodin::oid::bigint,y.typmodout::oid::bigint,
 y.typrelid::bigint,y.typowner::bigint,y.typnamespace::bigint,y.typisdefined,y.typlen::text,y.typbyval,y.typcollation::bigint,
 CASE WHEN y.oid IN (SELECT a.atttypid FROM pg_catalog.pg_attribute a JOIN targets t ON t.oid=a.attrelid WHERE a.attnum>0 AND NOT a.attisdropped) THEN y.typdefaultbin::text END,
 CASE WHEN y.oid IN (SELECT a.atttypid FROM pg_catalog.pg_attribute a JOIN targets t ON t.oid=a.attrelid WHERE a.attnum>0 AND NOT a.attisdropped) THEN y.typdefault END
FROM pg_catalog.pg_type y JOIN pg_catalog.pg_namespace n ON n.oid=y.typnamespace
ORDER BY 1
""", "oid:i schema:s name:s kind:s category:s base:i element:i input:i output:i receive:i send:i typmodin:i typmodout:i relation:i owner:i namespace:i defined:b length:s byval:b collation:i raw_default:?s default:?s", 1, 8192),
    "casts": spec("""
SELECT c.oid::bigint,c.castsource::bigint,c.casttarget::bigint,c.castfunc::bigint,
 c.castcontext::text,c.castmethod::text FROM pg_catalog.pg_cast c ORDER BY 1
""", "oid:i source:i target:i function:i context:s method:s", 1, 8192),
    "routine_catalog": spec("""
SELECT p.oid::bigint,n.nspname::text,p.proname::text,p.proowner::bigint,
 l.lanname::text,p.prokind::text,p.prorettype::bigint,p.proargtypes::text,
 p.prosupport::oid::bigint,p.prosecdef,p.provolatile::text,
 CASE WHEN l.lanname='internal' THEN p.prosrc END,
 p.pronamespace::bigint,p.prolang::bigint,p.proisstrict,p.proretset,p.proparallel::text,
 p.provariadic::bigint,p.pronargdefaults::int,p.proallargtypes::text,p.proargmodes::text,
 p.proconfig::text,p.probin IS NOT NULL,p.prosqlbody IS NOT NULL,p.protrftypes::text,p.proleakproof,
 p.pronargs::int,p.proargnames::text,p.procost::text,p.prorows::text,
 p.proargdefaults IS NOT NULL,
 CASE WHEN p.oid IN (SELECT l2.lanplcallfoid FROM pg_catalog.pg_language l2 WHERE l2.lanname='plpgsql'
 UNION SELECT l2.laninline FROM pg_catalog.pg_language l2 WHERE l2.lanname='plpgsql'
 UNION SELECT l2.lanvalidator FROM pg_catalog.pg_language l2 WHERE l2.lanname='plpgsql')
 THEN p.prosrc=p.proname::text AND p.probin='$libdir/plpgsql' END
FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang ORDER BY 1
""", "oid:i schema:s name:s owner:i language:s kind:s return_oid:i args:s support:i definer:b volatility:s internal_source:?s namespace:i language_oid:i strict:b set_return:b parallel:s variadic:i defaults:i all_args:?s modes:?s config:?s has_binary:b has_sql_body:b transforms:?s leakproof:b nargs:i arg_names:?s cost:s rows:s has_arg_defaults:b standard_plpgsql_symbol:?b", 1, 16384),
    "relation_catalog": spec("""
SELECT c.oid::bigint,n.nspname::text,c.relname::text,c.relkind::text,c.relispartition,
 c.relowner::bigint,c.relpersistence::text,c.relnamespace::bigint
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace ORDER BY 1
""", "oid:i schema:s name:s kind:s partition:b owner:i persistence:s namespace:i", 10, 16384),
    "namespaces": spec("""
SELECT n.oid::bigint,n.nspname::text,n.nspowner::bigint FROM pg_catalog.pg_namespace n ORDER BY 1
""", "oid:i name:s owner:i", 1, 8192),
    "languages": spec("""
SELECT l.oid::bigint,l.lanname::text,l.lanispl,l.lanpltrusted,l.lanplcallfoid::bigint,
 l.lanowner::bigint,l.laninline::bigint,l.lanvalidator::bigint
FROM pg_catalog.pg_language l ORDER BY 1
""", "oid:i name:s procedural:b trusted:b handler:i owner:i inline:i validator:i", 1, 256),
    "enums": spec("""
SELECT y.typname::text,e.enumsortorder::text,e.enumlabel::text
FROM pg_catalog.pg_type y JOIN pg_catalog.pg_namespace n ON n.oid=y.typnamespace
 JOIN pg_catalog.pg_enum e ON e.enumtypid=y.oid
WHERE n.nspname='auth' AND y.typname IN ('factor_type','factor_status')
ORDER BY 1,e.enumsortorder
""", "type:s order:s label:s", 3, 100, 2),
    "constraints": spec(TARGETS + """
SELECT c.oid::bigint,c.conrelid::bigint,c.confrelid::bigint,
 c.conname::text,c.contype::text,c.convalidated,c.condeferrable,c.condeferred,
 c.conbin::text,c.conkey::text,c.confkey::text,c.confupdtype::text,c.confdeltype::text,c.conindid::bigint
FROM pg_catalog.pg_constraint c
WHERE c.conrelid IN (SELECT oid FROM targets) OR c.confrelid IN (SELECT oid FROM targets)
ORDER BY 1
""", "oid:i relation:i referenced:i name:s kind:s validated:b deferrable:b deferred:b raw_expression:?s columns:?s referenced_columns:?s update_action:s delete_action:s index_oid:i"),
    "indexes": spec(TARGETS + """
SELECT i.indexrelid::bigint,t.name,i.indisvalid,i.indisready,i.indisunique,
 i.indexprs::text,i.indpred::text,i.indkey::text,i.indclass::text,i.indcollation::text,i.indrelid::bigint
FROM targets t JOIN pg_catalog.pg_index i ON i.indrelid=t.oid ORDER BY 1
""", "oid:i relation:s valid:b ready:b unique:b raw_expression:?s raw_predicate:?s columns:s opclasses:s collations:s relation_oid:i"),
    "index_catalog": spec("""
SELECT i.indexrelid::bigint,i.indrelid::bigint,i.indisvalid,i.indisready,i.indisunique,
 i.indkey::text,i.indnkeyatts::int,i.indnatts::int,i.indislive
FROM pg_catalog.pg_index i ORDER BY 1
""", "oid:i relation:i valid:b ready:b unique:b columns:s keys:i attributes:i live:b", 1, 16384),
    "dependency_columns": spec(TARGETS + """, endpoints AS (
 SELECT oid FROM targets
 UNION SELECT conrelid FROM pg_catalog.pg_constraint WHERE confrelid IN (SELECT oid FROM targets)
 UNION SELECT confrelid FROM pg_catalog.pg_constraint WHERE conrelid IN (SELECT oid FROM targets) AND confrelid<>0
)
SELECT a.attrelid::bigint,a.attnum::int,a.atttypid::bigint,a.attidentity::text,a.attcollation::bigint
FROM pg_catalog.pg_attribute a JOIN endpoints e ON e.oid=a.attrelid
WHERE a.attnum>0 AND NOT a.attisdropped ORDER BY 1,2
""", "relation:i column:i type:i identity:s collation:i", 10, 8192, 2),
    "triggers": spec(TARGETS + """
SELECT g.oid::bigint,t.name,g.tgname::text,g.tgfoid::bigint,g.tgenabled::text,
 g.tgisinternal,g.tgdeferrable,g.tginitdeferred,g.tgqual::text,
 g.tgtype::int,g.tgattr::text,pg_catalog.encode(g.tgargs,'hex'),g.tgconstrrelid::bigint,g.tgconstraint::bigint,g.tgconstrindid::bigint
FROM pg_catalog.pg_trigger g JOIN targets t ON t.oid=g.tgrelid ORDER BY 1
""", "oid:i relation:s name:s function:i enabled:s internal:b deferrable:b deferred:b raw_condition:?s type:i columns:s args:s constraint_relation:i constraint_oid:i index_oid:i"),
    "rules": spec(TARGETS + """
SELECT w.oid::bigint,t.name,w.rulename::text,w.ev_enabled::text,
 w.ev_qual::text,w.ev_action::text,w.ev_type::text,w.is_instead
FROM pg_catalog.pg_rewrite w JOIN targets t ON t.oid=w.ev_class ORDER BY 1
""", "oid:i relation:s name:s enabled:s raw_condition:s raw_action:s event:s instead:b"),
    "policies": spec(TARGETS + """
SELECT p.oid::bigint,t.name,p.polname::text,p.polcmd::text,p.polpermissive,
 p.polroles::text,p.polqual::text,p.polwithcheck::text
FROM pg_catalog.pg_policy p JOIN targets t ON t.oid=p.polrelid ORDER BY 1
""", "oid:i relation:s name:s command:s permissive:b roles:s using:?s check:?s"),
    "inheritance": spec(TARGETS + """
SELECT i.inhrelid::bigint,i.inhparent::bigint,i.inhseqno::int,i.inhdetachpending
FROM pg_catalog.pg_inherits i ORDER BY 1,2,3
""", "child:i parent:i seq:i detach_pending:b", key_count=3),
    # PG16/17 recordMultipleDependencies permits identical pg_depend entries.
    # Retain all physical rows for count/receipt reconciliation; only this
    # complete seven-field key can repeat. Relationship analysis uses sets.
    "dependencies": spec("""
SELECT d.classid::bigint,d.objid::bigint,d.objsubid::int,
 d.refclassid::bigint,d.refobjid::bigint,d.refobjsubid::int,d.deptype::text
FROM pg_catalog.pg_depend d ORDER BY 1,2,3,4,5,6,7
""", "class:i object:i sub:i refclass:i refobject:i refsub:i kind:s", 1, 65536, 7, duplicate_full_rows=True),
    "shared_dependencies": spec("""
SELECT d.dbid::bigint,d.classid::bigint,d.objid::bigint,d.objsubid::int,
 d.refclassid::bigint,d.refobjid::bigint,d.deptype::text
FROM pg_catalog.pg_shdepend d WHERE d.dbid=0 OR d.dbid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
ORDER BY 1,2,3,4,5,6,7
""", "database:i class:i object:i sub:i refclass:i refobject:i kind:s", 0, 16384, 7),
    "extensions": spec("""
SELECT e.oid::bigint,e.extname::text,e.extversion,n.nspname::text,e.extowner::bigint,e.extnamespace::bigint,e.extrelocatable
FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace ORDER BY 1
""", "oid:i name:s version:s schema:s owner:i namespace:i relocatable:b"),
    "foreign_servers": spec("""
SELECT s.oid::bigint,s.srvname::text,f.fdwname::text
FROM pg_catalog.pg_foreign_server s JOIN pg_catalog.pg_foreign_data_wrapper f ON f.oid=s.srvfdw ORDER BY 1
""", "oid:i name:s wrapper:s"),
    "foreign_tables": spec("""
SELECT f.ftrelid::bigint,f.ftserver::bigint FROM pg_catalog.pg_foreign_table f ORDER BY 1
""", "relation:i server:i", 0, 8192),
    "publications": spec("""
SELECT p.oid::bigint,p.pubname::text,p.puballtables,p.pubinsert,p.pubupdate,p.pubdelete,p.pubtruncate,p.pubviaroot
FROM pg_catalog.pg_publication p ORDER BY 1
""", "oid:i name:s all_tables:b insert:b update:b delete:b truncate:b via_root:b"),
    "publication_relations": spec(TARGETS + """
SELECT p.prpubid::bigint,p.prrelid::bigint,p.prattrs::text,p.prqual IS NOT NULL,
 CASE WHEN p.prrelid IN (SELECT oid FROM targets) THEN p.prqual::text END
FROM pg_catalog.pg_publication_rel p ORDER BY 1,2
""", "publication:i oid:i columns:?s has_filter:b raw_filter:?s", key_count=2),
    "publication_schemas": spec("""
SELECT p.pnpubid::bigint,n.nspname::text FROM pg_catalog.pg_publication_namespace p
JOIN pg_catalog.pg_namespace n ON n.oid=p.pnnspid
ORDER BY 1,2
""", "publication:i schema:s", key_count=2),
    "target_acl": spec(TARGETS + """, raw_acl AS (
 SELECT t.name AS relation,'table'::text AS scope,0 AS col,
  coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner)) AS acl
 FROM targets t JOIN pg_catalog.pg_class c ON c.oid=t.oid
 UNION ALL
 SELECT t.name,'schema',0,coalesce(n.nspacl,pg_catalog.acldefault('n',n.nspowner))
 FROM targets t JOIN pg_catalog.pg_namespace n ON n.oid=t.namespace_oid
 UNION ALL
 SELECT t.name,'column',a.attnum::int,coalesce(a.attacl,pg_catalog.acldefault('c',c.relowner))
 FROM targets t JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid
 JOIN pg_catalog.pg_class c ON c.oid=t.oid
 WHERE a.attnum>0 AND NOT a.attisdropped
)
SELECT r.relation,r.scope,r.col,a.grantor::bigint,a.grantee::bigint,a.privilege_type,a.is_grantable
FROM raw_acl r CROSS JOIN LATERAL pg_catalog.aclexplode(r.acl) a ORDER BY 1,2,3,4,5,6,7
""", "relation:s scope:s column:i grantor:i grantee:i privilege:s grantable:b", 0, 32768, 6),
    "target_acl_counts": spec(TARGETS + """
SELECT t.name,'table'::text,0,
 (SELECT count(*) FROM pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))))
FROM targets t JOIN pg_catalog.pg_class c ON c.oid=t.oid
UNION ALL
SELECT t.name,'schema',0,
 (SELECT count(*) FROM pg_catalog.aclexplode(coalesce(n.nspacl,pg_catalog.acldefault('n',n.nspowner))))
FROM targets t JOIN pg_catalog.pg_namespace n ON n.oid=t.namespace_oid
UNION ALL
SELECT t.name,'column',a.attnum::int,
 (SELECT count(*) FROM pg_catalog.aclexplode(coalesce(a.attacl,pg_catalog.acldefault('c',c.relowner))))
FROM targets t JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid
JOIN pg_catalog.pg_class c ON c.oid=t.oid
WHERE a.attnum>0 AND NOT a.attisdropped ORDER BY 1,2,3
""", "relation:s scope:s column:i count:i", 20, 4096, 3),
    "table_rights": spec(TARGETS + """
SELECT t.name,r.oid::bigint,pg_catalog.has_schema_privilege(r.oid,t.namespace_oid,'USAGE'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'SELECT'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'INSERT'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'UPDATE'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'DELETE'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'TRUNCATE'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'REFERENCES'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'TRIGGER'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'MAINTAIN'),
 pg_catalog.has_schema_privilege(r.oid,t.namespace_oid,'CREATE'),
 pg_catalog.has_schema_privilege(r.oid,t.namespace_oid,'USAGE WITH GRANT OPTION'),
 pg_catalog.has_schema_privilege(r.oid,t.namespace_oid,'CREATE WITH GRANT OPTION'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'SELECT WITH GRANT OPTION'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'INSERT WITH GRANT OPTION'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'UPDATE WITH GRANT OPTION'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'DELETE WITH GRANT OPTION'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'TRUNCATE WITH GRANT OPTION'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'REFERENCES WITH GRANT OPTION'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'TRIGGER WITH GRANT OPTION'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'MAINTAIN WITH GRANT OPTION')
FROM targets t CROSS JOIN pg_catalog.pg_roles r ORDER BY 1,2
""", "relation:s role:i usage:b select:b insert:b update:b delete:b truncate:b references:b trigger:b maintain:b create:b usage_grant:b create_grant:b select_grant:b insert_grant:b update_grant:b delete_grant:b truncate_grant:b references_grant:b trigger_grant:b maintain_grant:b", 30, 8192, 2),
    "column_rights": spec(TARGETS + """
SELECT t.name,r.oid::bigint,a.attnum::int,
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'SELECT'),
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'INSERT'),
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'UPDATE'),
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'REFERENCES'),
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'SELECT WITH GRANT OPTION'),
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'INSERT WITH GRANT OPTION'),
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'UPDATE WITH GRANT OPTION'),
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'REFERENCES WITH GRANT OPTION')
FROM targets t JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid
 CROSS JOIN pg_catalog.pg_roles r WHERE a.attnum>0 AND NOT a.attisdropped
 ORDER BY 1,2,3
""", "relation:s role:i column:i select:b insert:b update:b references:b select_grant:b insert_grant:b update_grant:b references_grant:b", 20, 65536, 3),
    "sequences": spec(TARGETS + """
SELECT DISTINCT s.oid::bigint,n.nspname::text,s.relname::text,t.name,d.refobjsubid::int,
 d.deptype::text,q.seqcache
FROM pg_catalog.pg_class s JOIN pg_catalog.pg_namespace n ON n.oid=s.relnamespace
 JOIN pg_catalog.pg_sequence q ON q.seqrelid=s.oid
 JOIN pg_catalog.pg_depend d ON d.classid='pg_catalog.pg_class'::regclass
 AND d.objid=s.oid AND d.refclassid='pg_catalog.pg_class'::regclass
 JOIN targets t ON t.oid=d.refobjid WHERE s.relkind='S' AND d.objsubid=0
 AND d.refobjsubid>0 AND d.deptype IN ('a','i') ORDER BY 1,4,5,6
""", "oid:i schema:s name:s relation:s column:i dependency:s cache:i", 0, 2048, 6),
    "sequence_catalog": spec("""
SELECT s.seqrelid::bigint,s.seqtypid::bigint,s.seqcache,s.seqcycle
FROM pg_catalog.pg_sequence s ORDER BY 1
""", "oid:i type:i cache:i cycle:b", 1, 8192),
    "catalog_ids": spec("""
SELECT c.relname::text,c.oid::bigint FROM pg_catalog.pg_class c
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='pg_catalog' AND c.relname IN
 ('pg_class','pg_proc','pg_type','pg_attrdef','pg_constraint','pg_trigger','pg_rewrite','pg_policy',
 'pg_event_trigger','pg_extension','pg_cast','pg_operator','pg_opclass','pg_collation','pg_language','pg_authid','pg_tablespace','pg_namespace')
ORDER BY 1
""", "name:s oid:i", 18, 18),
    "routines": spec(ROUTINES + """
SELECT p.oid::bigint,n.nspname::text,p.proname::text,p.prokind::text,
 p.proowner::bigint,l.lanname::text,p.provolatile::text,p.prosecdef,p.proconfig::text,
 p.prosrc,p.probin,p.prosqlbody::text,p.proargdefaults::text,p.proargtypes::text,
 p.proallargtypes::text,p.prorettype::bigint,p.proargmodes::text,
 p.proargnames::text,p.procost::text,p.prorows::text,p.prosupport::oid::bigint,p.protrftypes::text,p.proleakproof,
 p.pronamespace::bigint,p.prolang::bigint,p.proisstrict,p.proretset,p.proparallel::text,
 p.provariadic::bigint,p.pronargs::int,p.pronargdefaults::int
FROM routines r JOIN pg_catalog.pg_proc p ON p.oid=r.oid
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang ORDER BY 1
""", "oid:i schema:s name:s kind:s owner:i language:s volatility:s definer:b config:?s raw_source:s raw_binary:?s raw_sql_body:?s raw_defaults:?s args:s all_args:?s return_oid:i modes:?s arg_names:?s cost:s rows:s support:i transforms:?s leakproof:b namespace:i language_oid:i strict:b set_return:b parallel:s variadic:i nargs:i defaults:i", 1),
    "activity": spec("""
SELECT coalesce(a.backend_type,'unknown'),coalesce(a.state,'unknown'),count(*)
FROM pg_catalog.pg_stat_activity a WHERE a.datname=current_database()
 AND a.pid<>pg_catalog.pg_backend_pid() GROUP BY 1,2 ORDER BY 1,2
""", "backend_type:s state:s count:i", 0, 256, 2),
})

# Definition collection is intentionally limited to the exact RPC. No generic
# expression, object-description, trigger, index, view or policy deparser is
# available. Raw structural fields remain the only representation of those.
DEFINITION_QUERIES = MappingProxyType({
    "rpc_definition": spec(f"""
WITH r AS MATERIALIZED (
 SELECT p.oid,p.proowner,p.proconfig,coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner)) AS acl,
 pg_catalog.pg_get_functiondef(p.oid) AS definition
 FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure('{RPC_SIGNATURE}') AND p.prokind='f'
)
SELECT r.oid::bigint,r.definition,{FINGERPRINT},r.proowner::bigint,r.proconfig::text,r.acl::text,{FINGERPRINT_INPUT} FROM r
""", "oid:i definition:s fingerprint:s owner:i config:?s acl:s fingerprint_input:s", 1, 1),
})
# Union for offline fixture inspection only; dispatch is stage-specific.
QUERIES = MappingProxyType({**STRUCTURAL_QUERIES, **DEFINITION_QUERIES})


PROJECT = "msyfebqblforuvohwxpr"
HOST = f"db.{PROJECT}.supabase.co"
LOCK = Path("/opt/hg-reviewed-runtime/requirements-live.lock")
LOCK_SHA = "e1241b65be82b20333f796a1322d044a1fea70a54ae1fed0c4c68f8e491ed090"
SESSION_OPTIONS = ("-c statement_timeout=35000 -c lock_timeout=3000 "
                   "-c idle_in_transaction_session_timeout=45000 -c transaction_timeout=48000 "
                   "-c TimeZone=UTC -c DateStyle=ISO,YMD -c search_path=pg_catalog "
                   "-c default_transaction_read_only=on")
VERIFY_OPTIONS = SESSION_OPTIONS.replace("statement_timeout=35000", "statement_timeout=1000").replace(
    "lock_timeout=3000", "lock_timeout=500").replace("idle_in_transaction_session_timeout=45000", "idle_in_transaction_session_timeout=3000").replace(
    "transaction_timeout=48000", "transaction_timeout=4000")
SETTINGS = """SELECT current_user,session_user,current_database(),
 pg_catalog.current_setting('statement_timeout'),pg_catalog.current_setting('lock_timeout'),
 pg_catalog.current_setting('idle_in_transaction_session_timeout'),
 pg_catalog.current_setting('transaction_timeout'),pg_catalog.current_setting('event_triggers'),
 pg_catalog.current_setting('application_name'),pg_catalog.current_setting('TimeZone'),
 pg_catalog.current_setting('DateStyle'),pg_catalog.current_setting('search_path'),
 pg_catalog.current_setting('default_transaction_read_only'),
 pg_catalog.current_setting('transaction_read_only'),
 pg_catalog.current_setting('server_version_num')"""
IDENTITY = """SELECT pid,backend_start,application_name FROM pg_catalog.pg_stat_activity
 WHERE pid=pg_catalog.pg_backend_pid()"""
TX_STATE = """SELECT pg_catalog.current_setting('transaction_read_only'),
 pg_catalog.current_setting('transaction_isolation'), current_user, session_user,
 pg_catalog.current_setting('statement_timeout'),pg_catalog.current_setting('lock_timeout'),
 pg_catalog.current_setting('idle_in_transaction_session_timeout'),pg_catalog.current_setting('transaction_timeout'),
 pg_catalog.current_setting('event_triggers'),pg_catalog.current_setting('server_version_num'),
 pg_catalog.current_setting('default_transaction_read_only'),pg_catalog.current_setting('search_path')"""
BEGIN = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY"
ROLLBACK = "ROLLBACK"
ABSENT = """SELECT count(*) FROM pg_catalog.pg_stat_activity
 WHERE pid<>pg_catalog.pg_backend_pid()
 AND (application_name=%s OR (pid=%s::integer AND backend_start=%s::timestamptz))"""
PHASE_SECONDS = 50
HANDSHAKE_SECONDS = 10
STOP_GRACE = 5
ABSENCE_SECONDS = 8
VERIFY_PHASE_SECONDS = 18
EVIDENCE_SECONDS = 10
POLL_SECONDS = .25
# Conservatively require the existing baseline and quiet-window approval to
# cover both phases. No clock skew or future observation grace is accepted.
EVIDENCE_MAX_AGE_SECONDS = 3600
COLLECT_RESERVE_SECONDS = PHASE_SECONDS + VERIFY_PHASE_SECONDS + EVIDENCE_SECONDS + 2*STOP_GRACE
VERIFY_RESERVE_SECONDS = VERIFY_PHASE_SECONDS + EVIDENCE_SECONDS + STOP_GRACE
EVENT_TRIGGER_TYPE_OID = 3838
MAX_PACKET = 4096
MAX_FIELD_BYTES = 128 * 1024
MAX_EVIDENCE_BYTES = 32 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
TAG = re.compile(r"hg-preflight128-[0-9a-f]{32}(?:-verify)?")
CODES = frozenset({
    "approval_required", "unsafe_environment", "runtime_mismatch", "ca_invalid",
    "connection_failed", "connection_mismatch", "state_mismatch", "settings_mismatch",
    "unsupported_server", "identity_invalid", "query_not_allowed", "query_failed",
    "result_invalid", "result_limit", "rpc_mismatch", "privilege_exposed",
    "relation_mismatch", "contract_mismatch", "cleanup_uncertain", "backend_present",
    "worker_timeout", "worker_protocol", "worker_failed", "evidence_failed",
    "operator_interrupted", "credentials_unavailable", "inventory_drift",
    "deparse_unproven", "dependency_unresolved", "privilege_incomplete",
    "provenance_mismatch", "deadline_exceeded", "evidence_unavailable",
    "startup_unproven", "server_baseline_mismatch", "collation_unresolved", "replication_unresolved",
    "evidence_expired"
})

class Blocked(Exception):
    def __init__(self, code):
        self.code = code if code in CODES else "worker_failed"
        super().__init__(self.code)

def require(ok, code):
    if not ok:
        raise Blocked(code)


# Only fixed diagnostic categories and a five-character SQLSTATE may leave
# the local compatibility console. Exception text, SQL, values and driver
# diagnostics are never attached to or formatted by this exception.
QUERY_DETAILS = frozenset({
    "catalog_query", "control_query", "result_container", "row_limit",
    "minimum_rows", "row_shape", "field_type", "field_size", "integer_range",
    "null_key", "duplicate_key", "policy_invalid",
})


class QueryIssue(Blocked):
    def __init__(self, code, detail, sqlstate=None):
        super().__init__(code)
        self.detail = detail if type(detail) is str and detail in QUERY_DETAILS else "policy_invalid"
        self.sqlstate = sqlstate if type(sqlstate) is str and re.fullmatch(r"[0-9A-Z]{5}", sqlstate) else None


def safe_sqlstate(exc):
    try:
        value = getattr(exc, "sqlstate", None)
        return value if type(value) is str and re.fullmatch(r"[0-9A-Z]{5}", value) else None
    except Exception:
        return None


def require_result(ok, code, detail):
    if not ok:
        raise QueryIssue(code, detail)

def check_environment(env):
    # Explicit kwargs, no DSN/fallback, no inherited libpq service/auth/TLS
    # overrides. Reject executable/import injection variables as well.
    forbidden = {"HG_DEV_ROLLBACK_DSN", "HG_DEV_PREFLIGHT_DSN", "LD_PRELOAD",
                 "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONHOME",
                 "SSL_CERT_FILE", "SSL_CERT_DIR", "OPENSSL_CONF", "OPENSSL_MODULES",
                 "KRB5_CONFIG", "KRB5CCNAME"}
    require(not any(k.startswith("PG") or k in forbidden for k in env),
            "unsafe_environment")

def check_runtime():
    # The image identity/egress are independent operator review gates; version
    # and lock checks alone are not attestation of image/host integrity.
    try:
        require(os.geteuid() == 65534 and os.getegid() == 65534
                and platform.python_implementation() == "CPython"
                and tuple(sys.version_info[:3]) == (3,12,16)
                and platform.system() == "Linux" and platform.machine() == "x86_64"
                and sys.flags.isolated, "runtime_mismatch")
        for p, mode in ((LOCK.parent,0o755),(LOCK,0o444)):
            st = p.lstat()
            require(st.st_uid == st.st_gid == 0 and stat.S_IMODE(st.st_mode) == mode
                    and (stat.S_ISDIR(st.st_mode) if p == LOCK.parent else stat.S_ISREG(st.st_mode))
                    and not os.access(p,os.W_OK), "runtime_mismatch")
        require(os.access("/opt",os.X_OK) and not os.access("/opt",os.W_OK)
                and os.access(LOCK.parent,os.X_OK) and os.access(LOCK,os.R_OK)
                and hashlib.sha256(LOCK.read_bytes()).hexdigest() == LOCK_SHA,
                "runtime_mismatch")
        import psycopg
        require(psycopg.__version__ == "3.2.9" and psycopg.pq.__impl__ == "binary"
                and psycopg.pq.version() == 170005
                and importlib.metadata.version("psycopg") == "3.2.9"
                and importlib.metadata.version("psycopg-binary") == "3.2.9"
                and importlib.metadata.version("typing-extensions") == "4.15.0",
                "runtime_mismatch")
        return psycopg
    except Blocked: raise
    except Exception:
        raise Blocked("runtime_mismatch") from None

def check_ca(path, expected):
    try:
        p = Path(path)
        require(p.is_absolute() and bool(HEX.fullmatch(expected)), "ca_invalid")
        # The trusted CA must be mounted read-only at a canonical non-symlink
        # path with root-owned non-writable ancestors; do not permit swaps.
        require(p.resolve(strict=True) == p, "ca_invalid")
        for d in p.parents:
            st = d.lstat()
            require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0
                    and not st.st_mode & 0o022 and not os.access(d,os.W_OK), "ca_invalid")
        st = p.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid == 0
                and not st.st_mode & 0o022 and not os.access(p,os.W_OK)
                and 0 < st.st_size <= 1024*1024, "ca_invalid")
        require(hashlib.sha256(p.read_bytes()).hexdigest() == expected, "ca_invalid")
        return str(p)
    except Blocked: raise
    except Exception:
        raise Blocked("ca_invalid") from None

def require_state(conn, state):
    require(conn.autocommit is True and conn.closed is False
            and conn.info.transaction_status == state, "state_mismatch")

def one(conn, sql, state, params=None):
    # Internal control query allowlist, with only fixed cleanup parameters.
    require(sql in (SETTINGS, IDENTITY, TX_STATE, ABSENT), "query_not_allowed")
    require((sql == ABSENT and isinstance(params,tuple) and len(params)==3)
            or (sql != ABSENT and params is None), "query_not_allowed")
    require_state(conn,state)
    check_freshness()
    try:
        cur = conn.execute(sql) if params is None else conn.execute(sql,params)
        rows = cur.fetchmany(2)
    except Exception as exc:
        raise QueryIssue("query_failed", "control_query", safe_sqlstate(exc)) from None
    check_freshness()
    require_state(conn,state)
    require(isinstance(rows,(list,tuple)) and len(rows)==1
            and isinstance(rows[0],(list,tuple)), "result_invalid")
    return tuple(rows[0])

def check_connection(conn, tag):
    require((conn.info.host,conn.info.port,conn.info.dbname,conn.info.user)
            == (HOST,5432,"postgres","postgres")
            and conn.pgconn.ssl_in_use is True, "connection_mismatch")
    require_state(conn,0)
    # The handshake is checked before the first application SQL. Login
    # hooks run earlier; separate preconnect evidence is mandatory.
    version = conn.info.server_version
    require(type(version) is int and version == SERVER_VERSION, "unsupported_server")
    row = one(conn,SETTINGS,0)
    require(row == (("postgres","postgres","postgres") +
                    session_limits(tag.endswith("-verify")) + ("on",tag,"UTC","ISO, YMD","pg_catalog","on","on",str(version))),
            "settings_mismatch")
    return version

def session_limits(verify=False):
    return ("1s","500ms","3s","4s") if verify else ("35s","3s","45s","48s")


_FRESHNESS=ContextVar("preflight_freshness",default=None)


def freshness_context(fn):
    @wraps(fn)
    def guarded(*args,**kwargs):
        if _FRESHNESS.get() is not None:
            return fn(*args,**kwargs)
        token=_FRESHNESS.set([None])
        try: return fn(*args,**kwargs)
        finally: _FRESHNESS.reset(token)
    return guarded


@freshness_context
def connect(tag, password, ca, ca_sha, prov):
    require_profile(prov)
    require(ca_sha==prov["ca_sha256"],"provenance_mismatch")
    require(bool(TAG.fullmatch(tag)) and isinstance(password,str) and bool(password),
            "credentials_unavailable")
    check_environment(os.environ)
    psycopg = check_runtime()
    rootcert = check_ca(ca,ca_sha)
    # No user DSN. All connection parameters fixed except private password
    # and independently fingerprinted CA. No fallback to a libpq passfile.
    require_profile(prov,minimum_remaining=VERIFY_RESERVE_SECONDS if tag.endswith("-verify") else COLLECT_RESERVE_SECONDS)
    try:
        return psycopg.connect(host=HOST,port=5432,dbname="postgres",user="postgres",
            password=password,sslmode="verify-full",sslrootcert=rootcert,
            sslcertmode="disable",gssencmode="disable",connect_timeout=5,
            autocommit=True,options=VERIFY_OPTIONS if tag.endswith("-verify") else SESSION_OPTIONS,application_name=tag)
    except Exception:
        raise Blocked("connection_failed") from None

def validate_identity(value,tag):
    require(isinstance(value,(list,tuple)) and len(value)==3
            and type(value[0]) is int and 0<value[0]<=2147483647
            and isinstance(value[1],str) and len(value[1])<=40 and value[2]==tag,
            "identity_invalid")
    try:
        require(bool(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)",value[1])),
                "identity_invalid")
        stamp = datetime.fromisoformat(value[1])
        require(stamp.utcoffset()==timedelta(0), "identity_invalid")
    except Blocked: raise
    except Exception:
        raise Blocked("identity_invalid") from None
    return (value[0],stamp.astimezone(timezone.utc).isoformat(),tag)

def distinct_backends(original,verifier,tag):
    return validate_identity(original,tag)[:2]!=validate_identity(verifier,tag+"-verify")[:2]

def read_identity(conn,tag):
    row = one(conn,IDENTITY,0)
    require(len(row)==3 and row[0]==conn.info.backend_pid and isinstance(row[1],datetime),
            "identity_invalid")
    return validate_identity((row[0],row[1].isoformat(),row[2]),tag)

def check_tx_settings(conn, *, verify=False):
    require(one(conn,TX_STATE,2)==("on","repeatable read","postgres","postgres",
        *session_limits(verify),"on",str(SERVER_VERSION),"on","pg_catalog"),"state_mismatch")


def start_readonly(conn, *, verify=False):
    require_state(conn,0)
    check_freshness()
    try:
        cur=conn.execute(BEGIN)
    except Exception:
        raise Blocked("query_failed") from None
    require(cur.statusmessage=="BEGIN","state_mismatch")
    require_state(conn,2)
    check_tx_settings(conn,verify=verify)

def rollback(conn):
    # Always a NEW command; do not presume an error or close acknowledged it.
    try:
        cur=conn.execute(ROLLBACK)
        require(cur.statusmessage=="ROLLBACK","cleanup_uncertain")
        require_state(conn,0)
    except BaseException:
        raise Blocked("cleanup_uncertain") from None

def close_checked(conn):
    try:
        conn.close()
        require(conn.closed is True,"cleanup_uncertain")
    except BaseException:
        raise Blocked("cleanup_uncertain") from None

def validated_rows(rows,q):
    require_result(isinstance(rows,(list,tuple)),"result_invalid","result_container")
    require_result(len(rows)<=q.maximum,"result_limit","row_limit")
    require_result(len(rows)>=q.minimum,"result_invalid","minimum_rows")
    # An opt-in must cover the entire row, never a partial key. Only the
    # immutable dependencies registry entry opts in; no generic deduplication.
    require_result(not q.duplicate_full_rows or
                   (q is STRUCTURAL_QUERIES["dependencies"] and q.key_count==len(q.fields)),
                   "result_invalid","policy_invalid")
    seen=set()
    result=[]
    for row in rows:
        require_result(isinstance(row,(tuple,list)) and len(row)==len(q.fields),"result_invalid","row_shape")
        record={}
        for (name,kind),v in zip(q.fields,row):
            nullable=kind.startswith("?")
            typ={"s":str,"b":bool,"i":int}[kind[-1]]
            require_result((v is None and nullable) or type(v) is typ,"result_invalid","field_type")
            if type(v) is str:
                require_result(len(v.encode("utf-8"))<=MAX_FIELD_BYTES,"result_limit","field_size")
            if type(v) is int:
                require_result(0<=v<=9223372036854775807,"result_invalid","integer_range")
            record[name]=v
        key=tuple(row[:q.key_count])
        require_result(None not in key,"result_invalid","null_key")
        require_result(q.duplicate_full_rows or key not in seen,"result_invalid","duplicate_key")
        seen.add(key)
        result.append(record)
    return result

def query_metadata(conn,key,*,definition_gate=None,verify=False):
    registry=STRUCTURAL_QUERIES if definition_gate is None else DEFINITION_QUERIES
    require(type(key) is str and key in registry,"query_not_allowed")
    if definition_gate is not None:
        require(type(definition_gate) is DefinitionGate and definition_gate.connection_id==id(conn), "deparse_unproven")
    require_state(conn,2)
    check_tx_settings(conn,verify=verify)
    q=registry[key]
    check_freshness()
    try:
        rows=conn.execute(q.sql).fetchmany(q.maximum+1)
    except Exception as exc:
        raise QueryIssue("query_failed", "catalog_query", safe_sqlstate(exc)) from None
    require_state(conn,2)
    check_tx_settings(conn,verify=verify)
    result=validated_rows(rows,q)
    check_freshness()
    return result

REQUIRED_COLUMNS = {
    "auth.users": "id aud role email email_confirmed_at created_at updated_at",
    "auth.sessions": "id user_id created_at updated_at not_after",
    "auth.mfa_factors": "id user_id factor_type status created_at updated_at",
    "app_private.member_role_grants": "user_id role",
    "app_private.member_permission_overrides": "user_id permission_key effect changed_by changed_at reason",
    "app_private.member_permission_revisions": "user_id revision updated_at",
    "app_private.permission_audit_events": "id request_id actor_user_id target_user_id operation outcome before_state after_state reason recorded_at",
    "app_private.permission_catalog": "permission_key category display_label help_text academy_scoped assignable feature_available created_at",
    "app_private.role_permission_defaults": "role permission_key",
    "public.member_profiles": "user_id display_name updated_at",
}

EXPECTED_ROLES = frozenset(("postgres","anon","authenticated","authenticator","service_role"))
PROHIBITED = ("anon","authenticated")
# PostgreSQL 17 fixed relation OIDs (catalog headers); do not accept a self-consistent
# but relabeled dependency graph. Public namespace may be recreated and is
# resolved by independently collected name/OID, never assumed pinned.
CATALOG_OIDS = MappingProxyType({
    "pg_class":1259,"pg_proc":1255,"pg_type":1247,"pg_attrdef":2604,
    "pg_constraint":2606,"pg_trigger":2620,"pg_rewrite":2618,"pg_policy":3256,
    "pg_event_trigger":3466,"pg_extension":3079,"pg_cast":2605,"pg_operator":2617,
    "pg_opclass":2616,"pg_collation":3456,"pg_language":2612,"pg_authid":1260,
    "pg_tablespace":1213,"pg_namespace":2615})
CATALOG_CLASSES = frozenset(CATALOG_OIDS)
FIRST_UNPINNED_OID=12000

# These exact builtin OIDs/types are the only accepted RPC declaration types.
ARG_OIDS = (2950,25,25,25,25,20,25)
BUILTIN_TYPES = {2950:("uuid","uuid_in","uuid_out"),25:("text","textin","textout"),
                 20:("int8","int8in","int8out"),3802:("jsonb","jsonb_in","jsonb_out")}
# Strictly recognize NULL CONST serialized nodes, never parse arbitrary
# PostgreSQL node trees into executable expressions. Any unrecognized
# representation (including a non-NULL default) is a hard stop for deparse.
BUILTIN_IO_OIDS = {2950:(2952,2953),25:(46,47),20:(460,461),3802:(3806,3804)}
BUILTIN_LAYOUT = {2950:("U","16",False,0),25:("S","-1",False,100),
                  20:("N","8",True,0),3802:("U","-1",False,0)}
NULL_CONST = re.compile(r"\{CONST :consttype (20|25) :consttypmod -1 :constcollid (0|100)"
                        r" :constlen (8|-1) :constbyval (true|false) :constisnull true"
                        r" :location -?[0-9]+ :constvalue <>\}")

def canon(value):
    return json.dumps(value,ensure_ascii=False,allow_nan=False,sort_keys=True,separators=(",",":")).encode()

def sha(value):
    return hashlib.sha256(canon(value)).hexdigest()

def query_digest():
    return sha({"profile":SERVER_PROFILE,"structural_order":list(STRUCTURAL_QUERIES),
                "queries":{k:{"sql":q.sql,"fields":q.fields,"min":q.minimum,"max":q.maximum,
                              "key":q.key_count,"duplicate_full_rows":q.duplicate_full_rows}
                           for k,q in QUERIES.items()},
                "controls":[SETTINGS,IDENTITY,BEGIN,TX_STATE,ROLLBACK,ABSENT],
                "session_options":[SESSION_OPTIONS,VERIFY_OPTIONS]})

def inventory_digest(data):
    # Activity is intentionally not stable across independent sessions; a
    # fresh quiet-window review is separate from structural equality.
    return sha({k:v for k,v in data.items() if k!="activity"})

def closure(start,edges):
    seen=set(start)
    todo=list(seen)
    while todo:
        for nxt in edges.get(todo.pop(),()):
            if nxt not in seen:
                seen.add(nxt)
                todo.append(nxt)
    return seen

# Strict PostgreSQL aclitem[] text decoder. No evaluation of identifiers.
# Array-level escaping is distinct from SQL-identifier quoting in aclitems.
ACL_LETTERS={"a":"insert","r":"select","w":"update","d":"delete","D":"truncate",
             "x":"references","t":"trigger","m":"maintain","X":"execute","U":"usage","C":"create"}
def acl_array_items(raw):
    require(type(raw) is str and raw.startswith("{") and raw.endswith("}"),"privilege_incomplete")
    if raw=="{}": return []
    tokens=[]; i=1; end=len(raw)-1
    while i<end:
        token=""
        if raw[i]=='"':
            i+=1
            while i<end and raw[i]!='"':
                if raw[i]==chr(92):
                    i+=1; require(i<end,"privilege_incomplete")
                token+=raw[i]; i+=1
            require(i<end and raw[i]=='"',"privilege_incomplete"); i+=1
        else:
            while i<end and raw[i]!=",":
                require(raw[i] not in ('"',chr(92),"{","}"),"privilege_incomplete")
                token+=raw[i]; i+=1
        tokens.append(token)
        if i<end:
            require(raw[i]=="," and i+1<end,"privilege_incomplete"); i+=1
    return tokens

def normalized_acl_text(raw,names,allowed):
    tokens=acl_array_items(raw)
    # A quoted identifier may contain equals, slash, comma or doubled quotes.
    ident=r'(?:[^"=/]+|"(?:[^"]|"")*")'
    item=re.compile(r'('+ident+r')?=([a-zA-Z*]*)/('+ident+r')')
    def oid(name):
        if name is None: return 0
        if name.startswith('"'): name=name[1:-1].replace('""','"')
        require(name in names,"privilege_incomplete")
        return names[name]
    result=set()
    for token in tokens:
        m=item.fullmatch(token)
        require(m is not None,"privilege_incomplete")
        grantee,rights,grantor=m.groups()
        grantee,grantor=oid(grantee),oid(grantor)
        require(grantor!=0,"privilege_incomplete")
        i=0
        while i<len(rights):
            priv=ACL_LETTERS.get(rights[i]); i+=1
            require(priv in allowed,"privilege_incomplete")
            option=i<len(rights) and rights[i]=="*"
            if option: i+=1
            row=(grantor,grantee,priv,option)
            require(row not in result and not (option and grantee==0),"privilege_incomplete")
            result.add(row)
    return result

def normalized_entries(rows):
    return {(a["grantor"],a["grantee"],a["privilege"].lower(),a["grantable"]) for a in rows}

def privilege_analysis(data):
    rpc=data["rpc"][0]
    roles={r["name"]:r for r in data["roles"]}
    role_by_id={r["oid"]:r for r in data["roles"]}
    role_ids=set(role_by_id)
    require(len(roles)==len(role_by_id)==len(data["roles"])
            and EXPECTED_ROLES|{rpc["owner"],"pg_database_owner","pg_read_all_data","pg_write_all_data",
                "pg_execute_server_program","pg_read_server_files","pg_write_server_files","pg_maintain"}<=roles.keys()
            and roles[rpc["owner"]]["oid"]==rpc["owner_oid"]
            and rpc["schema_owner"] in role_ids,"privilege_incomplete")
    maintain=roles["pg_maintain"]
    require(maintain["oid"]==MAINTAIN_ROLE_OID and maintain["inherit"] is True
            and not any(maintain[k] for k in ("super","login","create_role","create_db","replication","bypass_rls")),
            "privilege_incomplete")
    require(len(data["rpc_acl"])==rpc["acl_count"] and
            len(data["schema_acl"])==rpc["schema_acl_count"],"privilege_incomplete")
    for key,legal in (("rpc_acl",{"EXECUTE"}),("schema_acl",{"USAGE","CREATE"})):
        require(all(a["grantor"] in role_ids and a["grantee"] in role_ids|{0}
                    and a["privilege"] in legal for a in data[key]),"privilege_incomplete")
    exec_grants={a["grantee"] for a in data["rpc_acl"] if a["privilege"]=="EXECUTE"}
    usage_grants={a["grantee"] for a in data["schema_acl"] if a["privilege"]=="USAGE"}
    create_grants={a["grantee"] for a in data["schema_acl"] if a["privilege"]=="CREATE"}
    exec_options={a["grantee"] for a in data["rpc_acl"] if a["grantable"]}
    usage_options={a["grantee"] for a in data["schema_acl"] if a["privilege"]=="USAGE" and a["grantable"]}
    create_options={a["grantee"] for a in data["schema_acl"] if a["privilege"]=="CREATE" and a["grantable"]}
    require(0 not in exec_options|usage_options|create_options,"privilege_incomplete")
    require(0 not in exec_grants and not rpc["public_execute"],"privilege_exposed")
    require(all({m["role"],m["member"],m["grantor"]}<=role_ids for m in data["memberships"]),
            "privilege_incomplete")
    inherit,sets,admin,members={},{},{},{}
    for m in data["memberships"]:
        members.setdefault(m["member"],set()).add(m["role"])
        if m["inherit"]: inherit.setdefault(m["member"],set()).add(m["role"])
        if m["set_role"]: sets.setdefault(m["member"],set()).add(m["role"])
        if m["admin"]: admin.setdefault(m["member"],set()).add(m["role"])
    db_owner=data["database"][0]["owner"]
    require(db_owner in role_ids,"privilege_incomplete")
    implicit=roles["pg_database_owner"]["oid"]
    members.setdefault(db_owner,set()).add(implicit)
    inherit.setdefault(db_owner,set()).add(implicit)
    sets.setdefault(db_owner,set()).add(implicit)
    # PostgreSQL 17 membership-edge INHERIT/SET flags (not only rolinherit).
    # Superuser attributes are not inherited. Owner ability to regrant is
    # reported separately, not assumed to imply current ordinary EXECUTE.
    result={}
    for oid,r in role_by_id.items():
        inherited=closure({oid},inherit)
        effective_exec=r["super"] or bool(inherited&exec_grants) or 0 in exec_grants
        effective_usage=r["super"] or bool(inherited&usage_grants) or 0 in usage_grants or any(
            roles[name]["oid"] in inherited for name in ("pg_read_all_data","pg_write_all_data"))
        effective_create=r["super"] or bool(inherited&create_grants) or 0 in create_grants
        # Object owners implicitly have grant options, including inherited
        # owner membership; ordinary owner EXECUTE may still be revoked.
        effective_grant=r["super"] or rpc["owner_oid"] in inherited or bool(inherited&exec_options)
        usage_grant=r["super"] or rpc["schema_owner"] in inherited or bool(inherited&usage_options)
        create_grant=r["super"] or rpc["schema_owner"] in inherited or bool(inherited&create_options)
        require((effective_exec,effective_usage,effective_grant,usage_grant,effective_create,create_grant)==
                (r["rpc_execute"],r["schema_usage"],r["rpc_grant"],r["schema_usage_grant"],
                 r["schema_create"],r["schema_create_grant"]),"privilege_incomplete")
        result[oid]={"role":r["name"],"login":r["login"],"superuser":r["super"],
                     "owner":oid==rpc["owner_oid"],"schema_owner":oid==rpc["schema_owner"],
                     "inherited_roles":sorted(inherited),"inherits_owner":rpc["owner_oid"] in inherited,
                     "execute_grant_sources":sorted(inherited&exec_grants),
                     "schema_grant_sources":sorted(inherited&usage_grants),
                     "public_schema_usage":0 in usage_grants,"effective_execute":effective_exec,
                     "effective_schema_usage":effective_usage,"effective_execute_grant":effective_grant,
                     "effective_schema_usage_grant":usage_grant, "effective_schema_create":effective_create,
                     "effective_schema_create_grant":create_grant}
    paths={(x["role"],x["target"]):x for x in data["role_paths"]}
    require(len(paths)==len(data["role_paths"]) and set(paths)=={(a,b) for a in role_ids for b in role_ids},
            "privilege_incomplete")
    for oid,r in role_by_id.items():
        # Superuser may SET ROLE to any role. Record SET+INHERIT combinations
        # (including schema usage on the resulting identity), not just direct ACL.
        reachable=role_ids if r["super"] else closure({oid},sets)
        result[oid]["set_reachable_roles"]=sorted(reachable)
        result[oid]["set_execute_roles"]=sorted(x for x in reachable if result[x]["effective_execute"])
        result[oid]["set_execute_grant_roles"]=sorted(x for x in reachable if result[x]["effective_execute_grant"])
        result[oid]["set_callable_roles"]=sorted(x for x in reachable
            if result[x]["effective_execute"] and result[x]["effective_schema_usage"])
        result[oid]["set_owner_or_superuser_roles"]=sorted(x for x in reachable
            if result[x]["inherits_owner"] or result[x]["superuser"])
        member_roles=role_ids if r["super"] else closure({oid},members)
        admin_roles=role_ids if r["super"] else set().union(*(admin.get(x,set()) for x in member_roles))-{oid}
        inherited=role_ids if r["super"] else set(result[oid]["inherited_roles"])
        for target in role_ids:
            path=paths[oid,target]
            require((path["member"],path["inherit"],path["set_role"],path["admin"])==
                    (target in member_roles,target in inherited,target in reachable,target in admin_roles),
                    "privilege_incomplete")
        result[oid]["member_roles"]=sorted(member_roles)
        result[oid]["admin_option_roles"]=sorted(admin_roles)
        result[oid]["reachable_privileged_attributes"]=sorted(
            [x,attr] for x in reachable for attr in ("super","create_role","create_db","replication","bypass_rls")
            if role_by_id[x][attr])
        sensitive={"pg_execute_server_program","pg_read_server_files","pg_write_server_files",
                   "pg_read_all_data","pg_write_all_data","pg_database_owner","pg_signal_backend",
                   "pg_monitor","pg_read_all_stats","pg_read_all_settings","pg_stat_scan_tables",
                   "pg_checkpoint","pg_create_subscription","pg_use_reserved_connections","pg_maintain"}
        # SET followed by INHERIT is also a reachable predefined capability.
        all_inherited=set().union(*(set(result[x]["inherited_roles"]) for x in reachable))
        result[oid]["reachable_sensitive_roles"]=sorted(x for x in all_inherited if role_by_id[x]["name"] in sensitive)
        result[oid]["implicit_database_owner_role"]=implicit if oid==db_owner else None
    for name in PROHIBITED:
        r=roles[name]
        a=result[r["oid"]]
        require(not a["set_execute_roles"] and not a["set_execute_grant_roles"] and not a["set_owner_or_superuser_roles"]
                and not a["admin_option_roles"] and not a["reachable_privileged_attributes"]
                and not a["reachable_sensitive_roles"] and not r["create_role"] and not r["super"]
                and not r["replication"] and not r["bypass_rls"]
                and not rpc[name+"_execute"], "privilege_exposed")
    names={r["name"]:r["oid"] for r in data["roles"]}
    require(normalized_acl_text(rpc["raw_acl"],names,("execute",))==normalized_entries(data["rpc_acl"])
            and normalized_acl_text(rpc["schema_acl"],names,("usage","create"))==normalized_entries(data["schema_acl"]),
            "privilege_incomplete")
    if rpc["default_acl"]:
        require(normalized_entries(data["rpc_acl"])=={(rpc["owner_oid"],rpc["owner_oid"],"execute",False),
                (rpc["owner_oid"],0,"execute",False)},"privilege_incomplete")
    # Any privileged platform/custom role remains pending explicit review.
    return [dict(oid=k,**result[k]) for k in sorted(result)]

TABLE_PRIVS=("select","insert","update","delete","truncate","references","trigger","maintain")
COLUMN_PRIVS=("select","insert","update","references")
def reconcile_target_rights(data,privileges):
    roles={r["oid"]:r for r in data["roles"]}
    names={r["name"]:r["oid"] for r in data["roles"]}
    inherited={r["oid"]:set(r["inherited_roles"]) for r in privileges}
    expected={(t,k,0) for t in TABLES for k in ("table","schema")}
    expected|={(c["relation"],"column",c["number"]) for c in data["columns"]}
    counts={(r["relation"],r["scope"],r["column"]):r["count"] for r in data["target_acl_counts"]}
    require(set(counts)==expected and all(r["schema_owner"] in roles for r in data["relations"]),
            "privilege_incomplete")
    grants={}; options={}; actual={}
    relations={r["name"]:r for r in data["relations"]}
    for row in data["target_acl"]:
        key=(row["relation"],row["scope"],row["column"])
        priv=row["privilege"].lower()
        allowed={"table":TABLE_PRIVS,"column":COLUMN_PRIVS,"schema":("usage","create")}.get(row["scope"],())
        require(key in expected and priv in allowed and row["grantor"] in roles
                and row["grantee"] in set(roles)|{0} and not (row["grantee"]==0 and row["grantable"]),"privilege_incomplete")
        actual[key]=actual.get(key,0)+1
        grants.setdefault((*key,priv),set()).add(row["grantee"])
        if row["grantable"]: options.setdefault((*key,priv),set()).add(row["grantee"])
    require(all(actual.get(k,0)==n for k,n in counts.items()),"privilege_incomplete")
    # Check the original raw ACL or the documented NULL/default expansion,
    # independent of the separately counted and exploded query results.
    columns={(c["relation"],c["number"]):c for c in data["columns"]}
    scoped={}
    for row in data["target_acl"]:
        scoped.setdefault((row["relation"],row["scope"],row["column"]),[]).append(row)
    for t,scope,col in expected:
        relation=relations[t]
        if scope=="column":
            raw=columns[t,col]["acl"]; allowed=COLUMN_PRIVS; owner=relation["owner"]
        else:
            raw=relation["acl" if scope=="table" else "schema_acl"]
            allowed=TABLE_PRIVS if scope=="table" else ("usage","create")
            owner=relation["owner" if scope=="table" else "schema_owner"]
        wanted=(normalized_acl_text(raw,names,allowed) if raw is not None else
                set() if scope=="column" else {(owner,owner,k,False) for k in allowed})
        require(wanted==normalized_entries(scoped.get((t,scope,col),[])),"privilege_incomplete")
    # Each copy of a shared schema ACL must agree, including grantor and option.
    schema_sets={}
    for t,r in relations.items():
        schema=t.split(".")[0]
        acl={(a["grantor"],a["grantee"],a["privilege"],a["grantable"])
             for a in data["target_acl"] if a["scope"]=="schema" and a["relation"]==t}
        pair=(r["schema_owner"],r["schema_acl"],acl)
        require(schema not in schema_sets or schema_sets[schema]==pair,"privilege_incomplete")
        schema_sets[schema]=pair
    rpc=data["rpc"][0]
    require(schema_sets["public"][0]==rpc["schema_owner"] and
            (schema_sets["public"][1] is None or schema_sets["public"][1]==rpc["schema_acl"]) and
            schema_sets["public"][2]=={(a["grantor"],a["grantee"],a["privilege"],a["grantable"]) for a in data["schema_acl"]},
            "privilege_incomplete")
    def has(oid,key,priv,option=False):
        if roles[oid]["super"]: return True
        rset=inherited[oid]
        if option:
            owner=relations[key[0]]["schema_owner" if key[1]=="schema" else "owner"]
            return owner in rset or bool(options.get((*key,priv),set())&rset)
        if key[1]=="table":
            if priv=="maintain" and MAINTAIN_ROLE_OID in rset: return True
            if priv=="select" and names.get("pg_read_all_data") in rset: return True
            if priv in ("insert","update","delete") and names.get("pg_write_all_data") in rset: return True
        if key[1]=="schema" and priv=="usage" and any(names.get(x) in rset for x in ("pg_read_all_data","pg_write_all_data")):
            return True
        g=grants.get((*key,priv),set())
        return 0 in g or bool(g&rset)
    for r in data["table_rights"]:
        t,oid=r["relation"],r["role"]
        require(r["usage"]==has(oid,(t,"schema",0),"usage") and
                r["create"]==has(oid,(t,"schema",0),"create") and
                all(r[k+"_grant"]==has(oid,(t,"schema",0),k,True) for k in ("usage","create")) and
                all(r[k]==has(oid,(t,"table",0),k) and r[k+"_grant"]==has(oid,(t,"table",0),k,True)
                    for k in TABLE_PRIVS),"privilege_incomplete")
    # Ordinary/grant-option maintenance capability is prohibited even for
    # direct or PUBLIC ACLs, not just membership of pg_maintain. SET role
    # followed by inheritance is covered by all-principal reconciled rights.
    prohibited_reachable=set().union(*(set(r["set_reachable_roles"]) for r in privileges
                                      if r["role"] in PROHIBITED))
    require(not any(r["role"] in prohibited_reachable and (r["maintain"] or r["maintain_grant"])
                    for r in data["table_rights"]), "privilege_exposed")
    for r in data["column_rights"]:
        t,oid,number=r["relation"],r["role"],r["column"]
        require(all(r[k]==(has(oid,(t,"table",0),k) or has(oid,(t,"column",number),k))
                    for k in COLUMN_PRIVS) and
                all(r[k+"_grant"]==(has(oid,(t,"table",0),k,True) or has(oid,(t,"column",number),k,True))
                    for k in COLUMN_PRIVS),"privilege_incomplete")
    return {"normalized_target_acl_entries":len(data["target_acl"]),
            "reconciled_target_acl_scopes":len(counts),"effective_table_rows":len(data["table_rights"]),
            "effective_column_rows":len(data["column_rights"]),
            "set_role_paths":"join role reachability with all-principal effective rights; RLS and application authorization require separate review",
            "additional_routine_privileges":"UNRESOLVED: overloads, wrappers and other routines require separately approved literal scope"}

def column_numbers(text,*,vector=False):
    # Simple attnum/OID array and int2vector only. No expressions/deparsing.
    if vector:
        require(isinstance(text,str) and bool(re.fullmatch(r"(?:[0-9]+(?: [0-9]+)*)?",text)),
                "dependency_unresolved")
        return tuple(int(x) for x in text.split())
    require(isinstance(text,str) and bool(re.fullmatch(r"\{(?:[0-9]+(?:,[0-9]+)*)?\}",text)),
            "dependency_unresolved")
    return tuple(int(x) for x in text[1:-1].split(",")) if text!="{}" else ()

# PostgreSQL 17 catalog baseline: pg_proc.dat, pg_proc.h and the standard
# plpgsql extension installation script. Never collect arbitrary C symbols
# or library paths: only the three narrow standard-symbol predicates.
def exact_routine(r,*,name,language,language_oid,return_oid,args,strict,volatility,parallel,owner=None):
    return (tuple(r.get(k) for k in ("schema","namespace","name","kind","language","language_oid",
                "return_oid","args","nargs","strict","volatility","parallel","cost","rows"))==
            ("pg_catalog",11,name,"f",language,language_oid,return_oid,args,len(args.split()),
                strict,volatility,parallel,"1","0")
            and (owner is None or r.get("owner")==owner)
            and all(r.get(k) is False for k in ("definer","set_return","leakproof","has_sql_body","has_arg_defaults"))
            and all(r.get(k)==0 for k in ("support","variadic","defaults"))
            and all(r.get(k) is None for k in ("all_args","modes","config","transforms","arg_names")))

def verify_plpgsql_catalog(data):
    catalog=CATALOG_OIDS
    roles={r["oid"]:r for r in data["roles"]}
    langs={l["oid"]:l for l in data["languages"]}
    routines={r["oid"]:r for r in data["routine_catalog"]}
    types={t["oid"]:t for t in data["types"]}
    lang=langs[data["rpc"][0]["language_oid"]]
    extensions=[e for e in data["extensions"] if e["name"]=="plpgsql"]
    require(len(extensions)==1,"rpc_mismatch")
    ext=extensions[0]
    require((ext["schema"],ext["namespace"],ext["version"],ext["relocatable"])==
            ("pg_catalog",11,"1.0",False) and ext["owner"] in roles
            and lang["owner"]==ext["owner"] and lang["oid"]>=FIRST_UNPINNED_OID
            and ext["oid"]>=FIRST_UNPINNED_OID
            and len({lang[k] for k in ("handler","inline","validator")})==3
            and all(lang[k]>=FIRST_UNPINNED_OID for k in ("handler","inline","validator")),
            "rpc_mismatch")
    require(any(n["oid"]==11 and n["name"]=="pg_catalog" and n["owner"]==10 for n in data["namespaces"])
            and tuple(langs.get(13,{}).get(k) for k in ("name","procedural","trusted","handler","inline","owner","validator"))==
                ("c",False,False,0,0,10,2247),"rpc_mismatch")
    ids=((lang["handler"],"plpgsql_call_handler",2280,"",False),
         (lang["inline"],"plpgsql_inline_handler",2278,"2281",True),
         (lang["validator"],"plpgsql_validator",2278,"26",True))
    dep={(x["class"],x["object"],x["sub"],x["refclass"],x["refobject"],x["refsub"],x["kind"])
         for x in data["dependencies"]}
    lk=(catalog["pg_language"],lang["oid"],0)
    ek=(catalog["pg_extension"],ext["oid"],0)
    require({e for e in dep if e[:2]==lk[:2] and e[6]=="e"}=={(*lk,*ek,"e")}
            and {e for e in dep if e[:2]==lk[:2] and e[3]==catalog["pg_proc"]}==
                {(*lk,catalog["pg_proc"],oid,0,"n") for oid,*_ in ids},"rpc_mismatch")
    for oid,name,ret,args,strict in ids:
        r=routines.get(oid,{})
        pk=(catalog["pg_proc"],oid,0)
        require(exact_routine(r,name=name,language="c",language_oid=13,return_oid=ret,args=args,
                    strict=strict,volatility="v",parallel="u")
                and roles.get(r.get("owner"),{}).get("super") is True
                and r.get("has_binary") is True and r.get("internal_source") is None
                and r.get("standard_plpgsql_symbol") is True
                and {e for e in dep if e[:2]==pk[:2] and e[6]=="e"}=={(*pk,*ek,"e")},
                "rpc_mismatch")
    # Ownership relationships for the exact language/extension/function
    # anchors must agree with pg_shdepend, except pinned referenced roles.
    owned={(catalog["pg_language"],lang["oid"]):lang["owner"],
           (catalog["pg_extension"],ext["oid"]):ext["owner"],
           **{(catalog["pg_proc"],oid):routines[oid]["owner"] for oid,*_ in ids}}
    expected={(cl,obj,0,catalog["pg_authid"],owner,data["database"][0]["oid"])
              for (cl,obj),owner in owned.items() if owner>=FIRST_UNPINNED_OID}
    actual={(e["class"],e["object"],e["sub"],e["refclass"],e["refobject"],e["database"])
            for e in data["shared_dependencies"] if e["kind"]=="o" and (e["class"],e["object"]) in owned}
    require(expected==actual,"rpc_mismatch")
    # The declared pseudo-type and its actual builtin I/O anchors are
    # independently verified; no language handler or I/O function is called.
    t=types.get(2280,{})
    require(tuple(t.get(k) for k in ("schema","name","kind","category","length","byval",
                    "owner","namespace","defined","input","output","collation"))==
                ("pg_catalog","language_handler","p","P","4",True,10,11,True,2302,2303,0)
            and all(t.get(k)==0 for k in ("base","element","relation","receive","send","typmodin","typmodout"))
            and t.get("raw_default") is None and t.get("default") is None,"rpc_mismatch")
    for oid,name,ret,args,strict in ((2302,"language_handler_in",2280,"2275",False),
                                    (2303,"language_handler_out",2275,"2280",True)):
        r=routines.get(oid,{})
        require(exact_routine(r,name=name,language="internal",language_oid=12,return_oid=ret,args=args,
                    strict=strict,volatility="i",parallel="s",owner=10)
                and r.get("internal_source")==name and r.get("has_binary") is False,"rpc_mismatch")
    # Exact PG17 declaration types (internal is pointer-sized on the
    # reviewed 64-bit server baseline) and bytea, the binary I/O result.
    # Validate every projected layout/I/O field, not merely type names/OIDs.
    # The fixed type query suppresses defaults for non-target-column types;
    # these checks do not claim those uncollected defaults were inspected.
    declarations=(
        (2278,"void","p","P","4",True,2298,2299,3120,3121,
         ("void_in","void_out","void_recv","void_send")),
        (2281,"internal","p","P","8",True,2304,2305,0,0,
         ("internal_in","internal_out",None,None)),
        (26,"oid","b","N","4",True,1798,1799,2418,2419,
         ("oidin","oidout","oidrecv","oidsend")),
        (17,"bytea","b","U","-1",False,1244,31,2412,2413,
         ("byteain","byteaout","bytearecv","byteasend")),
    )
    for oid,name,kind,category,length,byval,inp,out,recv,send,symbols in declarations:
        t=types.get(oid,{})
        require(tuple(t.get(k) for k in ("schema","name","kind","category","length","byval",
                    "owner","namespace","defined","input","output","receive","send","collation"))==
                ("pg_catalog",name,kind,category,length,byval,10,11,True,inp,out,recv,send,0)
                and all(t.get(k)==0 for k in ("base","element","relation","typmodin","typmodout"))
                and t.get("raw_default") is None and t.get("default") is None,"rpc_mismatch")
        for rid,symbol,ret,arg in zip((inp,out,recv,send),symbols,(oid,2275,oid,17),(2275,oid,2281,oid)):
            if not rid: continue
            r=routines.get(rid,{})
            require(exact_routine(r,name=symbol,language="internal",language_oid=12,return_oid=ret,
                        args=str(arg),strict=rid!=2304,volatility="i",parallel="s",owner=10)
                    and r.get("internal_source")==symbol and r.get("has_binary") is False
                    and r.get("standard_plpgsql_symbol") is None,"rpc_mismatch")

# Fixed builtin RI OIDs per pg_proc.dat. Scope is ordinary nonpartitioned
# relations only; outside endpoints remain in the explicit review ledger.
RI_ACTIONS={"a":(1654,1655,"noaction"),"r":(1648,1649,"restrict"),"c":(1646,1647,"cascade"),
            "n":(1650,1651,"setnull"),"d":(1652,1653,"setdefault")}
RI_NAMES={1644:"RI_FKey_check_ins",1645:"RI_FKey_check_upd",
          **{oid:"RI_FKey_"+label+"_"+event for delete,update,label in RI_ACTIONS.values()
             for oid,event in ((delete,"del"),(update,"upd"))},
          1250:"unique_key_recheck"}

def constraint_trigger_spec(c):
    # (attached relation, opposite relation, AFTER ROW event bits, proc oid,
    # deferrable, initially deferred). Preserve distinct check/action roles
    # for self-referencing FKs. Non-NO ACTION action triggers cannot defer.
    rel,ref=c["relation"],c["referenced"]
    if c["kind"]=="f":
        require(c["delete_action"] in RI_ACTIONS and c["update_action"] in RI_ACTIONS,"dependency_unresolved")
        flags=(c["deferrable"],c["deferred"])
        return {(rel,ref,5,1644,*flags),(rel,ref,17,1645,*flags),
                (ref,rel,9,RI_ACTIONS[c["delete_action"]][0],*(flags if c["delete_action"]=="a" else (False,False))),
                (ref,rel,17,RI_ACTIONS[c["update_action"]][1],*(flags if c["update_action"]=="a" else (False,False)))}
    if c["kind"] in ("p","u","x") and c["deferrable"]:
        return {(rel,0,21,1250,True,c["deferred"])}
    return set()

def verify_catalog_relationships(data,catalog,relations,types,names):
    cls=catalog["pg_class"]; constr_class=catalog["pg_constraint"]; trg_class=catalog["pg_trigger"]
    target_ids=set(names.values())
    constraints={c["oid"]:c for c in data["constraints"]}
    endpoints=target_ids|{c[k] for c in constraints.values() for k in ("relation","referenced") if c[k]}
    cols={(c["relation"],c["column"]):c for c in data["dependency_columns"]}
    require(len(cols)==len(data["dependency_columns"])
            and all(r in endpoints and r in relations and c>0 and x["type"] in types
                    for (r,c),x in cols.items()),"dependency_unresolved")
    target_cols={(names[c["relation"]],c["number"]):(c["type_oid"],c["identity"],c["collation"]) for c in data["columns"]}
    require({k:(v["type"],v["identity"],v["collation"]) for k,v in cols.items() if k[0] in target_ids}==target_cols,
            "dependency_unresolved")
    # Only noncollatable and independently reviewed database-default
    # collations are supported; explicit/custom collations remain HOLD.
    require(all(x["collation"] in (0,100) and types[x["type"]]["collation"]==x["collation"]
                for x in cols.values()),"collation_unresolved")
    ix={x["oid"]:x for x in data["index_catalog"]}
    require(set(ix)=={o for o,r in relations.items() if r["kind"] in ("i","I")},"dependency_unresolved")
    for oid,x in ix.items():
        owner=relations.get(x["relation"],{})
        require(owner.get("kind") in ("r","p","m","t") and owner.get("owner")==relations[oid]["owner"]
                and owner.get("namespace")==relations[oid]["namespace"]
                and 0<x["keys"]<=x["attributes"],"dependency_unresolved")
    scoped={x["oid"]:x for x in data["indexes"]}
    require(set(scoped)=={o for o,x in ix.items() if x["relation"] in target_ids},"dependency_unresolved")
    dep={(x["class"],x["object"],x["sub"],x["refclass"],x["refobject"],x["refsub"],x["kind"])
         for x in data["dependencies"]}
    by_object={}; by_reference={}
    for e in dep:
        by_object.setdefault((e[0],e[1]),[]).append(e)
        by_reference.setdefault((e[3],e[4]),[]).append(e)
    def checked_relation_edges(edges):
        # Index, constraint and trigger objects are whole objects. Only
        # relation references may carry column subobject IDs. Every scoped
        # reference must resolve against the independent positive-attnum
        # inventory; uncollected external columns remain unsupported (HOLD).
        require(all(e[2]==0 and (e[3]==cls or e[5]==0) for e in edges),"dependency_unresolved")
        rel_edges={e for e in edges if e[3]==cls}
        require(all(e[4] in relations and (e[5]==0 or (e[4],e[5]) in cols)
                    for e in rel_edges),"dependency_unresolved")
        return rel_edges

    for oid,x in scoped.items():
        m=ix[oid]
        require(x["relation_oid"]==names[x["relation"]]==m["relation"] and
                all(x[k]==m[k] for k in ("valid","ready","unique","columns")) and m["live"],
                "dependency_unresolved")
        key=column_numbers(x["columns"],vector=True)
        require(len(key)==m["attributes"] and all(c==0 or (m["relation"],c) in cols for c in key)
                and all(c>0 for c in key[m["keys"]:])
                and (0 in key)==(x["raw_expression"] is not None),"dependency_unresolved")
        coll=column_numbers(x["collations"],vector=True)
        require(len(coll)==m["keys"] and all(c in (0,100) for c in coll)
                and all(not col or coll[i]==cols[m["relation"],col]["collation"]
                        for i,col in enumerate(key[:m["keys"]])),"collation_unresolved")
        # index.c: plain index directly depends on its simple key/include
        # columns (whole table if none); a constraint index instead has an
        # internal edge to its constraint. Expression/predicate dependencies
        # are additional, not replacements for either ownership path.
        edges=by_object.get((cls,oid),())
        rel_edges=checked_relation_edges(edges)
        owned={e for e in edges if e[3]==constr_class}
        expression=x["raw_expression"] is not None or x["raw_predicate"] is not None
        auto={e for e in rel_edges if e[6]=="a"}
        normal=rel_edges-auto
        require(all(e[4]==m["relation"] for e in auto) and
                all(expression and e[6]=="n" and e[4]!=m["relation"] for e in normal),
                "dependency_unresolved")
        if owned:
            require(len(owned)==1,"dependency_unresolved")
            owner_edge=next(iter(owned))
            c=constraints.get(owner_edge[4],{})
            require(owner_edge[2]==owner_edge[5]==0 and owner_edge[6]=="i"
                    and c.get("index_oid")==oid and c.get("relation")==m["relation"]
                    and c.get("kind") in ("p","u","x")
                    and (not expression or c["kind"]=="x")
                    and (expression or not auto),"dependency_unresolved")
        else:
            required={(cls,oid,0,cls,m["relation"],c,"a") for c in ({a for a in key if a} or {0})}
            require(required<=auto and (expression or auto==required),"dependency_unresolved")
    for c in constraints.values():
        kind=c["kind"]; relation=c["relation"]; referenced=c["referenced"]; idx=c["index_oid"]
        oid=c["oid"]
        require(kind in ("c","f","p","u","x") and (not c["deferred"] or c["deferrable"]) and (referenced!=0)==(kind=="f")
                and (idx!=0)==(kind in ("f","p","u","x")),"dependency_unresolved")
        keys=column_numbers(c["columns"]) if c["columns"] is not None else ()
        refkeys=column_numbers(c["referenced_columns"]) if c["referenced_columns"] is not None else ()
        require(all((relation,k) in cols or (k==0 and kind=="x") for k in keys)
                and all((referenced,k) in cols for k in refkeys)
                and (kind=="f" or not refkeys),"dependency_unresolved")
        edges=by_object.get((constr_class,oid),())
        rel_edges=checked_relation_edges(edges)
        owner_keys=keys
        required_normal=set()
        if kind in ("p","u","x","f"):
            m=ix.get(idx,{})
            require(m.get("relation")== (referenced if kind=="f" else relation)
                    and m.get("live") and m.get("ready") and m.get("valid")
                    and (kind=="x" or m.get("unique")) and bool(keys),"dependency_unresolved")
            allkeys=column_numbers(m["columns"],vector=True)
            ikeys=allkeys[:m["keys"]]
            require(len(allkeys)==m["attributes"] and len(ikeys)==m["keys"] and
                    ((len(keys)==len(refkeys)==len(ikeys) and len(set(refkeys))==len(refkeys)
                      and set(refkeys)==set(ikeys)) if kind=="f" else keys==ikeys),
                    "dependency_unresolved")
            # pg_constraint.c stores conkey for key columns, but registers
            # automatic ownership for constraintNTotalKeys (including INCLUDE
            # and zero/whole-table for exclusion expressions). PostgreSQL
            # deduplicates a whole-relation address when a column address
            # exists in the same batch (dependency.c).
            if kind!="f":
                require((cls,idx,0,constr_class,oid,0,"i") in dep
                        and all(k>0 and (relation,k) in cols for k in allkeys[m["keys"]:]),
                        "dependency_unresolved")
                owner_keys=allkeys
            else:
                required_normal={(constr_class,oid,0,cls,idx,0,"n")}
                required_normal.update((constr_class,oid,0,cls,referenced,k,"n") for k in refkeys)
        # PostgreSQL 17 StoreRelCheck derives conkey from distinct Vars in
        # the stored CHECK expression. CreateConstraintEntry registers the
        # automatic ownership and the expression's normal dependencies in
        # separate batches; normal dependencies on every declared positive
        # attnum must therefore exist even when the auto edges are present.
        # Require the expression itself without executing or deparsing it.
        if kind=="c":
            require(isinstance(c["raw_expression"],str) and bool(c["raw_expression"].strip())
                    and len(keys)==len(set(keys)) and (bool(keys) or c["columns"] is None),
                    "dependency_unresolved")
            required_normal={(constr_class,oid,0,cls,relation,k,"n") for k in keys}
        # CHECK constraints can have no column references (whole-table
        # ownership); expression dependencies are normal, and kept distinct.
        owner_subobjects={k for k in owner_keys if k} or {0}
        required_auto={(constr_class,oid,0,cls,relation,k,"a") for k in owner_subobjects}
        actual_auto={e for e in rel_edges if e[6]=="a"}
        actual_nonauto=rel_edges-actual_auto
        require(actual_auto==required_auto and required_normal<=actual_nonauto
                and (all(e[6]=="n" for e in actual_nonauto)
                     if kind=="c" else actual_nonauto==required_normal),"dependency_unresolved")
        if kind=="c":
            # Exact owning-table positive subobjects for the supported
            # ordinary-column CHECK scope. Additional positive subobjects
            # (e.g. an unreviewed composite FieldSelect) fail closed instead
            # of claiming the opaque expression proves them. In a single
            # normal dependency batch a whole-table address is deduplicated
            # when positive column addresses exist. A no-column expression
            # may still reference the whole relation, e.g. a regclass Const.
            # Other valid relation refs remain in the unresolved ledger.
            own_normal={e for e in actual_nonauto if e[4]==relation and (keys or e[5]>0)}
            require(own_normal==required_normal,"dependency_unresolved")
    routine_meta={r["oid"]:r for r in data["routine_catalog"]}
    proc=catalog["pg_proc"]
    seen_triggers={t["oid"] for t in data["triggers"]}
    expected={c["oid"]:constraint_trigger_spec(c) for c in constraints.values()}
    actual={o:[] for o in expected}
    for t in data["triggers"]:
        f=routine_meta.get(t["function"],{})
        require(f.get("kind")=="f" and f.get("return_oid")==2279 and f.get("args")=="" and f.get("nargs")==0,
                "dependency_unresolved")
        rel=names[t["relation"]]; con=t["constraint_oid"]; oid=t["oid"]
        edges=by_object.get((trg_class,oid),())
        rel_edges=checked_relation_edges(edges)
        # Pinned builtin functions have no recorded normal dependency.
        if t["function"]>=FIRST_UNPINNED_OID:
            require((trg_class,oid,0,proc,t["function"],0,"n") in dep,"dependency_unresolved")
        con_edges={e for e in edges if e[3]==constr_class}
        # User-created constraint triggers use the reverse internal edge;
        # this unsupported scope must not masquerade as an ordinary trigger.
        require(not any(e[0]==constr_class for e in by_reference.get((trg_class,oid),())),
                "dependency_unresolved")
        if not con:
            if t["raw_condition"] is None:
                expected_fn={(trg_class,oid,0,proc,t["function"],0,"n")} if t["function"]>=FIRST_UNPINNED_OID else set()
                require({e for e in edges if e[3]==proc}==expected_fn,"dependency_unresolved")
            trigger_columns=column_numbers(t["columns"],vector=True)
            required_auto={(trg_class,oid,0,cls,rel,0,"a")}
            required_normal={(trg_class,oid,0,cls,rel,col,"n") for col in trigger_columns}
            actual_auto={e for e in rel_edges if e[6]=="a"}
            actual_normal=rel_edges-actual_auto
            require(not t["internal"] and not t["deferrable"] and not t["deferred"]
                    and t["constraint_relation"]==t["index_oid"]==0 and not con_edges
                    and all((rel,col) in cols for col in trigger_columns)
                    and actual_auto==required_auto and required_normal<=actual_normal
                    and (actual_normal==required_normal if t["raw_condition"] is None
                         else all(e[6]=="n" for e in actual_normal)),"dependency_unresolved")
            continue
        c=constraints[con]
        # Internal trigger ownership is exact (not normal or automatic).
        require(t["internal"] and t["index_oid"]==c["index_oid"]
                and set(edges)=={(trg_class,oid,0,constr_class,con,0,"i")}
                and t["raw_condition"] is None and t["columns"]==t["args"]=="",
                "dependency_unresolved")
        name=RI_NAMES.get(t["function"])
        require(name is not None and exact_routine(f,name=name,language="internal",language_oid=12,
                    return_oid=2279,args="",strict=True,volatility="v",parallel="s",owner=10)
                and f.get("internal_source")==name and f.get("has_binary") is False,"dependency_unresolved")
        signature=(rel,t["constraint_relation"],t["type"],t["function"],t["deferrable"],t["deferred"])
        require(signature in expected[con],"dependency_unresolved")
        actual[con].append(signature)
    for con,signatures in expected.items():
        scoped_signatures={x for x in signatures if x[0] in target_ids}
        require(set(actual[con])==scoped_signatures and len(actual[con])==len(scoped_signatures),
                "dependency_unresolved")
        # Independent global edges account for all actual internal constraint
        # triggers, including the uncollected two on an external FK endpoint.
        # Their metadata remains unresolved until separately scoped.
        incoming={e for e in by_reference.get((constr_class,con),()) if e[0]==trg_class}
        require(all(e[2]==e[5]==0 and e[6]=="i" for e in incoming)
                and len(incoming)==len(signatures)
                and sum(e[1] in seen_triggers for e in incoming)==len(scoped_signatures),
                "dependency_unresolved")
    # A scoped ordinary trigger cannot disappear from the scoped inventory
    # while its independent owning-table edge remains.
    require(all(e[1] in seen_triggers for e in dep if
                e[0]==trg_class and e[3]==cls and e[4] in target_ids and e[6]=="a"),
            "dependency_unresolved")
    seqs={x["oid"]:x for x in data["sequence_catalog"]}
    integer_types={20:"int8",21:"int2",23:"int4"}
    for oid,row in seqs.items():
        t=types.get(row["type"],{})
        require(row["type"] in integer_types and t.get("schema")=="pg_catalog"
                and t.get("name")==integer_types[row["type"]] and row["cache"]>0,
                "dependency_unresolved")
    # Exact sequence -> owning relation/attribute dependency, not just the
    # existence of a relation with the same sequence name.
    expected=set()
    for oid in seqs:
        owned=[e for e in by_object.get((cls,oid),()) if e[3]==cls and e[6] in ("a","i")]
        require(len(owned)<=1 and all(e[2]==0 and e[5]>0 and e[4] in relations for e in owned),
                "dependency_unresolved")
        if owned and owned[0][4] in target_ids:
            e=owned[0]; rel=e[4]; col=e[5]; kind=e[6]
            require((rel,col) in cols and relations[oid]["owner"]==relations[rel]["owner"]
                    and relations[oid]["namespace"]==relations[rel]["namespace"],"dependency_unresolved")
            identity=cols[rel,col]["identity"]
            require((kind=="i")==(identity in ("a","d")) and
                    (kind!="i" or cols[rel,col]["type"]==seqs[oid]["type"]),"dependency_unresolved")
            expected.add((oid,rel,col,kind))
    actual={(x["oid"],names[x["relation"]],x["column"],x["dependency"]) for x in data["sequences"]}
    require(actual==expected and len(actual)==len(data["sequences"]),"dependency_unresolved")
    for (rel,col),(_,identity,_) in target_cols.items():
        if identity in ("a","d"):
            require(sum(1 for _,r,c,k in expected if (r,c,k)==(rel,col,"i"))==1,"dependency_unresolved")

def validate_shared_relationships(data,catalog,relations,routines,names,reachable):
    # PostgreSQL 17 skips referenced pinned roles (OID < 12000), PUBLIC and
    # ACL mentions of the owner. Index ownership follows its relation.
    cls=catalog["pg_class"]; proc=catalog["pg_proc"]; ns=catalog["pg_namespace"]
    role=catalog["pg_authid"]; policy=catalog["pg_policy"]; db=data["database"][0]["oid"]
    role_ids={r["oid"] for r in data["roles"]}
    own={(cls,x["oid"]):x["owner"] for x in data["relations"]}
    own.update({(cls,x["oid"]):relations[x["oid"]]["owner"] for x in data["sequences"]})
    rpc=data["rpc"][0]; own[(proc,rpc["oid"])]=rpc["owner_oid"]
    own.update({(ns,x["namespace_oid"]):x["schema_owner"] for x in data["relations"]})
    expected={(c,o,0,r,"o") for (c,o),r in own.items() if r>=FIRST_UNPINNED_OID}
    acl_scopes={(c,o,0) for c,o in own if c in (ns,proc) or (c==cls and o in names.values())}
    acl_scopes|={(cls,names[x["relation"]],x["number"]) for x in data["columns"]}
    by_name={x["name"]:x for x in data["relations"]}
    for x in data["target_acl"]:
        r=by_name[x["relation"]]; key=(ns,r["namespace_oid"],0) if x["scope"]=="schema" else (
            cls,r["oid"],x["column"] if x["scope"]=="column" else 0)
        for member in (x["grantor"],x["grantee"]):
            if member>=FIRST_UNPINNED_OID and member!=own[key[:2]]: expected.add((*key,member,"a"))
    for x in data["rpc_acl"]:
        for member in (x["grantor"],x["grantee"]):
            if member>=FIRST_UNPINNED_OID and member!=rpc["owner_oid"]:
                expected.add((proc,rpc["oid"],0,member,"a"))
    policies={x["oid"] for x in data["policies"]}
    for x in data["policies"]:
        members=column_numbers(x["roles"])
        require(set(members)<=role_ids|{0} and len(members)==len(set(members)),"dependency_unresolved")
        expected|={(policy,x["oid"],0,r,"r") for r in members if r>=FIRST_UNPINNED_OID}
    actual=set()
    for x in data["shared_dependencies"]:
        key=(x["class"],x["object"]); scope=(*key,x["sub"]); kind=x["kind"]
        if kind=="o" and key in reachable and key[0] in (cls,proc):
            m=relations if key[0]==cls else routines
            require(x["refobject"]==m[key[1]]["owner"] and x["sub"]==0 and x["database"]==db,
                    "dependency_unresolved")
        if (kind=="o" and key in own or kind=="a" and key in own and key[0] in (cls,proc,ns)
                and (key[0]!=cls or key[1] in names.values()) or kind=="r" and key[0]==policy and key[1] in policies):
            require(x["database"]==db and x["refclass"]==role and
                    (kind!="a" or scope in acl_scopes),"dependency_unresolved")
            actual.add((*scope,x["refobject"],kind))
    require(actual==expected,"dependency_unresolved")


def dependency_analysis(data):
    require(all(x["kind"] in ("n","a","i","e","x","P","S")
                and min(x[k] for k in ("class","object","refclass","refobject"))>0
                and min(x[k] for k in ("sub","refsub"))>=0
                for x in data["dependencies"]),"dependency_unresolved")
    catalog={r["name"]:r["oid"] for r in data["catalog_ids"]}
    require(catalog==CATALOG_OIDS,
            "dependency_unresolved")
    targets={r["oid"] for r in data["relations"]}
    relation_meta={r["oid"]:r for r in data["relation_catalog"]}
    types={r["oid"]:r for r in data["types"]}
    routines={r["oid"]:r for r in data["routine_catalog"]}
    require(targets<=relation_meta.keys(),"dependency_unresolved")
    role_ids={r["oid"] for r in data["roles"]}
    relation_names={r["name"]:r["oid"] for r in data["relations"]}
    namespaces={r["oid"]:r for r in data["namespaces"]}
    languages={r["oid"]:r for r in data["languages"]}
    require(all(n["owner"] in role_ids for n in namespaces.values())
            and all(namespaces.get(r["namespace"],{}).get("name")==r["schema"]
                    for r in (*relation_meta.values(),*types.values(),*routines.values()))
            and all(languages.get(r["language_oid"],{}).get("name")==r["language"] for r in routines.values())
            and all(r["owner"] in role_ids for r in (*routines.values(),*types.values(),*languages.values())),
            "dependency_unresolved")
    for r in data["relations"]:
        m=relation_meta[r["oid"]]
        require(r["name"]==m["schema"]+"."+m["name"] and
                all(r[k]==m[k] for k in ("kind","owner","partition","persistence"))
                and r["namespace_oid"]==m["namespace"]
                and r["schema_owner"]==namespaces[m["namespace"]]["owner"],"dependency_unresolved")
    require(all(r["owner"] in role_ids for r in relation_meta.values()),"dependency_unresolved")
    require(all(x["relation"] in relation_meta and
                (x["referenced"]==0 or x["referenced"] in relation_meta)
                and (x["kind"]!="f" or x["referenced"]!=0)
                and (x["relation"] in targets or x["referenced"] in targets) for x in data["constraints"]),
            "dependency_unresolved")
    require(all(x["relation"] in relation_names and x["oid"] in relation_meta and
                relation_meta[x["oid"]]["kind"] in ("i","I") for x in data["indexes"]),
            "dependency_unresolved")
    require(all(x["relation"] in relation_names for k in ("triggers","rules","policies") for x in data[k]),
            "dependency_unresolved")
    require(all(x["function"] in routines and
                (not x["constraint_relation"] or x["constraint_relation"] in relation_meta)
                and (not x["constraint_oid"] or x["constraint_oid"] in {c["oid"] for c in data["constraints"]})
                for x in data["triggers"]),"dependency_unresolved")
    require(all({x["child"],x["parent"]}<=relation_meta.keys() for x in data["inheritance"]),
            "dependency_unresolved")
    require(all(c["type_oid"] in types and c["relation"] in relation_names for c in data["columns"]),"dependency_unresolved")
    require(all({x["source"],x["target"]}<=types.keys() and
                (x["function"]==0 or x["function"] in routines) for x in data["casts"]),
            "dependency_unresolved")
    verify_catalog_relationships(data,catalog,relation_meta,types,relation_names)
    # Generic graph from the complete bounded OID-edge inventory. Start with
    # scoped relations, routines, attached objects, column types and event
    # triggers; expand outgoing edges recursively and direct incoming edges
    # (including dependencies of those incoming objects). Unknown objects
    # stay named as OID pairs, never deparsed.
    anchors={(catalog["pg_class"],x) for x in targets}
    anchors.update((catalog["pg_class"],x[k]) for x in data["constraints"] for k in ("relation","referenced") if x[k])
    anchors.update((catalog["pg_class"],x["constraint_relation"]) for x in data["triggers"] if x["constraint_relation"])
    anchors.update((catalog["pg_class"],x["index_oid"]) for x in data["constraints"]+data["triggers"] if x["index_oid"])
    anchors.update((catalog["pg_class"],x["oid"]) for x in data["sequences"])
    for key,klass in (("routines","pg_proc"),("constraints","pg_constraint"),("indexes","pg_class"),
                       ("triggers","pg_trigger"),("rules","pg_rewrite"),("policies","pg_policy"),
                       ("event_triggers","pg_event_trigger")):
        anchors.update((catalog[klass],r["oid"]) for r in data[key])
    anchors.update((catalog["pg_type"],x["type_oid"]) for x in data["columns"])
    anchors.update((catalog["pg_attrdef"],x["default_oid"]) for x in data["columns"] if x["default_oid"])
    graph,incoming={},{}
    for row in data["dependencies"]:
        src=(row["class"],row["object"]); dst=(row["refclass"],row["refobject"])
        graph.setdefault(src,set()).add(dst)
        incoming.setdefault(dst,set()).add(src)
    # PostgreSQL does not always record pinned built-in dependencies. Expand
    # explicit type I/O, element/base/composite and routine return/arg/support.
    for oid,t in types.items():
        key=(catalog["pg_type"],oid)
        for field,klass in (("base","pg_type"),("element","pg_type"),("relation","pg_class"),
            ("input","pg_proc"),("output","pg_proc"),("receive","pg_proc"),("send","pg_proc"),
            ("typmodin","pg_proc"),("typmodout","pg_proc")):
            if t[field]: graph.setdefault(key,set()).add((catalog[klass],t[field]))
    for oid,r in routines.items():
        args=r["args"].split()
        require(all(x.isascii() and x.isdigit() for x in args),"dependency_unresolved")
        key=(catalog["pg_proc"],oid)
        for t in [r["return_oid"],*(int(x) for x in args)]:
            graph.setdefault(key,set()).add((catalog["pg_type"],t))
        if r["support"]: graph.setdefault(key,set()).add((catalog["pg_proc"],r["support"]))
    rpc=data["rpc"][0]
    graph.setdefault((catalog["pg_proc"],rpc["oid"]),set()).add((catalog["pg_language"],rpc["language_oid"]))
    direct_incoming=set().union(*(incoming.get(x,set()) for x in anchors))
    reachable=closure(anchors|direct_incoming,graph)
    require({o for c,o in reachable if c==catalog["pg_extension"]}<={x["oid"] for x in data["extensions"]}
            and {o for c,o in reachable if c==catalog["pg_language"]}<=languages.keys(),"dependency_unresolved")
    require({o for c,o in reachable if c==catalog["pg_collation"]}<={100},"collation_unresolved")
    rel_ids={o for c,o in reachable if c==catalog["pg_class"]}
    type_ids={o for c,o in reachable if c==catalog["pg_type"]}
    proc_ids={o for c,o in reachable if c==catalog["pg_proc"]}
    require(rel_ids<=relation_meta.keys() and type_ids<=types.keys() and proc_ids<=routines.keys(),
            "dependency_unresolved")
    # Unexpected partition/inheritance and foreign relations require a new
    # reviewed scope; they are not silently treated as ordinary heap tables.
    require(not any(x["partition"] or x["kind"] in ("f","p") for x in data["relations"])
            and not any(x["child"] in targets or x["parent"] in targets for x in data["inheritance"])
            and not any(relation_meta[x]["kind"] in ("f","p","I") or relation_meta[x]["partition"] for x in rel_ids),
            "relation_mismatch")
    foreign={x["relation"]:x["server"] for x in data["foreign_tables"]}
    require(all(x in relation_meta and relation_meta[x]["kind"]=="f" for x in foreign)
            and {o for o,v in relation_meta.items() if v["kind"]=="f"}==set(foreign)
            and set(foreign.values())<={x["oid"] for x in data["foreign_servers"]},
            "dependency_unresolved")
    seq_ids={r["oid"] for r in data["sequence_catalog"]}
    require(seq_ids=={o for o,r in relation_meta.items() if r["kind"]=="S"}
            and {x["oid"] for x in data["sequences"]}<=seq_ids,"dependency_unresolved")
    require(all(x["relation"] in relation_names and
                (x["relation"],x["column"]) in {(c["relation"],c["number"]) for c in data["columns"]} and
                x["schema"]==relation_meta[x["oid"]]["schema"] and x["name"]==relation_meta[x["oid"]]["name"]
                and x["cache"]==next(q["cache"] for q in data["sequence_catalog"] if q["oid"]==x["oid"])
                for x in data["sequences"]),"dependency_unresolved")
    pub_ids={r["oid"] for r in data["publications"]}
    require(all(x["publication"] in pub_ids and x["oid"] in relation_meta for x in data["publication_relations"])
            and all(x["publication"] in pub_ids and x["schema"] in {n["name"] for n in namespaces.values()}
                    for x in data["publication_schemas"]),
            "dependency_unresolved")
    # OIDs outside known relation/type/routine sets are carried as raw pairs
    # for review, not claimed resolved. Dynamic SQL/PL bodies, extension hooks,
    # jobs/webhooks and external effects are inherently not proved by pg_depend.
    require(all(x["database"] in (0,data["database"][0]["oid"]) for x in data["shared_dependencies"]),
            "dependency_unresolved")
    shared=[x for x in data["shared_dependencies"] if (x["class"],x["object"]) in reachable]
    for x in data["shared_dependencies"]:
        require(x["kind"] in ("o","a","i","r","t") and
                (x["kind"] not in ("o","a","i","r") or
                (x["refclass"]==catalog["pg_authid"] and x["refobject"] in role_ids))
                and (x["kind"]!="t" or x["refclass"]==catalog["pg_tablespace"]),"dependency_unresolved")
    validate_shared_relationships(data,catalog,relation_meta,routines,relation_names,reachable)
    return {"status":"INVENTORY_ONLY_NOT_SIDE_EFFECT_CLEARANCE",
            "reachable_shared_dependencies":shared,
            "reachable_oid_pairs":sorted(reachable),
            "adjacent_incoming_oid_pairs":sorted(direct_incoming),
            "additional_relations":sorted(rel_ids-targets),
            "additional_routines":sorted(proc_ids-{x["oid"] for x in data["routines"]}),
            "additional_relation_review_required":sorted(rel_ids-targets),
            "external_fk_trigger_metadata_unresolved":sorted((c["oid"],r) for c in data["constraints"]
                if c["kind"]=="f" for r in {c["relation"],c["referenced"]}-targets),
            "routine_privilege_review_required":sorted(proc_ids-{data["rpc"][0]["oid"]}),
            "reachable_extension_oids":sorted(o for c,o in reachable if c==catalog["pg_extension"]),
            "reachable_types":sorted(type_ids),"referenced_sequences":sorted(rel_ids&seq_ids),
            "owned_sequences":sorted({x["oid"] for x in data["sequences"]}),
            "unclassified_oid_pairs":sorted((c,o) for c,o in reachable
                if c not in (catalog["pg_class"],catalog["pg_proc"],catalog["pg_type"])),
            "outstanding":["dynamic_sql_and_wrapper_paths","foreign_keys_and_additional_relation_triggers",
                           "custom_types_casts_and_extension_hooks","jobs_webhooks_external_effects",
                           "publication_and_subscription_effects","quiet_window_independent_attestation",
                           "seed_data_and_migration_integrity","nonrollbackable_sequence_advances",
                           "additional_scope_and_initial_acl_shared_dependencies_require_review",
                            "managed_login_startup_hooks_and_server_binary_not_attested_by_catalogs",
                            "pg17_locale_replication_and_nontransactional_effects_require_independent_review"]}

LOCALE_FIELDS=("locale_provider","collate","ctype","locale","icu_rules","coll_version",
    "default_collation_oid","default_collation_name","default_collation_namespace",
    "default_collation_owner","default_collation_provider")


def locale_digest(database):
    return sha({k:database[k] for k in LOCALE_FIELDS})


def review_startup_inventory(data, prov=None):
    """Inspect only bounded nonsecret metadata, never trigger definitions.

    This is a *postconnection* consistency check, not evidence of safe login.
    The independent preconnect evidence gate must already have succeeded.
    """
    db=data["database"][0]
    counts=data["graph_counts"][0]
    events=data["event_triggers"]
    roles={x["oid"] for x in data["roles"]}
    require(counts["event_triggers"]==len(events) and counts["roles"]==len(data["roles"])
            and db["owner"] in roles,"startup_unproven")
    require(db["has_login_event"] is False and all(x["owner"] in roles and x["function"]>0
            and x["enabled"] in ("O","D","R","A") and x["event"] in
            ("login","ddl_command_start","ddl_command_end","sql_drop","table_rewrite")
            and (x["event"]!="login" or (x["enabled"]=="D" and x["tags"] is None))
            for x in events),"startup_unproven")
    provider=db["locale_provider"]
    require(provider in ("c","i","b") and bool(db["collate"]) and bool(db["ctype"])
            and (db["locale"] is None if provider=="c" else bool(db["locale"]))
            and (db["icu_rules"] is None or provider=="i")
            and (db["coll_version"] is None or bool(db["coll_version"]))
            and (db["default_collation_oid"],db["default_collation_name"],
                 db["default_collation_namespace"],db["default_collation_owner"],
                 db["default_collation_provider"])==(100,"default",11,10,"d"),
            "collation_unresolved")
    require(counts["subscriptions"]==len(data["subscriptions"])
            and not any(x["enabled"] or x["failover"] for x in data["subscriptions"]),
            "replication_unresolved")
    if prov is not None:
        require_profile(prov)
        require(db["oid"]==prov["startup_receipt"]["database_oid"]
                and locale_digest(db)==prov["reviewed_locale_sha256"]
                and sha(data["preload"])==prov["reviewed_preload_sha256"],
                "server_baseline_mismatch")


# Only bounded structural catalogs; no user routine text or deparser.
EVENT_EDGE_KEYS = ("dependencies","shared_dependencies","catalog_ids")
EVENT_DECLARATION_KEYS = ("types","routine_catalog","namespaces","languages","extensions")
EVENT_RECONCILIATION_KEYS = EVENT_DECLARATION_KEYS+EVENT_EDGE_KEYS


def review_event_trigger_functions(data):
    events=data["event_triggers"]
    event_class=CATALOG_OIDS["pg_event_trigger"]
    ids={x["oid"] for x in events}
    require(all(x["object"] in ids for x in data["dependencies"]+data["shared_dependencies"]
                if x["class"]==event_class)
            and all(x["refobject"] in ids for x in data["dependencies"] if x["refclass"]==event_class)
            and not any(x["refclass"]==event_class for x in data["shared_dependencies"]),
            "startup_unproven")
    counts=data["graph_counts"][0]
    require(all(counts[k]==len(data[k]) for k in EVENT_EDGE_KEYS if k!="catalog_ids"),
            "dependency_unresolved")
    require({x["name"]:x["oid"] for x in data["catalog_ids"]}==CATALOG_OIDS,
            "dependency_unresolved")
    if not events:
        return
    require(all(counts[k]==len(data[k]) for k in EVENT_DECLARATION_KEYS),"startup_unproven")
    roles={x["oid"] for x in data["roles"]}
    routines={x["oid"]:x for x in data["routine_catalog"]}
    namespaces={x["oid"]:x for x in data["namespaces"]}
    languages={x["oid"]:x for x in data["languages"]}
    types={x["oid"]:x for x in data["types"]}
    extensions={x["oid"]:x for x in data["extensions"]}
    require(namespaces.get(11,{}).get("name")=="pg_catalog"
            and namespaces[11]["owner"]==10 and 10 in roles
            and tuple(languages.get(12,{}).get(k) for k in
                ("name","procedural","trusted","handler","inline","owner","validator"))
                ==("internal",False,False,0,0,10,2246),"startup_unproven")
    for oid,name,length,byval,inp,out,recv,send in (
            (EVENT_TRIGGER_TYPE_OID,"event_trigger","4",True,3594,3595,0,0),
            (2275,"cstring","-2",False,2292,2293,2500,2501)):
        t=types.get(oid,{})
        require(tuple(t.get(k) for k in ("schema","name","namespace","owner","kind","category",
                "defined","length","byval","input","output","receive","send","base","element",
                "relation","collation","typmodin","typmodout","raw_default","default"))
                ==("pg_catalog",name,11,10,"p","P",True,length,byval,inp,out,recv,send,0,0,0,0,0,0,None,None),
                "startup_unproven")
        for rid,symbol,ret,arg,strict in (
                (inp,name+"_in",oid,2275,oid==2275),(out,name+"_out",2275,oid,True),
                (recv,name+"_recv",oid,2281,True),(send,name+"_send",17,oid,True)):
            if not rid: continue
            r=routines.get(rid,{})
            require(exact_routine(r,name=symbol,language="internal",language_oid=12,
                    return_oid=ret,args=str(arg),strict=strict,volatility="s" if rid in (2500,2501) else "i",parallel="s",owner=10)
                    and r.get("internal_source")==symbol and r.get("has_binary") is False
                    and r.get("standard_plpgsql_symbol") is None,"startup_unproven")
    validator=routines.get(2246,{})
    require(exact_routine(validator,name="fmgr_internal_validator",language="internal",language_oid=12,
            return_oid=2278,args="26",strict=True,volatility="s",parallel="s",owner=10)
            and validator.get("internal_source")=="fmgr_internal_validator"
            and validator.get("has_binary") is False and validator.get("standard_plpgsql_symbol") is None,
            "startup_unproven")
    function_class=CATALOG_OIDS["pg_proc"]
    require(len({x["oid"] for x in events})==len(events)
            and len({x["name"] for x in events})==len(events),"startup_unproven")
    def extension_edge(x):
        e=extensions.get(x["refobject"],{})
        return (x["sub"]==x["refsub"]==0 and x["refclass"]==CATALOG_OIDS["pg_extension"]
                and x["kind"] in ("e","x") and x["refobject"]>=FIRST_UNPINNED_OID
                and bool(e.get("name")) and bool(e.get("version")) and e.get("owner") in roles
                and e.get("namespace") in namespaces
                and namespaces[e["namespace"]]["name"]==e.get("schema"))
    def scoped_edges(cl,obj,required):
        edges=[x for x in data["dependencies"] if x["class"]==cl and x["object"]==obj]
        require(len({tuple(sorted(x.items())) for x in edges})==len(edges)
                and all(x in edges for x in required)
                and all(x in required or extension_edge(x) for x in edges)
                and sum(x["kind"]=="e" for x in edges)<=1,"startup_unproven")
    def scoped_shared(cl,obj,owner,*,acl=False):
        shared=[x for x in data["shared_dependencies"] if x["class"]==cl and x["object"]==obj]
        expected={"database":data["database"][0]["oid"],"class":cl,"object":obj,
                "sub":0,"refclass":CATALOG_OIDS["pg_authid"],"refobject":owner,"kind":"o"}
        require([x for x in shared if x["kind"]=="o"]==([] if owner<FIRST_UNPINNED_OID else [expected])
                and all(x==expected or (acl and x["kind"]=="a" and x["database"]==expected["database"]
                    and x["sub"]==0 and x["refclass"]==expected["refclass"]
                    and x["refobject"] in roles and x["refobject"]>=FIRST_UNPINNED_OID
                    and x["refobject"]!=owner) for x in shared),"startup_unproven")
    checked=set()
    for event in events:
        f=routines.get(event["function"],{})
        require(event["oid"]>=FIRST_UNPINNED_OID and event["function"]>=FIRST_UNPINNED_OID
                and f.get("oid")==event["function"] and f.get("owner") in roles
                and f.get("kind")=="f" and f.get("return_oid")==EVENT_TRIGGER_TYPE_OID
                and f.get("nargs")==f.get("defaults")==f.get("variadic")==0 and f.get("args")==""
                and f.get("set_return") is False and f.get("has_arg_defaults") is False
                and all(f.get(k) is None for k in ("all_args","modes","arg_names"))
                and f.get("namespace") in namespaces
                and namespaces[f["namespace"]]["name"]==f.get("schema")
                and namespaces[f["namespace"]]["owner"] in roles
                and f.get("language_oid") in languages
                and languages[f["language_oid"]]["name"]==f.get("language")
                and languages[f["language_oid"]]["owner"] in roles,"startup_unproven")
        require(f["language"]=="plpgsql" and f["has_binary"] is False
                and f["has_sql_body"] is False and f["support"]==0 and f["transforms"] is None
                and f["volatility"] in ("i","s","v") and f["parallel"] in ("s","r","u")
                and f["rows"]=="0",
                "startup_unproven")
        # Unsupported event-function languages and extra relationships HOLD;
        # never infer that arbitrary handlers or expression deparsers are safe.
        if f["oid"] not in checked:
            lang=languages[f["language_oid"]]
            require(lang["procedural"] is True and lang["trusted"] is True,"startup_unproven")
            try:
                verify_plpgsql_catalog({**data,"rpc":[{"language_oid":f["language_oid"]}]})
            except Blocked:
                raise Blocked("startup_unproven") from None
            lang_class=CATALOG_OIDS["pg_language"]
            handlers=(lang["handler"],lang["inline"],lang["validator"])
            scoped_edges(lang_class,lang["oid"],[
                {"class":lang_class,"object":lang["oid"],"sub":0,"refclass":function_class,
                 "refobject":oid,"refsub":0,"kind":"n"} for oid in handlers])
            scoped_shared(lang_class,lang["oid"],lang["owner"],acl=True)
            for handler in handlers:
                scoped_edges(function_class,handler,[])
                scoped_shared(function_class,handler,routines[handler]["owner"],acl=True)
            required=[]
            for cl,obj in (("pg_namespace",f["namespace"]),("pg_language",f["language_oid"])):
                # public namespace is not pinned despite its builtin OID.
                if obj>=FIRST_UNPINNED_OID or (cl=="pg_namespace" and obj==2200):
                    required.append({"class":function_class,"object":f["oid"],"sub":0,
                        "refclass":CATALOG_OIDS[cl],"refobject":obj,"refsub":0,"kind":"n"})
            scoped_edges(function_class,f["oid"],required)
            scoped_shared(function_class,f["oid"],f["owner"],acl=True)
            checked.add(f["oid"])
        # Exactly one normal function edge, plus resolved unique extension edges.
        expected={"class":event_class,"object":event["oid"],"sub":0,"refclass":function_class,
                  "refobject":event["function"],"refsub":0,"kind":"n"}
        scoped_edges(event_class,event["oid"],[expected])
        scoped_shared(event_class,event["oid"],event["owner"])


def review_contract(data, prov=None):
    require(set(data)==set(STRUCTURAL_QUERIES),"contract_mismatch")
    require(data["server_version"]==[{"version":SERVER_VERSION}],"unsupported_server")
    review_startup_inventory(data,prov)
    review_event_trigger_functions(data)
    counts=data["graph_counts"][0]
    require(all(counts[k]==len(data[k]) for k in counts),"dependency_unresolved")
    rpc=data["rpc"][0]
    require(rpc["language"]=="plpgsql" and rpc["return_oid"]==3802
            and rpc["kind"]=="f" and rpc["volatility"]=="v" and rpc["definer"] is True
            and rpc["set_return"] is False and rpc["nargs"]==7
            and rpc["defaults"]==5 and rpc["strict"] is False and rpc["parallel"]=="u"
            and rpc["empty_search_path"] is True and rpc["args"]==" ".join(map(str,ARG_OIDS))
            and rpc["all_args"] is None and rpc["modes"] is None and rpc["sql_body"] is None
            and rpc["transforms"] is None and rpc["support"]==rpc["variadic"]==0 and not rpc["leakproof"]
            and rpc["config"]==r'{"search_path=\"\""}',
            "rpc_mismatch")
    require(not any(rpc[k] for k in ("anon_execute","authenticated_execute","public_execute")),
            "privilege_exposed")
    privileges=privilege_analysis(data)
    role_ids={r["oid"] for r in data["roles"]}
    require({r["name"] for r in data["relations"]}==set(TABLES)
            and all(r["kind"]=="r" and r["persistence"]=="p"
                    and not r["partition"] and r["owner"] in role_ids for r in data["relations"]),
            "relation_mismatch")
    cols={(c["relation"],c["name"]):c for c in data["columns"]}
    require(all((t,c) in cols for t,n in REQUIRED_COLUMNS.items() for c in n.split()),
            "contract_mismatch")
    audit_id=cols[("app_private.permission_audit_events","id")]
    require(audit_id["identity"]=="a" and audit_id["type_oid"]==20
            and cols[("app_private.member_permission_revisions","revision")]["type_oid"]==20,
            "contract_mismatch")
    require(any(x["relation"]=="app_private.permission_audit_events"
                and x["column"]==audit_id["number"] and x["dependency"]=="i"
                for x in data["sequences"]),"contract_mismatch")
    enums={(e["type"],e["label"]) for e in data["enums"]}
    require({("factor_type","totp"),("factor_status","verified"),("factor_status","unverified")}<=enums,
            "contract_mismatch")
    require({(r["relation"],r["role"]) for r in data["table_rights"]}
            =={(t,r) for t in TABLES for r in role_ids},"privilege_incomplete")
    require({(r["relation"],r["role"],r["column"]) for r in data["column_rights"]}
            =={(c["relation"],r,c["number"]) for c in data["columns"] for r in role_ids},
            "privilege_incomplete")
    routine_ids={r["oid"] for r in data["routines"]}
    require(rpc["oid"] in routine_ids and {("auth","uid"),("auth","jwt")}<=
            {(r["schema"],r["name"]) for r in data["routines"]}
            and all(x["function"] in routine_ids for x in data["triggers"]+data["event_triggers"]),
            "contract_mismatch")
    rpc_record=next(r for r in data["routines"] if r["oid"]==rpc["oid"])
    require(rpc_record["owner"]==rpc["owner_oid"] and rpc_record["raw_defaults"]==rpc["raw_defaults"]
            and rpc_record["args"]==rpc["args"] and rpc_record["raw_sql_body"] is None
            and rpc_record["schema"]=="public" and rpc_record["name"]=="hg_admin_change_authorization"
            and rpc_record["language"]=="plpgsql" and rpc_record["return_oid"]==3802
            and rpc_record["raw_binary"] is None and rpc_record["definer"]==rpc["definer"]
            and rpc_record["volatility"]==rpc["volatility"] and rpc_record["kind"]==rpc["kind"]
            and rpc_record["config"]==rpc["config"]
            and all(rpc_record[k]==rpc[k] for k in ("arg_names","cost","rows","support","transforms","leakproof")), "rpc_mismatch")
    routine_meta={r["oid"]:r for r in data["routine_catalog"]}
    # RPC, scoped routine, generic routine rows must be mutually consistent.
    common=("schema","name","kind","owner","language","return_oid","args","support",
            "definer","volatility","namespace","language_oid","strict","set_return","parallel",
            "variadic","nargs","defaults","all_args","modes","config","transforms","leakproof",
            "arg_names","cost","rows")
    for r in data["routines"]:
        m=routine_meta.get(r["oid"],{})
        require(all(r[k]==m.get(k) for k in common) and
                m.get("has_binary") is (r["raw_binary"] is not None) and
                m.get("has_sql_body") is (r["raw_sql_body"] is not None) and
                m.get("has_arg_defaults") is (r["raw_defaults"] is not None) and
                (r["language"]!="internal" or m.get("internal_source")==r["raw_source"]),
                "rpc_mismatch" if r["oid"]==rpc["oid"] else "dependency_unresolved")
    require(all(rpc_record[k]==rpc[k] for k in ("set_return","strict","parallel","variadic","nargs","defaults",
                "all_args","modes","language_oid")) and rpc_record["namespace"]==rpc["namespace_oid"],
                "rpc_mismatch")
    namespaces={n["oid"]:n for n in data["namespaces"]}
    languages={l["oid"]:l for l in data["languages"]}
    require(len({n["name"] for n in namespaces.values()})==len(namespaces)
            and len({l["name"] for l in languages.values()})==len(languages)
            and namespaces.get(rpc["namespace_oid"],{}).get("name")=="public"
            and namespaces[rpc["namespace_oid"]]["owner"]==rpc["schema_owner"]
            and languages.get(rpc["language_oid"],{}).get("name")=="plpgsql"
            and languages[rpc["language_oid"]]["procedural"] is True
            and languages[rpc["language_oid"]]["trusted"] is True
            and languages[rpc["language_oid"]]["handler"] in routine_meta
            and languages[rpc["language_oid"]]["handler"]!=0,
            "rpc_mismatch")
    verify_plpgsql_catalog(data)
    return {"privileges":privileges,"target_rights":reconcile_target_rights(data,privileges),
            "dependencies":dependency_analysis(data)}

@dataclass(frozen=True)
class DefinitionGate:
    # Internal capability only constructed after re-collecting the matching
    # snapshot, validating expected types and verifying independent approval.
    digest: str
    connection_id: int

def approve_definition(data,approved_digest,approved):
    require(approved is True and bool(HEX.fullmatch(approved_digest or "")),"approval_required")
    require(inventory_digest(data)==approved_digest,"inventory_drift")
    review_contract(data)
    rpc=data["rpc"][0]
    # Require the exact restricted five NULL defaults and no SQL-body AST.
    text=rpc["raw_defaults"] or ""
    matches=list(NULL_CONST.finditer(text))
    expected=[("25","100","-1","false")]*3+[("20","0","8","true"),("25","100","-1","false")]
    require(text=="("+" ".join(m.group(0) for m in matches)+")"
            and [m.groups() for m in matches]==expected,"deparse_unproven")
    types={t["oid"]:t for t in data["types"]}
    routines={r["oid"]:r for r in data["routine_catalog"]}
    cstring=types.get(2275,{})
    require(tuple(cstring.get(k) for k in ("schema","name","kind","category","length","byval","collation",
                 "owner","namespace","defined","input","output"))==
            ("pg_catalog","cstring","p","P","-2",False,0,10,11,True,2292,2293)
            and not any(cstring.get(k,1) for k in ("base","element","relation","typmodin","typmodout"))
            and cstring.get("raw_default") is None and cstring.get("default") is None
            and any(n["oid"]==11 and n["name"]=="pg_catalog" and n["owner"]==10 for n in data["namespaces"])
            and any(l["oid"]==12 and l["name"]=="internal" and not l["procedural"] and not l["trusted"]
                    and l["handler"]==0 for l in data["languages"]),
            "deparse_unproven")
    for oid,(name,in_name,out_name) in {**BUILTIN_TYPES,2275:("cstring","cstring_in","cstring_out")}.items():
        t=types.get(oid,{})
        require(t.get("schema")=="pg_catalog" and t.get("name")==name and t.get("kind")==("p" if oid==2275 else "b")
                and (t.get("owner"),t.get("namespace"),t.get("defined"))==(10,11,True)
                and tuple(t.get(k) for k in ("category","length","byval","collation"))==({**BUILTIN_LAYOUT,2275:("P","-2",False,0)})[oid]
                and (t.get("input"),t.get("output"))==({**BUILTIN_IO_OIDS,2275:(2292,2293)})[oid]
                and not any(t.get(k,1) for k in ("base","element","relation","typmodin","typmodout"))
                and t.get("raw_default") is None and t.get("default") is None,
                "deparse_unproven")
        for field,expected_name in (("input",in_name),("output",out_name)):
            r=routines.get(t[field],{})
            require(r.get("schema")=="pg_catalog" and r.get("name")==expected_name
                    and r.get("language")=="internal" and r.get("internal_source")==expected_name
                    and r.get("kind")=="f" and not r.get("definer",True) and r.get("support")==0
                    and (r.get("owner"),r.get("namespace"),r.get("language_oid"))==(10,11,12)
                    and r.get("args")==str(2275 if field=="input" else oid)
                    and r.get("return_oid")== (oid if field=="input" else 2275)
                    and r.get("volatility")=="i" and r.get("strict") is True
                    and r.get("set_return") is False and r.get("parallel")=="s"
                    and r.get("variadic")==r.get("defaults")==0 and r.get("nargs")==1
                    and all(r.get(k) is None for k in ("all_args","modes","config","transforms","arg_names"))
                    and all(r.get(k) is False for k in ("has_binary","has_sql_body","leakproof")),
                    "deparse_unproven")
    # PostgreSQL server/plugin safety, exact RPC body/ACL and reviewed privileged
    # principals cannot be established from catalogs alone. Separate explicit
    # operator approval of all of these is mandatory; no automatic promotion.
    return approved_digest

def verify_definition_fingerprint(definition):
    payload=definition.pop("fingerprint_input")
    try:
        parsed=json.loads(payload)
        require(type(parsed) is list and len(parsed)==4 and type(parsed[1]) is int
                and parsed==[definition["definition"],definition["owner"],
                             ['search_path=""'],acl_array_items(definition["acl"])]
                and hashlib.sha256(payload.encode("utf-8")).hexdigest()==definition["fingerprint"],
                "rpc_mismatch")
    except Blocked: raise
    except Exception:
        raise Blocked("rpc_mismatch") from None


STARTUP_KEYS=("roles","database","graph_counts","event_triggers","preload","subscriptions")


@freshness_context
def collect_catalogs(conn,*,prov,stage="structural",approved_digest=None,approved=False):
    require(stage in ("structural","definition"),"approval_required")
    require_profile(prov)
    require(conn.info.server_version==SERVER_VERSION,"unsupported_server")
    data={}
    total=0
    for key in STRUCTURAL_QUERIES:
        if key=="routines":
            review_event_trigger_functions(data)
        check_freshness()
        data[key]=query_metadata(conn,key)
        check_freshness()
        total+=len(canon(data[key]))
        require(total<=MAX_EVIDENCE_BYTES-65536,"result_limit")
        if key=="server_version":
            require(data[key]==[{"version":SERVER_VERSION}],"unsupported_server")
        if key=="subscriptions":
            review_startup_inventory(data,prov)
        if key=="rpc":
            require(not any(data[key][0][k] for k in ("anon_execute","authenticated_execute","public_execute")),
                    "privilege_exposed")
    require(data["server_version"]==[{"version":conn.info.server_version}],"unsupported_server")
    analysis=review_contract(data,prov)
    definition=None
    if stage=="definition":
        gate=DefinitionGate(approve_definition(data,approved_digest,approved),id(conn))
        check_freshness()
        definition=query_metadata(conn,"rpc_definition",definition_gate=gate)[0]
        check_freshness()
        require(definition["oid"]==data["rpc"][0]["oid"] and bool(HEX.fullmatch(definition["fingerprint"]))
                and definition["owner"]==data["rpc"][0]["owner_oid"] and definition["config"]==data["rpc"][0]["config"]
                and definition["acl"]==data["rpc"][0]["raw_acl"],"rpc_mismatch")
        verify_definition_fingerprint(definition)
    check_freshness()
    return {"catalogs":data,"analysis":analysis,"inventory_sha256":inventory_digest(data),
            "definition":definition}

@freshness_context
def verify_absence(conn,tag,identity,*,prov,clock=time.monotonic,sleep=time.sleep):
    # Every observation is fresh, read-only, with a dedicated 1s statement
    # timeout and 500ms lock timeout. Never accept tag-only absence.
    pid,stamp,_=validate_identity(identity,tag)
    require_profile(prov)
    deadline=clock()+ABSENCE_SECONDS
    while clock()<deadline:
        primary=None
        cleanup=None
        try:
            start_readonly(conn,verify=True)
            require(clock()<deadline,"deadline_exceeded")
            # A fresh verifier uses the same independent reviewed startup
            # baseline, but only bounded metadata and exact absence controls.
            startup={}
            for key in STARTUP_KEYS:
                check_freshness()
                startup[key]=query_metadata(conn,key,verify=True)
            review_startup_inventory(startup,prov)
            for key in EVENT_EDGE_KEYS+(EVENT_DECLARATION_KEYS if startup["event_triggers"] else ()):
                check_freshness()
                startup[key]=query_metadata(conn,key,verify=True)
            review_event_trigger_functions(startup)
            require_profile(prov)
            row=one(conn,ABSENT,2,(tag,pid,stamp))
            check_tx_settings(conn,verify=True)
            require(clock()<deadline,"deadline_exceeded")
            require(len(row)==1 and type(row[0]) is int and row[0]>=0,"result_invalid")
        except BaseException as exc:
            primary=exc
        finally:
            try: rollback(conn)
            except BaseException as exc: cleanup=exc
        if primary is not None:
            if cleanup is not None:
                raise PhaseFailure(code_of(primary),["cleanup_uncertain"]) from None
            raise primary
        if cleanup is not None: raise cleanup
        require(clock()<=deadline,"deadline_exceeded")
        if row[0]==0:
            require_profile(prov)
            return
        sleep(min(POLL_SECONDS,max(0,deadline-clock())))
    raise Blocked("backend_present")

# Linux fd-anchored private evidence storage. No untrusted path traversal,
# inherited shared directory, symlink, FIFO, cross-device run directory or
# unsupported filesystem. The independently reviewed local mount is still
# required; filesystem type is not an attestation of underlying storage.
DIR_FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
LOCAL_FS=frozenset((0xEF53,0x58465342,0x9123683E,0x794C7630,0x01021994))
RUN_ID=re.compile(r"hg-preflight128-[0-9a-f]{32}")
EVIDENCE_NAMES=frozenset(("metadata.private.json","status.json"))
STARTUP_EVIDENCE_NAMES=("login_event_evidence.json","quiet_window_evidence.json")
MAX_STARTUP_EVIDENCE_BYTES=4096
BASE_IMAGE="sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7"
SQL_ARTIFACT_SHA="e9bb20ac49221123c344321bf2634936ac9135b93ed023b1e4b866ec717921f6"
GIT_SHA=re.compile(r"[0-9a-f]{40}")

def local_fs(fd):
    # Linux x86_64 (enforced runtime), f_type is the first native long.
    buf=(ctypes.c_long*32)()
    libc=ctypes.CDLL(None,use_errno=True)
    require(libc.fstatfs(fd,ctypes.byref(buf))==0 and (buf[0]&0xffffffff) in LOCAL_FS,
            "evidence_failed")

def check_dir(fd,*,private=False):
    st=os.fstat(fd)
    require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0,os.geteuid())
            and not (st.st_mode&0o022),"evidence_failed")
    if private:
        require(st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,"evidence_failed")
        local_fs(fd)
    return st

def evidence_root(root):
    fd=None
    try:
        p=Path(root)
        require(p.is_absolute() and str(p)==root and root!="/" and ".." not in p.parts,
                "evidence_failed")
        fd=os.open("/",DIR_FLAGS)
        check_dir(fd)
        for part in p.parts[1:]:
            nxt=os.open(part,DIR_FLAGS,dir_fd=fd)
            old,fd=fd,nxt
            raise_finalization(None,close_descriptors((old,)))
            check_dir(fd)
        check_dir(fd,private=True)
        return fd
    except BaseException as exc:
        cleanup=close_descriptors((fd,))
        if isinstance(exc,PhaseFailure): cleanup.extend(exc.cleanup)
        raise_finalization(evidence_failure_code(exc),cleanup)

def run_folder(rootfd,run_id,*,create=False):
    fd=None
    try:
        require(type(run_id) is str and bool(RUN_ID.fullmatch(run_id)),"evidence_failed")
        root=check_dir(rootfd,private=True)
        if create:
            os.mkdir(run_id,0o700,dir_fd=rootfd)
        fd=os.open(run_id,DIR_FLAGS,dir_fd=rootfd)
        st=check_dir(fd,private=True)
        require(st.st_dev==root.st_dev,"evidence_failed")
        return fd
    except BaseException as exc:
        cleanup=close_descriptors((fd,))
        if isinstance(exc,PhaseFailure): cleanup.extend(exc.cleanup)
        raise_finalization(evidence_failure_code(exc),cleanup)

@contextmanager
def owned_regular_fd(path,flags,mode=0o600,*,dir_fd=None,failure_code="evidence_failed"):
    # Own the raw descriptor from open through exactly one close. No fdopen
    # wrapper/ownership transfer: a construction error cannot strand the FD.
    # Preserve a primary failure and independent close uncertainty together.
    fd=None; primary=None; cleanup=[]
    try:
        fd=os.open(path,flags,mode,dir_fd=dir_fd)
        yield fd
    except BaseException as exc:
        primary=code_of(exc) if isinstance(exc,(Blocked,KeyboardInterrupt)) else failure_code
        if isinstance(exc,PhaseFailure): cleanup.extend(exc.cleanup)
    finally:
        cleanup.extend(close_descriptors((fd,)))
        raise_finalization(primary,cleanup)

def read_bounded_fd(fd,limit):
    # Read to EOF or limit+1 in bounded chunks. No unbounded allocation from a
    # changing file and no assumption that one read fills a regular-file read.
    chunks=[]; remaining_bytes=limit+1
    while remaining_bytes:
        chunk=os.read(fd,min(remaining_bytes,65536))
        if not chunk: break
        chunks.append(chunk); remaining_bytes-=len(chunk)
    return b"".join(chunks)

def private_write(fd,name,payload):
    try:
        require(name in EVIDENCE_NAMES,"evidence_failed")
        check_dir(fd,private=True)
        raw=canon(payload)
        require(len(raw)<=MAX_EVIDENCE_BYTES,"result_limit")
        with owned_regular_fd(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                              dir_fd=fd) as filefd:
            st=os.fstat(filefd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and
                    stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1,"evidence_failed")
            pending=memoryview(raw)
            while pending:
                written=os.write(filefd,pending)
                require(0<written<=len(pending),"evidence_failed")
                pending=pending[written:]
            os.fsync(filefd)
        # A successful digest requires file and directory durability and a
        # certain close. Leave failed partial exclusive evidence on HOLD.
        os.fsync(fd)
        return hashlib.sha256(raw).hexdigest()
    except Blocked: raise
    except BaseException as exc: raise Blocked(evidence_failure_code(exc)) from None

def private_read(fd,name):
    try:
        require(name in EVIDENCE_NAMES or name in STARTUP_EVIDENCE_NAMES,"evidence_failed")
        limit=MAX_STARTUP_EVIDENCE_BYTES if name in STARTUP_EVIDENCE_NAMES else MAX_EVIDENCE_BYTES
        check_dir(fd,private=True)
        with owned_regular_fd(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd) as filefd:
            st=os.fstat(filefd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()
                    and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1
                    and 0<st.st_size<=limit,"evidence_failed")
            raw=read_bounded_fd(filefd,limit)
            after=os.fstat(filefd)
            require(len(raw)==st.st_size and
                    all(getattr(st,k)==getattr(after,k) for k in
                        ("st_size","st_mtime_ns","st_ctime_ns","st_mode","st_uid","st_nlink","st_dev","st_ino")),
                    "evidence_failed")
        return raw
    except Blocked: raise
    except BaseException as exc: raise Blocked(evidence_failure_code(exc)) from None

def read_startup_evidence(fd):
    # Canonical, bounded, protected records supplied by the independent
    # reviewer, never produced from a live collector observation.
    records={}
    for name,kind in zip(STARTUP_EVIDENCE_NAMES,("login","quiet")):
        raw=private_read(fd,name)
        try:
            record=json.loads(raw)
            require(type(record) is dict and canon(record)==raw,"provenance_mismatch")
        except Blocked: raise
        except (ValueError,TypeError,OverflowError):
            raise Blocked("provenance_mismatch") from None
        records[kind]=record
    return records


def read_private_digest(fd,name="metadata.private.json"):
    return hashlib.sha256(private_read(fd,name)).hexdigest()

def source_digest():
    with owned_regular_fd(__file__,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                          failure_code="provenance_mismatch") as fd:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=1024*1024,"provenance_mismatch")
        content=read_bounded_fd(fd,1024*1024)
        after=os.fstat(fd)
        require(len(content)==st.st_size and (st.st_size,st.st_mtime_ns,st.st_ctime_ns)==
                (after.st_size,after.st_mtime_ns,after.st_ctime_ns),"provenance_mismatch")
        return hashlib.sha256(content).hexdigest()

def utc_now():
    return datetime.now(timezone.utc)


def utc_timestamp(value, code):
    try:
        require(type(value) is str,code)
        t=datetime.fromisoformat(value)
        require(t.utcoffset()==timedelta(0) and t.isoformat()==value,code)
        return t
    except (ValueError,TypeError,OverflowError):
        raise Blocked(code) from None


def startup_receipt_payload(commit,source_sha,image_digest,ca_sha,server_baseline_sha,locale_sha,preload_sha,*,
                            database_oid,login_event_flag,login_evidence_sha,quiet_evidence_sha,
                            observed_at,quiet_start,quiet_end):
    # This canonical, nonsecret envelope binds independently reviewed
    # records; it is not provider attestation and must never be fabricated
    # from the collector's own postconnection observations.
    return {"project":PROJECT,"direct_host":HOST,"database":"postgres","database_oid":database_oid,
            "server_profile":SERVER_PROFILE,"server_version":SERVER_VERSION,
            "provider_version":REPORTED_PROVIDER_VERSION,"reviewed_commit":commit,
            "source_sha256":source_sha,"query_inventory_sha256":query_digest(),
            "runtime_image":image_digest,"ca_sha256":ca_sha,"server_baseline_sha256":server_baseline_sha,
            "locale_sha256":locale_sha,"preload_sha256":preload_sha,"has_login_event":login_event_flag,
            "login_flag_evidence_sha256":login_evidence_sha,"quiet_window_evidence_sha256":quiet_evidence_sha,
            "observed_at_utc":observed_at,"quiet_start_utc":quiet_start,"quiet_end_utc":quiet_end}


# Transient clock state is intentionally excluded from durable provenance.
# Linux monotonic time is shared across the parent and spawned workers.
@dataclass(frozen=True)
class Freshness:
    receipt_sha: str
    observed: datetime
    start: datetime
    end: datetime
    wall_anchor: datetime
    mono_anchor: float
    deadline: float


def check_freshness(*,minimum_remaining=0,now=None):
    scope=_FRESHNESS.get()
    if scope is None or scope[0] is None:
        return  # Pure offline checks do not initiate a connection.
    guard=scope[0]
    now=utc_now() if now is None else now
    mono=time.monotonic()
    require(guard.observed<=now<guard.end and now>=guard.wall_anchor
            and mono>=guard.mono_anchor and mono<guard.deadline
            and guard.end-now>=timedelta(seconds=minimum_remaining)
            and guard.deadline-mono>=minimum_remaining,"evidence_expired")


def startup_evidence_record(receipt,kind):
    require(kind in ("login","quiet"),"provenance_mismatch")
    # Exact canonical schema, including timestamps. Hashes of these bytes
    # must have been approved independently of this invocation.
    record={k:v for k,v in receipt.items() if k not in
            ("login_flag_evidence_sha256","quiet_window_evidence_sha256","has_login_event")}
    record["kind"]="login_event_flag" if kind=="login" else "quiet_window"
    if kind=="login": record["has_login_event"]=False
    else: record["quiet_window_confirmed"]=True
    return record


def validate_startup_receipt(prov,*,minimum_remaining=0):
    receipt=prov.get("startup_receipt")
    digest=prov.get("startup_receipt_sha256")
    require(type(receipt) is dict and type(digest) is str and bool(HEX.fullmatch(digest))
            and all(type(k) is str and type(v) in (str,int,bool) for k,v in receipt.items()),
            "provenance_mismatch")
    expected=startup_receipt_payload(prov["reviewed_commit"],prov["source_sha256"],
        prov["operator_reviewed_runtime_image"],prov["ca_sha256"],prov["operator_reviewed_server_baseline_sha256"],
        prov["reviewed_locale_sha256"],prov["reviewed_preload_sha256"],
        database_oid=receipt.get("database_oid"),login_event_flag=False,
        login_evidence_sha=receipt.get("login_flag_evidence_sha256"),
        quiet_evidence_sha=receipt.get("quiet_window_evidence_sha256"),
        observed_at=receipt.get("observed_at_utc"),quiet_start=receipt.get("quiet_start_utc"),
        quiet_end=receipt.get("quiet_end_utc"))
    require(type(receipt.get("database_oid")) is int and 0<receipt["database_oid"]<=4294967295
            and receipt.get("has_login_event") is False
            and all(type(receipt.get(k)) is str and bool(HEX.fullmatch(receipt[k]))
                    for k in ("login_flag_evidence_sha256","quiet_window_evidence_sha256"))
            and receipt["login_flag_evidence_sha256"]!=receipt["quiet_window_evidence_sha256"]
            and canon(receipt)==canon(expected) and sha(receipt)==digest,"provenance_mismatch")
    observed=utc_timestamp(receipt["observed_at_utc"],"provenance_mismatch")
    start=utc_timestamp(receipt["quiet_start_utc"],"provenance_mismatch")
    end=utc_timestamp(receipt["quiet_end_utc"],"provenance_mismatch")
    mono=time.monotonic()
    now=utc_now()
    require(start<=observed<=now<end and end-start<=timedelta(seconds=EVIDENCE_MAX_AGE_SECONDS)
            and now-observed<timedelta(seconds=EVIDENCE_MAX_AGE_SECONDS)
            and end-now>=timedelta(seconds=minimum_remaining),"evidence_expired")
    records=prov.get("startup_evidence_records")
    require(type(records) is dict and set(records)=={"login","quiet"},"provenance_mismatch")
    for kind,field in (("login","login_flag_evidence_sha256"),("quiet","quiet_window_evidence_sha256")):
        record=records[kind]
        require(type(record) is dict and all(type(k) is str and type(v) in (str,int,bool) for k,v in record.items())
                and canon(record)==canon(startup_evidence_record(receipt,kind))
                and sha(record)==receipt[field],"provenance_mismatch")
    scope=_FRESHNESS.get()
    if scope is not None:
        if scope[0] is None:
            scope[0]=Freshness(digest,observed,start,end,now,mono,
                mono+min((end-now).total_seconds(), EVIDENCE_MAX_AGE_SECONDS-(now-observed).total_seconds()))
        require(scope[0].receipt_sha==digest,"provenance_mismatch")
        check_freshness(minimum_remaining=minimum_remaining,now=now)
    return start,observed,end


def require_profile(prov,*,minimum_remaining=0):
    require(type(prov) is dict and prov.get("server_profile")==SERVER_PROFILE
            and type(prov.get("reviewed_server_version")) is int
            and prov["reviewed_server_version"]==SERVER_VERSION
            and prov.get("reported_provider_version")==REPORTED_PROVIDER_VERSION
            and prov.get("query_inventory_sha256")==query_digest()
            and prov.get("authorization_sql_sha256")==SQL_ARTIFACT_SHA
            and prov.get("runtime_lock_sha256")==LOCK_SHA
            and prov.get("pinned_base_image")==BASE_IMAGE
            and prov.get("operator_confirmations_are_not_attestation") is True
            and prov.get("source_sha256")==source_digest()
            and type(prov.get("reviewed_commit")) is str and GIT_SHA.fullmatch(prov["reviewed_commit"])
            and type(prov.get("ca_sha256")) is str and HEX.fullmatch(prov["ca_sha256"])
            and type(prov.get("operator_reviewed_runtime_image")) is str
            and re.fullmatch("sha256:[0-9a-f]{64}",prov["operator_reviewed_runtime_image"])
            and prov.get("provider_version_mapping_reviewed") is True
            and prov.get("startup_hooks_absence_reviewed") is True
            and prov.get("replication_collation_baseline_reviewed") is True
            and all(type(prov.get(k)) is str and HEX.fullmatch(prov[k]) for k in
                    ("operator_reviewed_server_baseline_sha256","reviewed_locale_sha256",
                     "reviewed_preload_sha256")),"provenance_mismatch")
    validate_startup_receipt(prov,minimum_remaining=minimum_remaining)


def provenance(commit,source_sha,image_digest,ca_sha,server_version,server_baseline_sha,*,
               reported_provider_version,provider_mapping_reviewed,startup_hooks_reviewed,
               replication_collation_reviewed,locale_sha,preload_sha,startup_receipt,startup_receipt_sha,startup_evidence_records):
    require(type(commit) is str and bool(GIT_SHA.fullmatch(commit))
            and type(source_sha) is str and bool(HEX.fullmatch(source_sha))
            and source_digest()==source_sha and type(image_digest) is str
            and bool(re.fullmatch("sha256:[0-9a-f]{64}",image_digest))
            and bool(HEX.fullmatch(ca_sha or ""))
            and type(server_version) is int and server_version==SERVER_VERSION
            and type(server_baseline_sha) is str and bool(HEX.fullmatch(server_baseline_sha)),
            "provenance_mismatch")
    result={"reviewed_commit":commit,"source_sha256":source_sha,"query_inventory_sha256":query_digest(),
            "server_profile":SERVER_PROFILE,"reported_provider_version":reported_provider_version,
            "provider_version_mapping_reviewed":provider_mapping_reviewed,
            "startup_hooks_absence_reviewed":startup_hooks_reviewed,
            "replication_collation_baseline_reviewed":replication_collation_reviewed,
            "reviewed_locale_sha256":locale_sha,"reviewed_preload_sha256":preload_sha,
            "startup_receipt":startup_receipt,"startup_receipt_sha256":startup_receipt_sha,
            "startup_evidence_records":startup_evidence_records,
            "authorization_sql_sha256":SQL_ARTIFACT_SHA,"runtime_lock_sha256":LOCK_SHA,
            "pinned_base_image":BASE_IMAGE,"operator_reviewed_runtime_image":image_digest,
            "ca_sha256":ca_sha,"reviewed_server_version":server_version,
            "operator_reviewed_server_baseline_sha256":server_baseline_sha,"expected_python":"3.12.16","expected_psycopg":"3.2.9",
            "expected_libpq":170005,"expected_typing_extensions":"4.15.0",
            "operator_confirmations":["independently_reviewed_runtime_and_egress","quiet_window",
                                      "trusted_local_private_storage","independent_pg_catalog_and_server_hook_baseline"],
            "operator_confirmations_are_not_attestation":True}
    require_profile(result)
    return result

def validate_prior(fd,run_id,approved_inventory,approved_metadata,approved_status,prov):
    try:
        require_profile(prov)
        require(bool(HEX.fullmatch(approved_inventory or "")) and
                bool(HEX.fullmatch(approved_metadata or "")) and bool(HEX.fullmatch(approved_status or "")),"approval_required")
        raw=private_read(fd,"metadata.private.json")
        require(hashlib.sha256(raw).hexdigest()==approved_metadata,"inventory_drift")
        meta=json.loads(raw)
        status_raw=private_read(fd,"status.json")
        require(hashlib.sha256(status_raw).hexdigest()==approved_status,"inventory_drift")
        status=json.loads(status_raw)
        require(canon(meta)==raw and canon(status)==status_raw,"inventory_drift")
        require(set(meta)=={"status","project","run_id","stage","server_version","time_utc","provenance",
                "session","catalogs","analysis","inventory_sha256","definition"} and
                set(status)=={"status","project","run_id","stage","time_utc","provenance",
                "approved_prior_inventory_sha256","collection","verification","cleanup_disposition",
                "exact_backend_absence_verified","metadata_sha256","inventory_sha256","failure_categories",
                "cleanup_failure_categories","live_authorization_test_approved","requires_human_review"},
                "inventory_drift")
        require(meta["run_id"]==status["run_id"]==run_id and meta["stage"]==status["stage"]=="structural"
                and meta["project"]==status["project"]==PROJECT
                and canon(meta["provenance"])==canon(status["provenance"])==canon(prov)
                and meta["status"]=="COLLECTED_NOT_APPROVED" and meta["definition"] is None
                and status["status"]=="STRUCTURAL_PENDING_REVIEW"
                and status["approved_prior_inventory_sha256"] is None
                and status["metadata_sha256"]==approved_metadata
                and status["inventory_sha256"]==meta["inventory_sha256"]==approved_inventory
                and inventory_digest(meta["catalogs"])==approved_inventory
                and status["failure_categories"]==[] and status["cleanup_failure_categories"]==[]
                and status["exact_backend_absence_verified"] is True
                and status["cleanup_disposition"]=="EXACT_IDENTITY_ABSENT"
                and status["live_authorization_test_approved"] is False
                and status["requires_human_review"] is True,"inventory_drift")
        _,observed,end=validate_startup_receipt(prov)
        meta_time=utc_timestamp(meta["time_utc"],"inventory_drift")
        status_time=utc_timestamp(status["time_utc"],"inventory_drift")
        require(observed<=meta_time<=status_time<=utc_now()<end,"inventory_drift")
        version=prov["reviewed_server_version"]
        require(type(version) is int and version==SERVER_VERSION and type(meta["server_version"]) is int and meta["server_version"]==version
                and meta["catalogs"]["server_version"]==[{"version":version}]
                and canon(meta["session"])==canon({"verified_endpoint":HOST,"server_version":version,
                    "tls_verified_by_libpq":True,"read_only_repeatable_read":True,
                    "runtime_checks_passed_before_connect":True,"collector_rollback_ack_idle":True,
                    "collector_closed":True}),"inventory_drift")
        for phase,key in (("collect","collection"),("verify","verification")):
            item=status[key]
            require(type(item) is dict and set(item)==set(phase_template()) and
                    all(item[k] is True for k in ("start_sent","continued","worker_reaped","normal_exit"))
                    and item["supervisor_failure"] is None and item["supervisor_cleanup_failures"]==[],
                    "inventory_drift")
            validate_identity(item["identity"],run_id if phase=="collect" else run_id+"-verify")
            validate_report(item["report"],phase,item["identity"])
            require(clean_phase(item),"inventory_drift")
            report=item["report"]
            if phase=="collect":
                require(report["value"]==approved_metadata and report["inventory_sha256"]==approved_inventory
                        and report["absence_observed"] is False,"inventory_drift")
            else:
                require(report["value"]=="backend_absent" and report["absence_observed"] is True
                        and report["inventory_sha256"] is None,"inventory_drift")
        require(distinct_backends(status["collection"]["identity"],status["verification"]["identity"],run_id),"inventory_drift")
        data=meta["catalogs"]
        require(set(data)==set(STRUCTURAL_QUERIES),"inventory_drift")
        for k,q in STRUCTURAL_QUERIES.items():
            rows=data[k]
            require(type(rows) is list and all(type(r) is dict and set(r)=={n for n,_ in q.fields} for r in rows),"inventory_drift")
            validated_rows([tuple(r[n] for n,_ in q.fields) for r in rows],q)
        require(canon(review_contract(data,prov))==canon(meta["analysis"]),"inventory_drift")
        require_profile(prov)
        return True
    except Blocked: raise
    except BaseException: raise Blocked("evidence_failed") from None

def code_of(exc):
    if isinstance(exc,Blocked): return exc.code
    if isinstance(exc,KeyboardInterrupt): return "operator_interrupted"
    return "worker_failed"

class PhaseFailure(Blocked):
    def __init__(self,code,cleanup):
        super().__init__(code)
        self.cleanup=tuple(cleanup)

def remaining(deadline):
    t=deadline-time.monotonic()
    require(t>0,"worker_timeout")
    return t

def send(channel,msg,deadline):
    payload=canon(msg)
    require(len(payload)<=MAX_PACKET,"worker_protocol")
    channel.settimeout(remaining(deadline))
    require(channel.send(payload)==len(payload),"worker_protocol")

def send_folder(channel,fd,deadline):
    # Receiving workers independently validate the descriptor under their watchdog.
    channel.settimeout(remaining(deadline))
    require(channel.sendmsg([b"FD"],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[fd]))])==2,
            "worker_protocol")

def close_descriptors(descriptors):
    cleanup=[]; attempted=set()
    for fd in descriptors:
        if fd is not None and fd not in attempted:
            attempted.add(fd)
            try: os.close(fd)
            except BaseException: cleanup.append("cleanup_uncertain")
            # Never retry a close: ownership after an error may be uncertain,
            # and an fd number could have been reused.
    return cleanup

def failure_message(exc,cleanup=()):
    return {"kind":"failure","code":code_of(exc),
            "cleanup":sorted(set((*cleanup,*(exc.cleanup if isinstance(exc,PhaseFailure) else ()))))}

def raise_failure_message(msg):
    require(set(msg)=={"kind","code","cleanup"} and msg["kind"]=="failure"
            and type(msg["code"]) is str and msg["code"] in CODES
            and type(msg["cleanup"]) is list and len(msg["cleanup"])<=4
            and all(type(x) is str and x in CODES for x in msg["cleanup"]),"worker_protocol")
    raise_finalization(msg["code"],msg["cleanup"])

def receive_folder(channel,deadline,*,verify=True,allow_failure=False):
    descriptors=[]; primary=None; ancillary_valid=True
    try:
        channel.settimeout(remaining(deadline))
        data,anc,flags,_=channel.recvmsg(MAX_PACKET+1 if allow_failure else 2,
                                          socket.CMSG_SPACE(array.array("i").itemsize),
                                          socket.MSG_CMSG_CLOEXEC)
        for level,typ,raw in anc:
            if (level,typ)==(socket.SOL_SOCKET,socket.SCM_RIGHTS):
                fds=array.array("i"); extra=len(raw)%fds.itemsize
                fds.frombytes(raw[:len(raw)-extra]); descriptors.extend(fds)
                if extra: ancillary_valid=False
            else: ancillary_valid=False
        require(ancillary_valid and not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC),"worker_protocol")
        if allow_failure and not anc and 0<len(data)<=MAX_PACKET and data!=b"FD":
            try: msg=json.loads(data)
            except Exception: raise Blocked("worker_protocol") from None
            require(type(msg) is dict,"worker_protocol")
            raise_failure_message(msg)
        require(data==b"FD" and len(anc)==1 and len(descriptors)==1,"worker_protocol")
        if verify: check_dir(descriptors[0],private=True)
        return descriptors.pop()
    except BaseException as exc:
        primary=exc
        raise
    finally:
        cleanup=close_descriptors(descriptors)
        if cleanup:
            if isinstance(primary,PhaseFailure): cleanup.extend(primary.cleanup)
            raise_finalization(code_of(primary) if primary else None,cleanup)

STOP_REQUESTED=False

def receive(channel,deadline,*,interruptible=False):
    while True:
        if interruptible and STOP_REQUESTED: raise Blocked("operator_interrupted")
        channel.settimeout(min(.25,remaining(deadline)) if interruptible else remaining(deadline))
        try:
            raw=channel.recv(MAX_PACKET+1)
            break
        except TimeoutError:
            if not interruptible: raise
    require(0<len(raw)<=MAX_PACKET,"worker_protocol")
    try: msg=json.loads(raw)
    except Exception: raise Blocked("worker_protocol") from None
    require(type(msg) is dict and type(msg.get("kind")) is str,"worker_protocol")
    return msg

def report_template():
    return {"connected":False,"trusted_identity":False,"transaction_attempted":False,
            "rollback_ack_idle":False,"closed":False,"absence_observed":False,
            "failure":None,"cleanup_failures":[],"value":None,"inventory_sha256":None}

@freshness_context
def session_work(phase,tag,password,ca,ca_sha,folderfd,identity,notify,stage,prov,
                 approved_digest=None,approved=False,*,connector=connect):
    # Only in-memory unit tests substitute connector.
    conn=None
    report=report_template()
    version=None
    payload=None
    try:
        require_profile(prov)
        require(ca_sha==prov["ca_sha256"],"provenance_mismatch")
        active_tag=tag if phase=="collect" else tag+"-verify"
        if phase=="verify": validate_identity(identity,tag)
        require_profile(prov,minimum_remaining=VERIFY_RESERVE_SECONDS if phase=="verify" else COLLECT_RESERVE_SECONDS)
        conn=connector(active_tag,password,ca,ca_sha,prov)
        report["connected"]=True
        check_freshness()
        version=check_connection(conn,active_tag)
        require(version==prov.get("reviewed_server_version"),"unsupported_server")
        backend=read_identity(conn,active_tag)
        if phase=="verify":
            require(distinct_backends(identity,backend,tag),"identity_invalid")
        report["trusted_identity"]=True
        notify(backend)
        check_freshness()
        if phase=="collect":
            report["transaction_attempted"]=True
            start_readonly(conn)
            payload=collect_catalogs(conn,prov=prov,stage=stage,approved_digest=approved_digest,approved=approved)
        else:
            report["transaction_attempted"]=True
            verify_absence(conn,tag,identity,prov=prov)
            report["rollback_ack_idle"]=True
            report["absence_observed"]=True
    except BaseException as exc:
        report["failure"]=code_of(exc)
        if isinstance(exc,PhaseFailure): report["cleanup_failures"].extend(exc.cleanup)
    finally:
        if conn is not None:
            if phase=="collect" and report["transaction_attempted"]:
                try:
                    rollback(conn)
                    report["rollback_ack_idle"]=True
                except BaseException:
                    report["cleanup_failures"].append("cleanup_uncertain")
            try:
                close_checked(conn)
                report["closed"]=True
            except BaseException:
                report["cleanup_failures"].append("cleanup_uncertain")
    if report["failure"] is None and not report["cleanup_failures"]:
        try:
            require(report["transaction_attempted"] and report["rollback_ack_idle"] and report["closed"],
                    "cleanup_uncertain")
            require_profile(prov)
            if phase=="collect":
                report["inventory_sha256"]=payload["inventory_sha256"]
                metadata={"status":"COLLECTED_NOT_APPROVED","project":PROJECT,"run_id":tag,
                          "stage":stage,"server_version":version,"time_utc":datetime.now(timezone.utc).isoformat(),
                          "provenance":prov,"session":{"verified_endpoint":HOST,"server_version":version,
                          "tls_verified_by_libpq":True,"read_only_repeatable_read":True,
                          "runtime_checks_passed_before_connect":True,
                          "collector_rollback_ack_idle":True,"collector_closed":True},
                          **payload}
                report["value"]=private_write(folderfd,"metadata.private.json",metadata)
                check_freshness()
            else:
                report["value"]="backend_absent"
        except BaseException as exc:
            report["failure"]=code_of(exc)
            if isinstance(exc,PhaseFailure): report["cleanup_failures"].extend(exc.cleanup)
            report["value"]=report["inventory_sha256"]=None
    return report

@freshness_context
def worker(ch,phase,tag,password,ca,ca_sha,identity,stage,prov,approved_digest,approved,freshness=None):
    fd=None
    report=report_template()
    try:
        if freshness is not None:
            require(type(freshness) is Freshness,"provenance_mismatch")
            _FRESHNESS.get()[0]=freshness
        fd=receive_folder(ch,time.monotonic()+HANDSHAKE_SECONDS)
        check_dir(fd,private=True)
        require(receive(ch,time.monotonic()+HANDSHAKE_SECONDS)=={"kind":"start"},"worker_protocol")
        require(type(freshness) is Freshness,"provenance_mismatch")
        require_profile(prov)
        def notify(backend):
            deadline=time.monotonic()+HANDSHAKE_SECONDS
            send(ch,{"kind":"identity","value":backend},deadline)
            require(receive(ch,deadline)=={"kind":"continue"},"worker_protocol")
            check_freshness()
        report=session_work(phase,tag,password,ca,ca_sha,fd,identity,notify,stage,prov,approved_digest,approved)
    except BaseException as exc:
        report["failure"]=code_of(exc)
        if isinstance(exc,PhaseFailure): report["cleanup_failures"].extend(exc.cleanup)
    finally:
        # Final report follows local descriptor close, not the reverse.
        report["cleanup_failures"]=sorted(set(report["cleanup_failures"]+close_descriptors((fd,))))
        if report["cleanup_failures"]:
            report["value"]=report["inventory_sha256"]=None
        try: send(ch,{"kind":"report","value":report},time.monotonic()+HANDSHAKE_SECONDS)
        except BaseException: raise SystemExit(1) from None
        finally:
            try: ch.close()
            except BaseException: raise SystemExit(1) from None

def stop_worker(proc):
    # Continue the bounded escalation even if an individual signal or join
    # fails. Never signal a PID unless the owned process is positively alive.
    uncertain=False
    for action in (lambda:os.kill(proc.pid,signal.SIGINT),proc.terminate,proc.kill):
        try:
            alive=proc.is_alive()
        except BaseException:
            uncertain=True
            alive=None
        if alive is False: break
        if alive is True:
            try: action()
            except ProcessLookupError: pass
            except BaseException: uncertain=True
        try: proc.join(STOP_GRACE)
        except BaseException: uncertain=True
    try: reaped=not proc.is_alive() and proc.exitcode is not None
    except BaseException: reaped=False; uncertain=True
    if uncertain: raise Blocked("cleanup_uncertain")
    return reaped

def finish_worker(proc,channels,launched=False):
    # Independent best-effort close, reap and process-handle close. A failure
    # in one cleanup action cannot suppress the primary phase error or skip
    # the remaining cleanup. No unbounded join and no retry of a DB connection.
    cleanup=[]; reaped=False; mask=None
    def attempt(fn):
        try: fn()
        except BaseException: cleanup.append("cleanup_uncertain")
    try:
        try: mask=signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGINT,signal.SIGTERM})
        except BaseException: cleanup.append("cleanup_uncertain")
        for ch in channels:
            if ch is not None: attempt(ch.close)
        if proc is None:
            reaped=True
        else:
            try:
                started=launched or proc.pid is not None
                if started:
                    try: reaped=stop_worker(proc)
                    except BaseException:
                        cleanup.append("cleanup_uncertain")
                        # stop_worker has attempted bounded escalation. Observe
                        # final state only; do not signal again here.
                        reaped=not proc.is_alive() and proc.exitcode is not None
                else: reaped=True
            except BaseException: cleanup.append("cleanup_uncertain")
            if reaped: attempt(proc.close)
            else: cleanup.append("cleanup_uncertain")
    finally:
        if mask is not None: attempt(lambda:signal.pthread_sigmask(signal.SIG_SETMASK,mask))
    return reaped,sorted(set(cleanup))

def evidence_failure_code(exc):
    if isinstance(exc,(Blocked,KeyboardInterrupt)): return code_of(exc)
    return "evidence_failed"

def raise_finalization(primary,cleanup):
    if cleanup:
        raise PhaseFailure(primary or "cleanup_uncertain",tuple(sorted(set(cleanup)))) from None
    if primary: raise Blocked(primary) from None

def validate_report(report,phase,identity):
    keys=report_template()
    require(type(report) is dict and set(report)==set(keys),"worker_protocol")
    for k,v in keys.items():
        if type(v) is bool: require(type(report[k]) is bool,"worker_protocol")
    require(report["failure"] is None or (type(report["failure"]) is str and report["failure"] in CODES),"worker_protocol")
    require(type(report["cleanup_failures"]) is list and len(report["cleanup_failures"])<=4
            and all(type(x) is str and x in CODES for x in report["cleanup_failures"]),"worker_protocol")
    require(not report["trusted_identity"] or (identity is not None and report["connected"]),
            "worker_protocol")
    require(not report["transaction_attempted"] or report["trusted_identity"],"worker_protocol")
    require(not report["rollback_ack_idle"] or report["transaction_attempted"],"worker_protocol")
    require(not report["closed"] or report["connected"],"worker_protocol")
    require(not report["absence_observed"] or (phase=="verify" and report["rollback_ack_idle"]),"worker_protocol")
    if report["failure"] is None and not report["cleanup_failures"]:
        require(report["trusted_identity"] and report["rollback_ack_idle"] and report["closed"]
                and type(report["value"]) is str,"worker_protocol")
        if phase=="collect":
            require(bool(HEX.fullmatch(report["value"])) and
                    type(report["inventory_sha256"]) is str and bool(HEX.fullmatch(report["inventory_sha256"])),
                    "worker_protocol")
        else: require(report["value"]=="backend_absent" and report["absence_observed"] and report["inventory_sha256"] is None,"worker_protocol")
    else: require(report["value"] is None,"worker_protocol")
    return report

def phase_template():
    return {"start_sent":False,"identity":None,"continued":False,"worker_reaped":False,
            "normal_exit":False,"supervisor_failure":None,"supervisor_cleanup_failures":[],"report":None}

@freshness_context
def supervise(phase,tag,password,ca,ca_sha,folderfd,identity,stage,prov,approved_digest=None,approved=False,*,entry=worker):
    result=phase_template()
    require(phase in ("collect","verify") and bool(RUN_ID.fullmatch(tag)),"worker_protocol")
    if phase=="verify": validate_identity(identity,tag)
    parent=child=proc=None
    deadline=time.monotonic()+(PHASE_SECONDS if phase=="collect" else VERIFY_PHASE_SECONDS)
    launched=False
    try:
        require(not STOP_REQUESTED,"operator_interrupted")
        require_profile(prov,minimum_remaining=COLLECT_RESERVE_SECONDS if phase=="collect" else VERIFY_RESERVE_SECONDS)
        ctx=multiprocessing.get_context("spawn")
        parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        proc=ctx.Process(target=entry,args=(child,phase,tag,password,ca,ca_sha,
                                          identity,stage,prov,approved_digest,approved,*((_FRESHNESS.get()[0],) if entry is worker else ())))
        proc.start(); launched=True; child.close()
        require(not STOP_REQUESTED,"operator_interrupted")
        send_folder(parent,folderfd,deadline)
        require(not STOP_REQUESTED,"operator_interrupted")
        require_profile(prov,minimum_remaining=COLLECT_RESERVE_SECONDS if phase=="collect" else VERIFY_RESERVE_SECONDS)
        send(parent,{"kind":"start"},deadline); result["start_sent"]=True
        msg=receive(parent,min(deadline,time.monotonic()+HANDSHAKE_SECONDS),interruptible=True)
        if msg.get("kind")=="identity":
            require(set(msg)=={"kind","value"},"worker_protocol")
            result["identity"]=validate_identity(msg["value"],tag if phase=="collect" else tag+"-verify")
            if phase=="verify":
                require(distinct_backends(identity,result["identity"],tag),"identity_invalid")
            require(not STOP_REQUESTED,"operator_interrupted")
            check_freshness()
            send(parent,{"kind":"continue"},deadline); result["continued"]=True
            msg=receive(parent,deadline,interruptible=True)
        require(msg.get("kind")=="report" and set(msg)=={"kind","value"},"worker_protocol")
        result["report"]=validate_report(msg["value"],phase,result["identity"])
        proc.join(min(STOP_GRACE,remaining(deadline)))
        require(not proc.is_alive() and proc.exitcode==0,"cleanup_uncertain")
        result["normal_exit"]=True
        check_freshness()
    except BaseException as exc:
        result["supervisor_failure"]=("worker_timeout" if isinstance(exc,TimeoutError) else
            "worker_protocol" if isinstance(exc,(OSError,ValueError,TypeError,KeyError,AttributeError)) else code_of(exc))
    finally:
        result["worker_reaped"],result["supervisor_cleanup_failures"]=finish_worker(proc,(parent,child),launched)
    return result

def open_folder_worker(ch,root,run_id,create):
    rootfd=fd=None; failure=None
    try:
        rootfd=evidence_root(root) if run_id is None else receive_folder(ch,time.monotonic()+EVIDENCE_SECONDS)
        fd=rootfd if run_id is None else run_folder(rootfd,run_id,create=create)
        send_folder(ch,fd,time.monotonic()+EVIDENCE_SECONDS)
    except BaseException as exc:
        failure=exc
    finally:
        cleanup=close_descriptors((fd if fd!=rootfd else None,rootfd))
        msg=(failure_message(failure or Blocked("cleanup_uncertain"),cleanup)
             if failure is not None or cleanup else {"kind":"result","value":"descriptor_closed"})
        try: send(ch,msg,time.monotonic()+1)
        except BaseException: raise SystemExit(1) from None
        finally:
            try: ch.close()
            except BaseException: raise SystemExit(1) from None

def bounded_open(root,run_id=None,*,create=False):
    parent=child=proc=fd=None
    launched=False; primary=None; prior_cleanup=[]
    deadline=time.monotonic()+EVIDENCE_SECONDS
    try:
        ctx=multiprocessing.get_context("spawn")
        parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        proc=ctx.Process(target=open_folder_worker,args=(child,root if run_id is None else None,run_id,create))
        proc.start(); launched=True; child.close()
        if run_id is not None: send_folder(parent,root,deadline)
        fd=receive_folder(parent,deadline,verify=False,allow_failure=True)
        msg=receive(parent,deadline)
        if msg.get("kind")=="failure": raise_failure_message(msg)
        require(msg=={"kind":"result","value":"descriptor_closed"},"worker_protocol")
        proc.join(min(STOP_GRACE,remaining(deadline)))
        require(not proc.is_alive() and proc.exitcode==0,"evidence_failed")
    except BaseException as exc:
        primary=evidence_failure_code(exc)
        if isinstance(exc,PhaseFailure): prior_cleanup.extend(exc.cleanup)
    finally:
        _,cleanup=finish_worker(proc,(parent,child),launched)
        cleanup.extend(prior_cleanup)
        if primary or cleanup:
            if fd is not None:
                try: os.close(fd)
                except BaseException: cleanup.append("cleanup_uncertain")
            raise_finalization(primary,cleanup)
    return fd

def evidence_worker(ch,operation,args):
    fd=None; failure=None; value=None
    try:
        fd=receive_folder(ch,time.monotonic()+EVIDENCE_SECONDS)
        if operation=="digest": value=read_private_digest(fd)
        elif operation=="status": value=private_write(fd,"status.json",args)
        elif operation=="prior": value=validate_prior(fd,*args)
        else: raise Blocked("evidence_failed")
    except BaseException as exc:
        failure=exc
    finally:
        cleanup=close_descriptors((fd,))
        msg=(failure_message(failure or Blocked("cleanup_uncertain"),cleanup)
             if failure is not None or cleanup else {"kind":"result","value":value})
        try: send(ch,msg,time.monotonic()+1)
        except BaseException: raise SystemExit(1) from None
        finally:
            try: ch.close()
            except BaseException: raise SystemExit(1) from None

def bounded_evidence(fd,operation,args=None,*,entry=evidence_worker):
    # Supervise evidence separately; preserve original failure and cleanup
    # uncertainty, even if a stop/join/socket or process-handle close fails.
    parent=child=proc=None
    launched=False; primary=None; value=None; prior_cleanup=[]
    deadline=time.monotonic()+EVIDENCE_SECONDS
    try:
        ctx=multiprocessing.get_context("spawn")
        parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        proc=ctx.Process(target=entry,args=(child,operation,args))
        proc.start(); launched=True; child.close()
        send_folder(parent,fd,deadline)
        msg=receive(parent,deadline)
        if msg.get("kind")=="failure": raise_failure_message(msg)
        require(msg.get("kind")=="result" and set(msg)=={"kind","value"},"evidence_failed")
        proc.join(min(STOP_GRACE,remaining(deadline)))
        require(not proc.is_alive() and proc.exitcode==0,"evidence_failed")
        value=msg["value"]
    except BaseException as exc:
        primary=evidence_failure_code(exc)
        if isinstance(exc,PhaseFailure): prior_cleanup.extend(exc.cleanup)
    finally:
        _,cleanup=finish_worker(proc,(parent,child),launched)
        cleanup.extend(prior_cleanup)
        raise_finalization(primary,cleanup)
    return value

TRUST_FAILURES=frozenset(("unsafe_environment","runtime_mismatch","ca_invalid","connection_failed",
    "connection_mismatch","unsupported_server","settings_mismatch","identity_invalid",
    "credentials_unavailable","state_mismatch","worker_protocol","provenance_mismatch",
    "startup_unproven","server_baseline_mismatch","collation_unresolved","replication_unresolved","evidence_expired"))
# Only cleanly reaped, trusted, positively identified and continued workers
# can trigger the independently approved verifier. Missing report after
# watchdog timeout is eligible only if identity was retained and reap proved.
def phase_failures(phase):
    r=phase["report"] or report_template()
    return ([x for x in (phase["supervisor_failure"],r["failure"]) if x],
            phase["supervisor_cleanup_failures"]+r["cleanup_failures"])

def eligible_verifier(phase):
    failures,cleanup=phase_failures(phase)
    return (phase["start_sent"] and phase["identity"] is not None and phase["continued"]
            and phase["worker_reaped"] and not phase["supervisor_cleanup_failures"]
            and not set(failures)&TRUST_FAILURES
            and ((phase["report"] is None and phase["supervisor_failure"]=="worker_timeout")
                 or (phase["report"] is not None and phase["report"]["trusted_identity"])))

def clean_phase(phase):
    failures,cleanup=phase_failures(phase)
    r=phase["report"]
    return (not failures and not cleanup and phase["worker_reaped"] and phase["normal_exit"]
            and r is not None and r["trusted_identity"] and r["transaction_attempted"]
            and r["rollback_ack_idle"] and r["closed"])

@freshness_context
def execute_collection(password,ca,ca_sha,folderfd,tag,stage,prov,approved_digest=None,approved=False,
                       *,supervisor=supervise,evidence=bounded_evidence,receipt_sink=None):
    collected=phase_template()
    verified=None
    failures=[]; cleanup=[]
    absence=False; digest=None; inventory=None
    disposition="NOT_STARTED_OR_UNCERTAIN"
    try:
        require_profile(prov,minimum_remaining=COLLECT_RESERVE_SECONDS)
        collected=supervisor("collect",tag,password,ca,ca_sha,folderfd,None,stage,prov,approved_digest,approved)
        f,c=phase_failures(collected); failures.extend(f); cleanup.extend(c)
        if STOP_REQUESTED: failures.append("operator_interrupted")
        # Independent connection explicitly contingent on validated original
        # target/identity and proved reap. No automatic retry on trust failure.
        if eligible_verifier(collected) and not STOP_REQUESTED:
            require_profile(prov,minimum_remaining=VERIFY_RESERVE_SECONDS)
            verified=supervisor("verify",tag,password,ca,ca_sha,folderfd,collected["identity"],stage,prov)
            f,c=phase_failures(verified); failures.extend(f); cleanup.extend(c)
            distinct=verified["identity"] is not None and distinct_backends(collected["identity"],verified["identity"],tag)
            if verified["identity"] is not None and not distinct: failures.append("identity_invalid")
            absence=clean_phase(verified) and verified["report"]["absence_observed"] and distinct
            if not absence: cleanup.append("cleanup_uncertain")
            disposition="EXACT_IDENTITY_ABSENT" if absence else "INDEPENDENT_CHECK_UNCERTAIN"
        else:
            # start_sent False is not proof no socket start occurred; worker
            # report and start handshake can establish a *preconnect* failure,
            # otherwise do not claim absence.
            r=collected["report"]
            proven_no_connection=(collected["worker_reaped"] and collected["normal_exit"] and r is not None
                and not r["connected"] and r["failure"] in
                {"unsafe_environment","runtime_mismatch","ca_invalid","credentials_unavailable","provenance_mismatch","evidence_expired"})
            disposition="PRECONNECT_REFUSAL_PROVEN" if proven_no_connection else "NO_RECONNECT_TRUST_OR_REAP_UNCERTAIN"
            if not proven_no_connection: cleanup.append("cleanup_uncertain")
        report=collected["report"] or report_template()
        digest=report["value"]; inventory=report["inventory_sha256"]
        if not (clean_phase(collected) and absence and digest and inventory):
            if not failures: failures.append("evidence_failed")
        elif evidence(folderfd,"digest")!=digest:
            failures.append("evidence_failed")
        require_profile(prov)
    except BaseException as exc:
        failures.append(code_of(exc)); cleanup.append("cleanup_uncertain")
        if isinstance(exc,PhaseFailure): cleanup.extend(exc.cleanup)
    finally:
        if STOP_REQUESTED: failures.append("operator_interrupted")
        ok=not failures and not cleanup and absence and clean_phase(collected)
        summary={"status":("STRUCTURAL_PENDING_REVIEW" if stage=="structural" else
                 "DEFINITION_PENDING_REVIEW") if ok else "HOLD",
                 "project":PROJECT,"run_id":tag,"stage":stage,"time_utc":datetime.now(timezone.utc).isoformat(),
                 "provenance":prov,"approved_prior_inventory_sha256":approved_digest,
                 "collection":collected,"verification":verified,"cleanup_disposition":disposition,
                 "exact_backend_absence_verified":bool(absence),"metadata_sha256":digest,
                 "inventory_sha256":inventory,"failure_categories":sorted(set(failures)),
                 "cleanup_failure_categories":sorted(set(cleanup)),
                 "live_authorization_test_approved":False,"requires_human_review":True}
        try:
            out=evidence(folderfd,"status",summary)
            require(type(out) is str and bool(HEX.fullmatch(out)),"evidence_failed")
            if ok:
                require_profile(prov)
                if not STOP_REQUESTED and receipt_sink is not None:
                    receipt_sink(out)
        except BaseException as exc:
            # Preserve the original outcome even if final evidence cannot be
            # persisted. No exception text, paths, identifiers or metadata.
            print("HOLD: collection categories:",",".join(sorted(set(failures))) or "none",
                  "; cleanup categories:",",".join(sorted(set(cleanup))) or "none",
                  "; finalization category:",code_of(exc),
                  "; finalization cleanup:",",".join(exc.cleanup) if isinstance(exc,PhaseFailure) else "none",
                  file=sys.stderr,flush=True)
            ok=False
    # A signal during status write must still result in a nonzero exit, and
    # an operator must require both final receipt AND exit 0 for validity.
    return ok and not STOP_REQUESTED

@contextmanager
def preconnection_deadline(seconds):
    # No connection may begin in this scope. Restore handlers before the
    # database phase, where interrupts must allow bounded cleanup.
    def stop(sig,_frame):
        raise Blocked("deadline_exceeded" if sig==signal.SIGALRM else "operator_interrupted")
    old={}; primary=None; cleanup=[]
    try:
        for sig in (signal.SIGALRM,signal.SIGINT,signal.SIGTERM):
            old[sig]=signal.signal(sig,stop)
        signal.setitimer(signal.ITIMER_REAL,seconds)
        yield
    except BaseException as exc:
        primary=code_of(exc)
        if isinstance(exc,PhaseFailure): cleanup.extend(exc.cleanup)
        raise
    finally:
        try: signal.setitimer(signal.ITIMER_REAL,0)
        except BaseException: cleanup.append("cleanup_uncertain")
        for sig,handler in old.items():
            try: signal.signal(sig,handler)
            except BaseException: cleanup.append("cleanup_uncertain")
        if cleanup: raise_finalization(primary,cleanup)

@freshness_context
def main(argv=None):
    global STOP_REQUESTED
    class SafeParser(argparse.ArgumentParser):
        def error(self,_message): self.exit(2,"HOLD: invalid arguments\n")
    p=SafeParser(description="Separate staged catalog-only DEV preflight; no mutation path.")
    p.add_argument("--stage",choices=("structural","definition"))
    p.add_argument("--project-id",default="")
    p.add_argument("--separate-readonly-approval",action="store_true")
    p.add_argument("--confirmed-trusted-runtime-and-egress",action="store_true")
    p.add_argument("--confirmed-quiet-window",action="store_true")
    p.add_argument("--confirmed-local-private-storage",action="store_true")
    p.add_argument("--confirmed-structural-server-catalog-safety",action="store_true")
    p.add_argument("--confirmed-definition-safety-and-privileged-access",action="store_true")
    p.add_argument("--approved-structural-run",default="")
    p.add_argument("--approved-inventory-sha256",default="")
    p.add_argument("--approved-metadata-sha256",default="")
    p.add_argument("--approved-status-sha256",default="")
    p.add_argument("--confirmed-prior-clean-exit",action="store_true")
    p.add_argument("--reviewed-commit",default="")
    p.add_argument("--reviewed-source-sha256",default="")
    p.add_argument("--reviewed-runtime-image",default="")
    p.add_argument("--reviewed-server-version",type=int,default=0)
    p.add_argument("--reported-provider-version",default="")
    p.add_argument("--confirmed-provider-version-mapping",action="store_true")
    p.add_argument("--confirmed-no-login-event-or-startup-hooks",action="store_true")
    p.add_argument("--confirmed-replication-collation-baseline",action="store_true")
    p.add_argument("--reviewed-locale-sha256",default="")
    p.add_argument("--reviewed-preload-sha256",default="")
    p.add_argument("--reviewed-server-baseline-sha256",default="")
    p.add_argument("--reviewed-startup-database-oid",type=int,default=0)
    p.add_argument("--reviewed-login-event-flag",choices=("false",),default="")
    p.add_argument("--reviewed-login-event-evidence-sha256",default="")
    p.add_argument("--reviewed-quiet-window-evidence-sha256",default="")
    p.add_argument("--reviewed-baseline-observed-at-utc",default="")
    p.add_argument("--reviewed-quiet-start-utc",default="")
    p.add_argument("--reviewed-quiet-end-utc",default="")
    p.add_argument("--reviewed-startup-receipt-sha256",default="")
    p.add_argument("--ca-file",default="")
    p.add_argument("--ca-sha256",default="")
    p.add_argument("--evidence-root",default="")
    args=p.parse_args(argv)
    if args.stage is None:
        print("Offline mode: no connection; catalog inventory only.")
        return 0
    rootfd=folderfd=None
    # This staged CLI owns SIGINT/SIGTERM until process exit. A caller
    # embedding main() must not treat its receipt as CLI process evidence.
    # Tests invoking main directly restore dispositions after assertions.
    terminal=False
    password=None
    STOP_REQUESTED=False
    def interrupted(_sig,_frame):
        global STOP_REQUESTED
        STOP_REQUESTED=True
        if terminal:
            # Resources were already independently finalized. Override a
            # pending successful exit even after main returns, without
            # printing receipt or private data inside a signal handler.
            raise SystemExit(1)
    ok=False; primary=None; final_cleanup=[]; receipt=[]
    try:
        require(args.project_id==PROJECT and args.separate_readonly_approval
                and args.confirmed_trusted_runtime_and_egress and args.confirmed_quiet_window
                and args.confirmed_local_private_storage and args.confirmed_structural_server_catalog_safety
                and args.confirmed_provider_version_mapping and args.confirmed_no_login_event_or_startup_hooks
                and args.confirmed_replication_collation_baseline,"approval_required")
        if args.stage=="definition":
            require(args.confirmed_definition_safety_and_privileged_access
                    and bool(RUN_ID.fullmatch(args.approved_structural_run))
                    and bool(HEX.fullmatch(args.approved_inventory_sha256))
                    and bool(HEX.fullmatch(args.approved_metadata_sha256))
                    and bool(HEX.fullmatch(args.approved_status_sha256)) and args.confirmed_prior_clean_exit,"approval_required")
        else:
            require(not any((args.confirmed_definition_safety_and_privileged_access,args.approved_structural_run,
                             args.approved_inventory_sha256,args.approved_metadata_sha256,args.approved_status_sha256,
                             args.confirmed_prior_clean_exit)),"approval_required")
        # Fail before connection if inherited signal masking would prevent
        # cooperative interruption. Replace ignored/custom dispositions
        # ourselves; never restore them on the staged CLI's success path.
        require(not {signal.SIGINT,signal.SIGTERM}&signal.pthread_sigmask(signal.SIG_BLOCK,[]),
                "unsafe_environment")
        for sig in (signal.SIGINT,signal.SIGTERM):
            signal.signal(sig,interrupted)
        with preconnection_deadline(15):
            check_environment(os.environ)
            check_runtime()
            ca=check_ca(args.ca_file,args.ca_sha256)
            rootfd=bounded_open(args.evidence_root)
            startup_records=read_startup_evidence(rootfd)
            startup_receipt=startup_receipt_payload(args.reviewed_commit,args.reviewed_source_sha256,
                args.reviewed_runtime_image,args.ca_sha256,args.reviewed_server_baseline_sha256,
                args.reviewed_locale_sha256,args.reviewed_preload_sha256,
                database_oid=args.reviewed_startup_database_oid,
                login_event_flag=False if args.reviewed_login_event_flag=="false" else None,
                login_evidence_sha=args.reviewed_login_event_evidence_sha256,
                quiet_evidence_sha=args.reviewed_quiet_window_evidence_sha256,
                observed_at=args.reviewed_baseline_observed_at_utc,
                quiet_start=args.reviewed_quiet_start_utc,quiet_end=args.reviewed_quiet_end_utc)
            prov=provenance(args.reviewed_commit,args.reviewed_source_sha256,args.reviewed_runtime_image,args.ca_sha256,
                            args.reviewed_server_version,args.reviewed_server_baseline_sha256,
                            reported_provider_version=args.reported_provider_version,
                            provider_mapping_reviewed=args.confirmed_provider_version_mapping,
                            startup_hooks_reviewed=args.confirmed_no_login_event_or_startup_hooks,
                            replication_collation_reviewed=args.confirmed_replication_collation_baseline,
                            locale_sha=args.reviewed_locale_sha256,preload_sha=args.reviewed_preload_sha256,
                            startup_receipt=startup_receipt,startup_receipt_sha=args.reviewed_startup_receipt_sha256,
                            startup_evidence_records=startup_records)
        require(not STOP_REQUESTED,"operator_interrupted")
        require(sys.stdin.isatty() and sys.stderr.isatty(),"credentials_unavailable")
        if args.stage=="definition":
            fd=bounded_open(rootfd,args.approved_structural_run)
            prior_failure=None; prior_cleanup=[]
            try:
                require(bounded_evidence(fd,"prior",(args.approved_structural_run,args.approved_inventory_sha256,
                    args.approved_metadata_sha256,args.approved_status_sha256,prov)) is True,"approval_required")
            except BaseException as exc:
                prior_failure=code_of(exc)
                if isinstance(exc,PhaseFailure): prior_cleanup.extend(exc.cleanup)
            finally:
                try: os.close(fd)
                except BaseException: prior_cleanup.append("cleanup_uncertain")
            raise_finalization(prior_failure,prior_cleanup)
            prov={**prov,"definition_approval":{"prior_run":args.approved_structural_run,
                "inventory_sha256":args.approved_inventory_sha256,"metadata_sha256":args.approved_metadata_sha256,
                "status_sha256":args.approved_status_sha256,"operator_confirmed_prior_exit_and_safety":True}}
        require(not STOP_REQUESTED,"operator_interrupted")
        require_profile(prov,minimum_remaining=COLLECT_RESERVE_SECONDS)
        run_id="hg-preflight128-"+uuid.uuid4().hex
        folderfd=bounded_open(rootfd,run_id,create=True)
        # Fixed generated receipt only, no operator path or metadata.
        print("Private run receipt:",run_id,flush=True)
        require(not STOP_REQUESTED,"operator_interrupted")
        require_profile(prov,minimum_remaining=COLLECT_RESERVE_SECONDS)
        with preconnection_deadline(120), warnings.catch_warnings():
            warnings.simplefilter("error",getpass.GetPassWarning)
            password=getpass.getpass("DEV database password (not logged): ")
        require(not STOP_REQUESTED,"operator_interrupted")
        require(bool(password),"credentials_unavailable")
        require_profile(prov,minimum_remaining=COLLECT_RESERVE_SECONDS)
        ok=execute_collection(password,ca,args.ca_sha256,folderfd,run_id,args.stage,prov,
            args.approved_inventory_sha256 or None,args.confirmed_definition_safety_and_privileged_access,
            receipt_sink=receipt.append)
    except BaseException as exc:
        primary=code_of(exc)
        if isinstance(exc,PhaseFailure): final_cleanup.extend(exc.cleanup)
    finally:
        password=None
        final_cleanup.extend(close_descriptors((folderfd,rootfd)))
    # The cooperative handlers stay installed through actual CLI exit. Do
    # not hand control back to an inherited ignored/custom disposition.
    # Before this transition a signal sets STOP_REQUESTED; after it a
    # signal forces nonzero exit, including the return-to-SystemExit window.
    terminal=True
    # No positive console receipt or exit until all finalization completes.
    # A persisted status from before a late interrupt is invalid without
    # the terminal receipt AND actual exit 0. Do not rewrite private evidence.
    failures={primary} if primary else set()
    if STOP_REQUESTED: failures.add("operator_interrupted")
    if failures or final_cleanup or not ok or len(receipt)!=1 or not isinstance(receipt[0],str) or not HEX.fullmatch(receipt[0]):
        print("HOLD: collection or cleanup incomplete; inspect private status locally.",
              "Categories:",",".join(sorted(failures)) or "none",
              "; cleanup categories:",",".join(sorted(set(final_cleanup))) or "none",
              file=sys.stderr,flush=True)
        return 1
    try:
        validate_startup_receipt(prov)
        print("Private status receipt SHA-256:",receipt[0],flush=True)
        require(not STOP_REQUESTED,"operator_interrupted")
        print("Metadata collected; HOLD for independent review.",flush=True)
        require(not STOP_REQUESTED,"operator_interrupted")
        validate_startup_receipt(prov)
    except BaseException as exc:
        print("HOLD:","operator_interrupted" if STOP_REQUESTED else code_of(exc),
              file=sys.stderr,flush=True)
        return 1
    return 0

if __name__=="__main__":
    raise SystemExit(main())
