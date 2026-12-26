"""Step 50d.95 catalog-only DEV collector; offline review, no live approval.

Separate from the mutation runner; no test SQL path, DSN input, or arbitrary
query input. The live entrypoint requires a future explicit approval.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import getpass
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
import tempfile
import time
import uuid
import warnings

from dataclasses import dataclass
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
FINGERPRINT = """pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
      pg_catalog.jsonb_build_array(pg_catalog.pg_get_functiondef(p.oid),
      p.proowner, p.proconfig, coalesce(p.proacl, pg_catalog.acldefault('f',p.proowner)))::text,
      'UTF8')), 'hex')"""

@dataclass(frozen=True)
class Query:
    sql: str
    fields: tuple
    minimum: int
    maximum: int
    key_count: int

def spec(sql, fields, minimum=0, maximum=2048, key_count=1):
    # The limit is part of the closed, source-defined query inventory. One
    # extra row proves overflow rather than silently truncating evidence.
    return Query(sql.strip() + f"\nLIMIT {maximum + 1}",
                 tuple(tuple(f.split(':')) for f in fields.split()),
                 minimum, maximum, key_count)

QUERIES = MappingProxyType({
    "rpc": spec(f"""
SELECT p.oid::bigint, o.rolname::text, l.lanname::text,
 pg_catalog.format_type(p.prorettype,NULL), p.prokind::text,
 p.provolatile::text, p.prosecdef, p.proretset, p.proisstrict,
 p.proparallel::text, p.pronargs::int, p.pronargdefaults::int,
 pg_catalog.pg_get_function_identity_arguments(p.oid),
 p.proconfig::text, p.proconfig = ARRAY['search_path=""']::text[],
 pg_catalog.pg_get_functiondef(p.oid),
 pg_catalog.has_function_privilege('anon',p.oid,'EXECUTE'),
 pg_catalog.has_function_privilege('authenticated',p.oid,'EXECUTE'),
 EXISTS (SELECT 1 FROM pg_catalog.aclexplode(
   coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) a
   WHERE a.grantee=0 AND a.privilege_type='EXECUTE'),
 {FINGERPRINT}
FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles o ON o.oid=p.proowner
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang
WHERE p.oid=pg_catalog.to_regprocedure('{RPC_SIGNATURE}') AND p.prokind='f'
""", "oid:i owner:s language:s return_type:s kind:s volatility:s definer:b set_return:b strict:b parallel:s nargs:i defaults:i args:s config:?s empty_search_path:?b definition:s anon_execute:b authenticated_execute:b public_execute:b fingerprint:s", 1, 1),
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
 pg_catalog.has_schema_privilege(r.oid,p.pronamespace,'USAGE')
FROM pg_catalog.pg_roles r CROSS JOIN pg_catalog.pg_proc p
WHERE p.oid=pg_catalog.to_regprocedure('{RPC_SIGNATURE}') ORDER BY r.oid
""", "oid:i name:s super:b inherit:b create_role:b create_db:b login:b replication:b bypass_rls:b rpc_execute:b schema_usage:b", 3),
    "memberships": spec("""
SELECT m.roleid::bigint,m.member::bigint,m.grantor::bigint,
 m.admin_option,m.inherit_option,m.set_option
FROM pg_catalog.pg_auth_members m ORDER BY 1,2,3
""", "role:i member:i grantor:i admin:b inherit:b set_role:b", key_count=3),
    "relations": spec(TARGETS + """
SELECT t.name,c.oid::bigint,c.relkind::text,c.relpersistence::text,
 c.relowner::bigint,c.relrowsecurity,c.relforcerowsecurity,c.relispartition,
 c.relacl::text,n.nspacl::text
FROM targets t JOIN pg_catalog.pg_class c ON c.oid=t.oid
 JOIN pg_catalog.pg_namespace n ON n.oid=t.namespace_oid ORDER BY t.name
""", "name:s oid:i kind:s persistence:s owner:i rls:b force_rls:b partition:b acl:?s schema_acl:?s", 10, 10),
    "columns": spec(TARGETS + """
SELECT t.name,a.attnum::int,a.attname::text,a.atttypid::bigint,
 pg_catalog.format_type(a.atttypid,a.atttypmod),a.attnotnull,
 a.attidentity::text,a.attgenerated::text,a.attacl::text,
 pg_catalog.pg_get_expr(d.adbin,d.adrelid)
FROM targets t JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid
 LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
WHERE a.attnum>0 AND NOT a.attisdropped ORDER BY 1,2
""", "relation:s number:i name:s type_oid:i type:s not_null:b identity:s generated:s acl:?s expression:?s", 10, 2048, 2),
    "types": spec(TARGETS + """
SELECT DISTINCT y.oid::bigint,n.nspname::text,y.typname::text,y.typtype::text,
 y.typcategory::text,y.typbasetype::bigint,y.typelem::bigint,
 y.typinput::oid::bigint,y.typoutput::oid::bigint,y.typreceive::oid::bigint,
 y.typsend::oid::bigint,y.typdefault
FROM targets t JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid
 JOIN pg_catalog.pg_type y ON y.oid=a.atttypid
 JOIN pg_catalog.pg_namespace n ON n.oid=y.typnamespace
WHERE a.attnum>0 AND NOT a.attisdropped ORDER BY 1
""", "oid:i schema:s name:s kind:s category:s base:i element:i input:i output:i receive:i send:i default:?s", 1),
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
 pg_catalog.pg_get_constraintdef(c.oid)
FROM pg_catalog.pg_constraint c
WHERE c.conrelid IN (SELECT oid FROM targets) OR c.confrelid IN (SELECT oid FROM targets)
ORDER BY 1
""", "oid:i relation:i referenced:i name:s kind:s validated:b deferrable:b deferred:b definition:s"),
    "indexes": spec(TARGETS + """
SELECT i.indexrelid::bigint,t.name,i.indisvalid,i.indisready,i.indisunique,
 pg_catalog.pg_get_indexdef(i.indexrelid)
FROM targets t JOIN pg_catalog.pg_index i ON i.indrelid=t.oid ORDER BY 1
""", "oid:i relation:s valid:b ready:b unique:b definition:s"),
    "triggers": spec(TARGETS + """
SELECT g.oid::bigint,t.name,g.tgname::text,g.tgfoid::bigint,g.tgenabled::text,
 g.tgisinternal,g.tgdeferrable,g.tginitdeferred,pg_catalog.pg_get_triggerdef(g.oid)
FROM pg_catalog.pg_trigger g JOIN targets t ON t.oid=g.tgrelid ORDER BY 1
""", "oid:i relation:s name:s function:i enabled:s internal:b deferrable:b deferred:b definition:s"),
    "rules": spec(TARGETS + """
SELECT w.oid::bigint,t.name,w.rulename::text,w.ev_enabled::text,
 pg_catalog.pg_get_ruledef(w.oid)
FROM pg_catalog.pg_rewrite w JOIN targets t ON t.oid=w.ev_class ORDER BY 1
""", "oid:i relation:s name:s enabled:s definition:s"),
    "policies": spec(TARGETS + """
SELECT p.oid::bigint,t.name,p.polname::text,p.polcmd::text,p.polpermissive,
 p.polroles::text,pg_catalog.pg_get_expr(p.polqual,p.polrelid),
 pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid)
FROM pg_catalog.pg_policy p JOIN targets t ON t.oid=p.polrelid ORDER BY 1
""", "oid:i relation:s name:s command:s permissive:b roles:s using:?s check:?s"),
    "routines": spec(ROUTINES + """
SELECT p.oid::bigint,n.nspname::text,p.proname::text,p.prokind::text,
 p.proowner::bigint,l.lanname::text,p.provolatile::text,p.prosecdef,p.proconfig::text,
 CASE WHEN p.prokind IN ('f','p','w') THEN pg_catalog.pg_get_functiondef(p.oid) END
FROM routines r JOIN pg_catalog.pg_proc p ON p.oid=r.oid
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang ORDER BY 1
""", "oid:i schema:s name:s kind:s owner:i language:s volatility:s definer:b config:?s definition:?s", 1),
    "event_triggers": spec("""
SELECT e.oid::bigint,e.evtname::text,e.evtevent::text,e.evtenabled::text,
 e.evtfoid::bigint,e.evttags::text FROM pg_catalog.pg_event_trigger e ORDER BY 1
""", "oid:i name:s event:s enabled:s function:i tags:?s"),
    "inheritance": spec(TARGETS + """
SELECT i.inhrelid::bigint,i.inhparent::bigint,i.inhseqno::int,i.inhdetachpending
FROM pg_catalog.pg_inherits i WHERE i.inhrelid IN (SELECT oid FROM targets)
 OR i.inhparent IN (SELECT oid FROM targets) ORDER BY 1,2,3
""", "child:i parent:i seq:i detach_pending:b", key_count=3),
    "dependencies": spec(ROUTINES + """, anchors AS (
 SELECT 'pg_catalog.pg_class'::regclass::oid AS classid,oid AS objid FROM targets
 UNION SELECT 'pg_catalog.pg_proc'::regclass::oid,oid FROM routines
 UNION SELECT 'pg_catalog.pg_trigger'::regclass::oid,g.oid FROM pg_catalog.pg_trigger g JOIN targets t ON t.oid=g.tgrelid
 UNION SELECT 'pg_catalog.pg_attrdef'::regclass::oid,d.oid FROM pg_catalog.pg_attrdef d JOIN targets t ON t.oid=d.adrelid
 UNION SELECT 'pg_catalog.pg_class'::regclass::oid,i.indexrelid FROM pg_catalog.pg_index i JOIN targets t ON t.oid=i.indrelid
 UNION SELECT 'pg_catalog.pg_constraint'::regclass::oid,c.oid FROM pg_catalog.pg_constraint c
    WHERE c.conrelid IN (SELECT oid FROM targets) OR c.confrelid IN (SELECT oid FROM targets)
 UNION SELECT 'pg_catalog.pg_policy'::regclass::oid,p.oid FROM pg_catalog.pg_policy p JOIN targets t ON t.oid=p.polrelid
 UNION SELECT 'pg_catalog.pg_rewrite'::regclass::oid,w.oid FROM pg_catalog.pg_rewrite w JOIN targets t ON t.oid=w.ev_class
 UNION SELECT 'pg_catalog.pg_type'::regclass::oid,a.atttypid FROM pg_catalog.pg_attribute a JOIN targets t ON t.oid=a.attrelid
    WHERE a.attnum>0 AND NOT a.attisdropped AND a.atttypid IN (
     SELECT y.oid FROM pg_catalog.pg_type y JOIN pg_catalog.pg_namespace n ON n.oid=y.typnamespace
     WHERE n.nspname<>'pg_catalog')
 UNION SELECT 'pg_catalog.pg_event_trigger'::regclass::oid,e.oid FROM pg_catalog.pg_event_trigger e
)
SELECT DISTINCT d.classid::bigint,d.objid::bigint,d.objsubid::int,
 d.refclassid::bigint,d.refobjid::bigint,d.refobjsubid::int,d.deptype::text,
 pg_catalog.pg_describe_object(d.classid,d.objid,d.objsubid),
 pg_catalog.pg_describe_object(d.refclassid,d.refobjid,d.refobjsubid)
FROM pg_catalog.pg_depend d WHERE EXISTS (SELECT 1 FROM anchors a
 WHERE (a.classid=d.classid AND a.objid=d.objid) OR
       (a.classid=d.refclassid AND a.objid=d.refobjid))
ORDER BY 1,2,3,4,5,6,7
""", "class:i object:i sub:i refclass:i refobject:i refsub:i kind:s description:?s refdescription:?s", 0, 8192, 7),
    "shared_dependencies": spec(ROUTINES + """
SELECT DISTINCT d.classid::bigint,d.objid::bigint,d.objsubid::int,
 d.refclassid::bigint,d.refobjid::bigint,d.deptype::text
FROM pg_catalog.pg_shdepend d WHERE d.dbid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())
 AND ((d.classid='pg_catalog.pg_class'::regclass AND d.objid IN (SELECT oid FROM targets))
 OR (d.classid='pg_catalog.pg_proc'::regclass AND d.objid IN (SELECT oid FROM routines)))
 ORDER BY 1,2,3,4,5,6
""", "class:i object:i sub:i refclass:i refobject:i kind:s", key_count=6),
    "extensions": spec("""
SELECT e.oid::bigint,e.extname::text,e.extversion,n.nspname::text
FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace ORDER BY 1
""", "oid:i name:s version:s schema:s"),
    "foreign_servers": spec("""
SELECT s.oid::bigint,s.srvname::text,f.fdwname::text
FROM pg_catalog.pg_foreign_server s JOIN pg_catalog.pg_foreign_data_wrapper f ON f.oid=s.srvfdw ORDER BY 1
""", "oid:i name:s wrapper:s"),
    "publications": spec("""
SELECT p.oid::bigint,p.pubname::text,p.puballtables,p.pubinsert,p.pubupdate,p.pubdelete,p.pubtruncate,p.pubviaroot
FROM pg_catalog.pg_publication p ORDER BY 1
""", "oid:i name:s all_tables:b insert:b update:b delete:b truncate:b via_root:b"),
    "publication_relations": spec(TARGETS + """
SELECT p.prpubid::bigint,t.name,p.prrelid::bigint
FROM pg_catalog.pg_publication_rel p JOIN targets t ON t.oid=p.prrelid ORDER BY 1,2
""", "publication:i relation:s oid:i", key_count=2),
    "publication_schemas": spec("""
SELECT p.pnpubid::bigint,n.nspname::text FROM pg_catalog.pg_publication_namespace p
JOIN pg_catalog.pg_namespace n ON n.oid=p.pnnspid
WHERE n.nspname IN ('auth','app_private','public') ORDER BY 1,2
""", "publication:i schema:s", key_count=2),
    "subscriptions": spec("""
SELECT s.oid::bigint,s.subname::text,s.subenabled FROM pg_catalog.pg_subscription s
JOIN pg_catalog.pg_database d ON d.oid=s.subdbid WHERE d.datname=current_database() ORDER BY 1
""", "oid:i name:s enabled:b"),
    "table_rights": spec(TARGETS + """
SELECT t.name,r.oid::bigint,pg_catalog.has_schema_privilege(r.oid,t.namespace_oid,'USAGE'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'SELECT'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'INSERT'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'UPDATE'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'DELETE'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'TRUNCATE'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'REFERENCES'),
 pg_catalog.has_table_privilege(r.oid,t.oid,'TRIGGER')
FROM targets t CROSS JOIN pg_catalog.pg_roles r ORDER BY 1,2
""", "relation:s role:i usage:b select:b insert:b update:b delete:b truncate:b references:b trigger:b", 30, 8192, 2),
    "column_rights": spec(TARGETS + """
SELECT t.name,r.oid::bigint,a.attnum::int,
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'SELECT'),
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'INSERT'),
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'UPDATE'),
 pg_catalog.has_column_privilege(r.oid,t.oid,a.attnum,'REFERENCES')
FROM targets t JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid
 CROSS JOIN pg_catalog.pg_roles r WHERE a.attnum>0 AND NOT a.attisdropped
 AND r.rolname IN ('anon','authenticated','authenticator','service_role') ORDER BY 1,2,3
""", "relation:s role:i column:i select:b insert:b update:b references:b", 20, 8192, 3),
    "sequences": spec(TARGETS + """
SELECT DISTINCT s.oid::bigint,n.nspname::text,s.relname::text,t.name,d.refobjsubid::int,
 d.deptype::text,q.seqcache
FROM pg_catalog.pg_class s JOIN pg_catalog.pg_namespace n ON n.oid=s.relnamespace
 JOIN pg_catalog.pg_sequence q ON q.seqrelid=s.oid
 JOIN pg_catalog.pg_depend d ON d.classid='pg_catalog.pg_class'::regclass
 AND d.objid=s.oid AND d.refclassid='pg_catalog.pg_class'::regclass
 JOIN targets t ON t.oid=d.refobjid WHERE s.relkind='S' ORDER BY 1,4,5,6
""", "oid:i schema:s name:s relation:s column:i dependency:s cache:i", 0, 2048, 6),
    "activity": spec("""
SELECT coalesce(a.backend_type,'unknown'),coalesce(a.state,'unknown'),count(*)
FROM pg_catalog.pg_stat_activity a WHERE a.datname=current_database()
 AND a.pid<>pg_catalog.pg_backend_pid() GROUP BY 1,2 ORDER BY 1,2
""", "backend_type:s state:s count:i", 0, 256, 2),
})


PROJECT = "msyfebqblforuvohwxpr"
HOST = f"db.{PROJECT}.supabase.co"
LOCK = Path("/opt/hg-reviewed-runtime/requirements-live.lock")
LOCK_SHA = "e1241b65be82b20333f796a1322d044a1fea70a54ae1fed0c4c68f8e491ed090"
SESSION_OPTIONS = ("-c statement_timeout=35000 -c lock_timeout=3000 "
                   "-c idle_in_transaction_session_timeout=45000 "
                   "-c TimeZone=UTC -c DateStyle=ISO,YMD -c search_path=pg_catalog "
                   "-c default_transaction_read_only=on")
SETTINGS = """SELECT current_user,session_user,current_database(),
 pg_catalog.current_setting('statement_timeout'),pg_catalog.current_setting('lock_timeout'),
 pg_catalog.current_setting('idle_in_transaction_session_timeout'),
 pg_catalog.current_setting('application_name'),pg_catalog.current_setting('TimeZone'),
 pg_catalog.current_setting('DateStyle'),pg_catalog.current_setting('search_path'),
 pg_catalog.current_setting('default_transaction_read_only'),
 pg_catalog.current_setting('transaction_read_only'),
 pg_catalog.current_setting('server_version_num')"""
IDENTITY = """SELECT pid,backend_start,application_name FROM pg_catalog.pg_stat_activity
 WHERE pid=pg_catalog.pg_backend_pid()"""
TX_STATE = """SELECT pg_catalog.current_setting('transaction_read_only'),
 pg_catalog.current_setting('transaction_isolation'), current_user, session_user"""
BEGIN = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY"
ROLLBACK = "ROLLBACK"
ABSENT = """SELECT count(*) FROM pg_catalog.pg_stat_activity
 WHERE pid<>pg_catalog.pg_backend_pid()
 AND (application_name=%s OR (pid=%s::integer AND backend_start=%s::timestamptz))"""
PHASE_SECONDS = 50
HANDSHAKE_SECONDS = 10
STOP_GRACE = 5
ABSENCE_SECONDS = 8
POLL_SECONDS = .25
MAX_PACKET = 4096
MAX_FIELD_BYTES = 128 * 1024
MAX_EVIDENCE_BYTES = 8 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
TAG = re.compile(r"hg-preflight95-[0-9a-f]{32}(?:-verify)?")
CODES = frozenset({
    "approval_required", "unsafe_environment", "runtime_mismatch", "ca_invalid",
    "connection_failed", "connection_mismatch", "state_mismatch", "settings_mismatch",
    "unsupported_server", "identity_invalid", "query_not_allowed", "query_failed",
    "result_invalid", "result_limit", "rpc_mismatch", "privilege_exposed",
    "relation_mismatch", "contract_mismatch", "cleanup_uncertain", "backend_present",
    "worker_timeout", "worker_protocol", "worker_failed", "evidence_failed",
    "operator_interrupted", "credentials_unavailable"
})

class Blocked(Exception):
    def __init__(self, code):
        self.code = code if code in CODES else "worker_failed"
        super().__init__(self.code)

def require(ok, code):
    if not ok:
        raise Blocked(code)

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
    try:
        cur = conn.execute(sql) if params is None else conn.execute(sql,params)
        rows = cur.fetchmany(2)
    except Exception:
        raise Blocked("query_failed") from None
    require_state(conn,state)
    require(isinstance(rows,(list,tuple)) and len(rows)==1
            and isinstance(rows[0],(list,tuple)), "result_invalid")
    return tuple(rows[0])

def check_connection(conn, tag):
    require((conn.info.host,conn.info.port,conn.info.dbname,conn.info.user)
            == (HOST,5432,"postgres","postgres")
            and conn.pgconn.ssl_in_use is True, "connection_mismatch")
    require_state(conn,0)
    # Server version 16 is the only catalog layout covered by this draft.
    version = conn.info.server_version
    require(type(version) is int and 160000 <= version < 170000, "unsupported_server")
    row = one(conn,SETTINGS,0)
    require(row == ("postgres","postgres","postgres","35s","3s","45s",
                    tag,"UTC","ISO, YMD","pg_catalog","on","on",str(version)),
            "settings_mismatch")
    return version

def connect(tag, password, ca, ca_sha):
    require(bool(TAG.fullmatch(tag)) and isinstance(password,str) and bool(password),
            "credentials_unavailable")
    check_environment(os.environ)
    psycopg = check_runtime()
    rootcert = check_ca(ca,ca_sha)
    # No user DSN. All connection parameters fixed except private password
    # and independently fingerprinted CA. No fallback to a libpq passfile.
    try:
        return psycopg.connect(host=HOST,port=5432,dbname="postgres",user="postgres",
            password=password,sslmode="verify-full",sslrootcert=rootcert,
            sslcertmode="disable",gssencmode="disable",connect_timeout=5,
            autocommit=True,options=SESSION_OPTIONS,application_name=tag)
    except Exception:
        raise Blocked("connection_failed") from None

def validate_identity(value,tag):
    require(isinstance(value,(list,tuple)) and len(value)==3
            and type(value[0]) is int and 0<value[0]<=2147483647
            and isinstance(value[1],str) and len(value[1])<=40 and value[2]==tag,
            "identity_invalid")
    try:
        stamp = datetime.fromisoformat(value[1])
        require(stamp.utcoffset()==timedelta(0), "identity_invalid")
    except Exception:
        raise Blocked("identity_invalid") from None
    return tuple(value)

def read_identity(conn,tag):
    row = one(conn,IDENTITY,0)
    require(len(row)==3 and row[0]==conn.info.backend_pid and isinstance(row[1],datetime),
            "identity_invalid")
    return validate_identity((row[0],row[1].isoformat(),row[2]),tag)

def start_readonly(conn):
    require_state(conn,0)
    try:
        cur=conn.execute(BEGIN)
    except Exception:
        raise Blocked("query_failed") from None
    require(cur.statusmessage=="BEGIN","state_mismatch")
    require_state(conn,2)
    require(one(conn,TX_STATE,2)==("on","repeatable read","postgres","postgres"),
            "state_mismatch")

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
    require(isinstance(rows,(list,tuple)),"result_invalid")
    require(len(rows)<=q.maximum,"result_limit")
    require(len(rows)>=q.minimum,"result_invalid")
    seen=set()
    result=[]
    for row in rows:
        require(isinstance(row,(tuple,list)) and len(row)==len(q.fields),"result_invalid")
        record={}
        for (name,kind),v in zip(q.fields,row):
            nullable=kind.startswith("?")
            typ={"s":str,"b":bool,"i":int}[kind[-1]]
            require((v is None and nullable) or type(v) is typ,"result_invalid")
            if type(v) is str:
                require(len(v.encode("utf-8"))<=MAX_FIELD_BYTES,"result_limit")
            if type(v) is int:
                require(0<=v<=9223372036854775807,"result_invalid")
            record[name]=v
        key=tuple(row[:q.key_count])
        require(None not in key and key not in seen,"result_invalid")
        seen.add(key)
        result.append(record)
    return result

def query_metadata(conn,key):
    require(type(key) is str and key in QUERIES,"query_not_allowed")
    require_state(conn,2)
    require(one(conn,TX_STATE,2)==("on","repeatable read","postgres","postgres"),
            "state_mismatch")
    q=QUERIES[key]
    try:
        rows=conn.execute(q.sql).fetchmany(q.maximum+1)
    except Exception:
        raise Blocked("query_failed") from None
    require_state(conn,2)
    return validated_rows(rows,q)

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

def review_contract(data):
    rpc=data["rpc"][0]
    require(rpc["language"]=="plpgsql" and rpc["return_type"]=="jsonb"
            and rpc["kind"]=="f" and rpc["volatility"]=="v" and rpc["definer"] is True
            and rpc["set_return"] is False and rpc["nargs"]==7
            and rpc["defaults"]==5 and rpc["strict"] is False and rpc["parallel"]=="u"
            and rpc["empty_search_path"] is True
            and bool(HEX.fullmatch(rpc["fingerprint"])),"rpc_mismatch")
    require(not any(rpc[k] for k in ("anon_execute","authenticated_execute","public_execute"))
            and not any(a["grantee"]==0 and a["privilege"]=="EXECUTE" for a in data["rpc_acl"]),
            "privilege_exposed")
    roles={r["name"]:r for r in data["roles"]}
    role_ids={r["oid"] for r in data["roles"]}
    require(len(roles)==len(data["roles"]) and {"anon","authenticated","postgres",rpc["owner"]}<=roles.keys(),
            "contract_mismatch")
    require(all(a["grantor"] in role_ids and a["grantee"] in role_ids|{0}
                and a["privilege"]=="EXECUTE" for a in data["rpc_acl"]),
            "contract_mismatch")
    require(not roles["anon"]["rpc_execute"] and not roles["authenticated"]["rpc_execute"],"privilege_exposed")
    require(all({m["role"],m["member"],m["grantor"]}<=role_ids for m in data["memberships"]),
            "contract_mismatch")
    # Effective inherited EXECUTE is already evaluated by PostgreSQL. Also
    # reject a SET ROLE chain from either unprivileged app role to an
    # executable role; owner/superuser roles remain human-review evidence.
    for name in ("anon","authenticated"):
        reached={roles[name]["oid"]}
        while True:
            expanded=reached|{m["role"] for m in data["memberships"]
                              if m["member"] in reached and m["set_role"]}
            if expanded==reached:
                break
            reached=expanded
        require(not any(r["oid"] in reached and r["rpc_execute"] for r in roles.values()),
                "privilege_exposed")
    require({r["name"] for r in data["relations"]}==set(TABLES)
            and all(r["kind"]=="r" and r["persistence"]=="p"
                    and r["owner"] in role_ids for r in data["relations"]),
            "relation_mismatch")
    fields={(c["relation"],c["name"]) for c in data["columns"]}
    require(all((t,c) in fields for t,n in REQUIRED_COLUMNS.items() for c in n.split()),
            "contract_mismatch")
    cols={(c["relation"],c["name"]):c for c in data["columns"]}
    audit_id=cols[("app_private.permission_audit_events","id")]
    require(audit_id["identity"]=="a" and audit_id["type"]=="bigint",
            "contract_mismatch")
    require(cols[("app_private.member_permission_revisions","revision")]["type"]=="bigint",
            "contract_mismatch")
    require(any(x["relation"]=="app_private.permission_audit_events"
                and x["column"]==audit_id["number"] and x["dependency"]=="i"
                for x in data["sequences"]),"contract_mismatch")
    enums={(e["type"],e["label"]) for e in data["enums"]}
    require({("factor_type","totp"),("factor_status","verified"),("factor_status","unverified")}<=enums,
            "contract_mismatch")
    require({(r["relation"],r["role"]) for r in data["table_rights"]}
            =={(t,r) for t in TABLES for r in role_ids},"contract_mismatch")
    app_ids={r["oid"] for r in roles.values() if r["name"] in ("anon","authenticated","authenticator","service_role")}
    require({(r["relation"],r["role"],r["column"]) for r in data["column_rights"]}
            =={(c["relation"],r,c["number"]) for c in data["columns"] for r in app_ids},
            "contract_mismatch")
    type_ids={r["oid"] for r in data["types"]}
    require(all(c["type_oid"] in type_ids for c in data["columns"]),"contract_mismatch")
    routine_ids={r["oid"] for r in data["routines"]}
    require(rpc["oid"] in routine_ids and {("auth","uid"),("auth","jwt")}<=
            {(r["schema"],r["name"]) for r in data["routines"]}
            and all(x["function"] in routine_ids for x in data["triggers"]+data["event_triggers"]),
            "contract_mismatch")
    rpc_record=next(r for r in data["routines"] if r["oid"]==rpc["oid"])
    require(rpc_record["definition"]==rpc["definition"]
            and rpc_record["owner"]==roles[rpc["owner"]]["oid"],"rpc_mismatch")
    # Human review REQUIRED even if these minimum structural gates pass;
    # owner, reachable privileges, definitions, external effects, dependencies
    # and seed/data integrity have NOT been independently approved.

def collect_catalogs(conn):
    data={}
    total=0
    for key in QUERIES:
        data[key]=query_metadata(conn,key)
        total+=len(json.dumps(data[key],ensure_ascii=False,allow_nan=False).encode())
        require(total<=MAX_EVIDENCE_BYTES-16384,"result_limit")
        # Early explicit denial check; don't collect more data after exposure.
        if key=="rpc":
            rpc=data[key][0]
            require(not any(rpc[k] for k in ("anon_execute","authenticated_execute","public_execute")),
                    "privilege_exposed")
    review_contract(data)
    return data

def verify_absence(conn,tag,identity,*,clock=time.monotonic,sleep=time.sleep):
    # Each observation runs in a new READ ONLY transaction, not a cached
    # pg_stat_activity snapshot. Tag-only observation is never identity proof.
    pid,stamp,_=validate_identity(identity,tag) if identity is not None else (None,None,tag)
    deadline=clock()+ABSENCE_SECONDS
    while clock()<deadline:
        try:
            start_readonly(conn)
            row=one(conn,ABSENT,2,(tag,pid,stamp))
            require(len(row)==1 and type(row[0]) is int and row[0]>=0,"result_invalid")
        finally:
            rollback(conn)
        if row[0]==0 and clock()<=deadline:
            return
        if clock()>=deadline:
            break
        sleep(min(POLL_SECONDS,max(0,deadline-clock())))
    raise Blocked("backend_present")

def evidence_dir(root):
    try:
        p=Path(root)
        require(p.is_absolute() and p.resolve(strict=True)==p,"evidence_failed")
        st=p.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid()
                and stat.S_IMODE(st.st_mode)==0o700,"evidence_failed")
        return Path(tempfile.mkdtemp(prefix="hg-preflight95-",dir=p))
    except Exception:
        raise Blocked("evidence_failed") from None

def private_write(path,payload):
    try:
        raw=json.dumps(payload,ensure_ascii=False,allow_nan=False,sort_keys=True,separators=(",",":")).encode()
        require(len(raw)<=MAX_EVIDENCE_BYTES,"result_limit")
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        return hashlib.sha256(raw).hexdigest()
    except Blocked:
        raise
    except Exception:
        raise Blocked("evidence_failed") from None

def read_private_digest(path):
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()
                    and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1
                    and 0<st.st_size<=MAX_EVIDENCE_BYTES,"evidence_failed")
            raw=f.read(MAX_EVIDENCE_BYTES+1)
        require(len(raw)==st.st_size,"evidence_failed")
        return hashlib.sha256(raw).hexdigest()
    except Exception:
        raise Blocked("evidence_failed") from None

def remaining(deadline):
    t=deadline-time.monotonic()
    require(t>0,"worker_timeout")
    return t

def send(channel,msg,deadline):
    payload=json.dumps(msg,allow_nan=False,separators=(",",":")).encode()
    require(0<len(payload)<=MAX_PACKET,"worker_protocol")
    channel.settimeout(remaining(deadline))
    require(channel.send(payload)==len(payload),"worker_protocol")

def receive(channel,deadline):
    channel.settimeout(remaining(deadline))
    raw=channel.recv(MAX_PACKET+1)
    require(0<len(raw)<=MAX_PACKET,"worker_protocol")
    try:
        msg=json.loads(raw)
    except Exception:
        raise Blocked("worker_protocol") from None
    require(type(msg) is dict and type(msg.get("kind")) is str,"worker_protocol")
    return msg

def session_work(phase,tag,password,ca,ca_sha,folder,identity,notify,*,connector=connect):
    # Dependency injection exists solely for in-memory unit tests.
    conn=None
    began=False
    version=None
    data=None
    try:
        active_tag=tag if phase=="collect" else tag+"-verify"
        conn=connector(active_tag,password,ca,ca_sha)
        version=check_connection(conn,active_tag)
        backend=read_identity(conn,active_tag)
        notify(backend)
        if phase=="collect":
            began=True
            start_readonly(conn)
            data=collect_catalogs(conn)
        else:
            verify_absence(conn,tag,identity)
    finally:
        if conn is not None:
            try:
                if began:
                    rollback(conn)
            finally:
                close_checked(conn)
    if phase=="collect":
        # No raw row data or credential params. Private metadata definitions
        # may themselves contain sensitive literals; never print/share them.
        payload={"status":"COLLECTED_NOT_APPROVED","project":PROJECT,"server_version":version,
                 "time_utc":datetime.now(timezone.utc).isoformat(),"catalogs":data}
        return private_write(Path(folder)/"metadata.private.json",payload)
    return "backend_absent"

def worker(ch,phase,tag,password,ca,ca_sha,folder,identity):
    try:
        require(receive(ch,time.monotonic()+HANDSHAKE_SECONDS)=={"kind":"start"},"worker_protocol")
        def notify(backend):
            deadline=time.monotonic()+HANDSHAKE_SECONDS
            send(ch,{"kind":"identity","value":backend},deadline)
            require(receive(ch,deadline)=={"kind":"continue"},"worker_protocol")
        result=session_work(phase,tag,password,ca,ca_sha,folder,identity,notify)
        send(ch,{"kind":"result","value":result},time.monotonic()+HANDSHAKE_SECONDS)
    except BaseException as exc:
        code=exc.code if isinstance(exc,Blocked) else "worker_failed"
        try:
            send(ch,{"kind":"failure","code":code},time.monotonic()+1)
        except BaseException:
            pass
    finally:
        ch.close()

def stop_worker(proc):
    if proc.is_alive():
        try:
            os.kill(proc.pid,signal.SIGINT)
        except ProcessLookupError:
            pass
        proc.join(STOP_GRACE)
    if proc.is_alive():
        proc.terminate()
        proc.join(STOP_GRACE)
    if proc.is_alive():
        proc.kill()
        proc.join(STOP_GRACE)
    require(not proc.is_alive(),"cleanup_uncertain")

def supervise(phase,tag,password,ca,ca_sha,folder,identities,*,entry=worker):
    require(phase in ("collect","verify") and bool(TAG.fullmatch(tag))
            and not tag.endswith("-verify"),"worker_protocol")
    ctx=multiprocessing.get_context("spawn")
    parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    proc=ctx.Process(target=entry,args=(child,phase,tag,password,ca,ca_sha,folder,identities.get("collect")))
    deadline=time.monotonic()+PHASE_SECONDS
    launched=False
    try:
        proc.start()
        launched=True
        child.close()
        send(parent,{"kind":"start"},deadline)
        msg=receive(parent,min(deadline,time.monotonic()+HANDSHAKE_SECONDS))
        if msg.get("kind")=="failure" and set(msg)=={"kind","code"}:
            raise Blocked(msg["code"] if type(msg["code"]) is str else "worker_protocol")
        require(set(msg)=={"kind","value"} and msg["kind"]=="identity","worker_protocol")
        identities[phase]=validate_identity(msg["value"],tag if phase=="collect" else tag+"-verify")
        send(parent,{"kind":"continue"},deadline)
        msg=receive(parent,deadline)
        if msg.get("kind")=="failure" and set(msg)=={"kind","code"}:
            raise Blocked(msg["code"] if type(msg["code"]) is str else "worker_protocol")
        require(set(msg)=={"kind","value"} and msg["kind"]=="result"
                and type(msg["value"]) is str,"worker_protocol")
        val=msg["value"]
        require(bool(HEX.fullmatch(val)) if phase=="collect" else val=="backend_absent","worker_protocol")
        proc.join(min(STOP_GRACE,remaining(deadline)))
        require(not proc.is_alive() and proc.exitcode==0,"cleanup_uncertain")
        return val
    except TimeoutError:
        raise Blocked("worker_timeout") from None
    except (OSError,ValueError):
        raise Blocked("worker_protocol") from None
    finally:
        # Close IPC before interruption/reaping, including interrupted start.
        mask=signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGINT,signal.SIGTERM})
        try:
            parent.close()
            child.close()
            if launched or proc.pid is not None:
                try:
                    stop_worker(proc)
                finally:
                    if not proc.is_alive():
                        proc.close()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK,mask)

def execute_collection(password,ca,ca_sha,folder,*,supervisor=supervise):
    tag="hg-preflight95-"+uuid.uuid4().hex
    identities={}
    digest=None
    errors=[]
    try:
        digest=supervisor("collect",tag,password,ca,ca_sha,folder,identities)
    except BaseException as exc:
        errors.append(exc.code if isinstance(exc,Blocked) else "operator_interrupted")
    independent=False
    try:
        # Always attempt a distinct connection even on failed/early collection.
        independent=supervisor("verify",tag,password,ca,ca_sha,folder,identities)=="backend_absent"
        require(independent,"cleanup_uncertain")
    except BaseException as exc:
        errors.append(exc.code if isinstance(exc,Blocked) else "cleanup_uncertain")
    try:
        require(digest is not None and "collect" in identities and "verify" in identities
                and independent and read_private_digest(Path(folder)/"metadata.private.json")==digest,
                "evidence_failed")
        require(identities["collect"][:2]!=identities["verify"][:2],"identity_invalid")
    except Blocked as exc:
        errors.append(exc.code)
    summary={"status":"HOLD" if errors else "COLLECTED_PENDING_REVIEW",
             "project":PROJECT,"time_utc":datetime.now(timezone.utc).isoformat(),
             "collection_tag":tag,"backend_identities":identities,
             "independent_absence_observed":independent,
             "exact_collector_identity_retained":"collect" in identities,
             "metadata_sha256":digest,"failure_categories":sorted(set(errors)),
             "live_authorization_test_approved":False,
             "requires_human_review":True}
    private_write(Path(folder)/"status.json",summary)
    return not errors

def main(argv=None):
    class SafeParser(argparse.ArgumentParser):
        def error(self,_message):
            self.exit(2,"HOLD: invalid arguments\n")
    p=SafeParser(description="Separate catalog-only DEV preflight; no mutation path.")
    p.add_argument("--collect-dev-metadata",action="store_true")
    p.add_argument("--project-id",default="")
    p.add_argument("--separate-readonly-approval",action="store_true")
    p.add_argument("--confirmed-trusted-runtime-and-egress",action="store_true")
    p.add_argument("--confirmed-quiet-window",action="store_true")
    p.add_argument("--ca-file",default="")
    p.add_argument("--ca-sha256",default="")
    p.add_argument("--evidence-root",default="")
    args=p.parse_args(argv)
    if not args.collect_dev_metadata:
        print("Offline mode: no connection; catalog query inventory only.")
        return 0
    try:
        require(args.project_id==PROJECT and args.separate_readonly_approval
                and args.confirmed_trusted_runtime_and_egress and args.confirmed_quiet_window,
                "approval_required")
        check_environment(os.environ)
        check_runtime()
        ca=check_ca(args.ca_file,args.ca_sha256)
        require(sys.stdin.isatty() and sys.stderr.isatty(),"credentials_unavailable")
        folder=evidence_dir(args.evidence_root)
        with warnings.catch_warnings():
            warnings.simplefilter("error",getpass.GetPassWarning)
            password=getpass.getpass("DEV database password (not logged): ")
        require(bool(password),"credentials_unavailable")
        def interrupted(_sig,_frame):
            raise KeyboardInterrupt
        old=signal.signal(signal.SIGTERM,interrupted)
        try:
            ok=execute_collection(password,ca,args.ca_sha256,folder)
        finally:
            password=None
            signal.signal(signal.SIGTERM,old)
        # Never echo path supplied by operator, fingerprint, definitions,
        # connection settings, driver diagnostics or arbitrary exception text.
        print("Metadata collected; HOLD for independent review." if ok else
              "HOLD: metadata or cleanup incomplete; inspect private status locally.")
        return 0 if ok else 1
    except BaseException as exc:
        code=exc.code if isinstance(exc,Blocked) else "operator_interrupted"
        print("HOLD:",code,file=sys.stderr)
        return 1

if __name__=="__main__":
    raise SystemExit(main())
