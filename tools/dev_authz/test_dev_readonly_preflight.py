"""Offline only: in-memory connections and harmless private IPC workers.

No psycopg installation/import, Docker, database, or authorization SQL.
"""
import contextlib
import copy
from datetime import datetime, timezone
import io
import json
import multiprocessing
import os
from pathlib import Path
import re
import signal
import tempfile
import time
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch, Mock

import dev_readonly_preflight as p

TAG="hg-preflight95-"+"a"*32
STAMP="2026-12-26T17:00:00+00:00"
FP="b"*64
SECRET="synthetic-not-a-real-credential"

def record(key,**kw):
    return {name:kw.get(name,{"s":"x","i":1,"b":False}[kind[-1]])
            for name,kind in p.QUERIES[key].fields}

def fixture():
    d={k:[] for k in p.QUERIES}
    d["rpc"]=[record("rpc",oid=12,owner="postgres",language="plpgsql",return_type="jsonb",
        kind="f",volatility="v",definer=True,set_return=False,nargs=7,defaults=5,parallel="u",empty_search_path=True,
        definition="dummy reviewed definition",fingerprint=FP)]
    d["rpc_acl"]=[record("rpc_acl",grantor=1,grantee=1,privilege="EXECUTE",grantable=True)]
    d["roles"]=[record("roles",oid=i,name=name,rpc_execute=(i==1)) for i,name in
                enumerate(("postgres","anon","authenticated","service_role","authenticator"),1)]
    d["relations"]=[record("relations",name=t,oid=i,kind="r",persistence="p") for i,t in enumerate(p.TABLES,100)]
    d["columns"]=[record("columns",relation=t,number=i,name=c,type_oid=20)
                  for t,s in p.REQUIRED_COLUMNS.items() for i,c in enumerate(s.split(),1)]
    for c in d["columns"]:
        if c["relation"]=="app_private.permission_audit_events" and c["name"]=="id":
            c.update(identity="a",type="bigint")
            d["sequences"]=[record("sequences",relation=c["relation"],column=c["number"],dependency="i")]
        if c["relation"]=="app_private.member_permission_revisions" and c["name"]=="revision":
            c["type"]="bigint"
    d["types"]=[record("types",oid=20)]
    d["enums"]=[record("enums",type=t,order=str(i),label=v) for i,(t,v) in enumerate(
        (("factor_type","totp"),("factor_status","verified"),("factor_status","unverified")))]
    d["table_rights"]=[record("table_rights",relation=t,role=r["oid"]) for t in p.TABLES for r in d["roles"]]
    d["column_rights"]=[record("column_rights",relation=c["relation"],role=r["oid"],column=c["number"])
                         for c in d["columns"] for r in d["roles"] if r["oid"]!=1]
    d["routines"]=[record("routines",oid=12,schema="public",name="hg_admin_change_authorization",
                          owner=1,definition=d["rpc"][0]["definition"]),
                   record("routines",oid=13,schema="auth",name="uid"),
                   record("routines",oid=14,schema="auth",name="jwt")]
    return d

class Cursor:
    def __init__(self,rows=(),status="SELECT"):
        self.rows=rows
        self.statusmessage=status
    def fetchmany(self,n):
        return list(self.rows[:n])

class Fake:
    def __init__(self,tag=TAG,data=None,pid=117):
        self.autocommit=True
        self.closed=False
        self.info=NS(host=p.HOST,port=5432,dbname="postgres",user="postgres",
                     transaction_status=0,server_version=160016,backend_pid=pid)
        self.pgconn=NS(ssl_in_use=True)
        self.tag=tag
        self.data=fixture() if data is None else data
        self.calls=[]
        self.readonly="on"
        self.tx_readonly="on"
        self.tx_isolation="repeatable read"
        self.fail_sql=None
        self.rollback_ack=True
        self.rollback_idle=True
        self.close_ok=True
        self.absence=[0]
    def execute(self,sql,params=None):
        self.calls.append((sql,params))
        if sql==self.fail_sql:
            self.info.transaction_status=3
            raise RuntimeError(SECRET)
        if sql==p.SETTINGS:
            return Cursor([("postgres","postgres","postgres","35s","3s","45s",self.tag,
                            "UTC","ISO, YMD","pg_catalog",self.readonly,self.readonly,
                            str(self.info.server_version))])
        if sql==p.IDENTITY:
            return Cursor([(self.info.backend_pid,datetime.fromisoformat(STAMP),self.tag)])
        if sql==p.BEGIN:
            self.info.transaction_status=2
            return Cursor(status="BEGIN")
        if sql==p.TX_STATE:
            return Cursor([(self.tx_readonly,self.tx_isolation,"postgres","postgres")])
        if sql==p.ROLLBACK:
            if self.rollback_idle:
                self.info.transaction_status=0
            return Cursor(status="ROLLBACK" if self.rollback_ack else "UNKNOWN")
        if sql==p.ABSENT:
            v=self.absence.pop(0) if len(self.absence)>1 else self.absence[0]
            return Cursor([(v,)])
        matches=[k for k,q in p.QUERIES.items() if q.sql==sql]
        if len(matches)!=1:
            raise AssertionError("Non-allowlisted query")
        k=matches[0]
        return Cursor([tuple(row[n] for n,_ in p.QUERIES[k].fields) for row in self.data[k]])
    def close(self):
        if self.close_ok:
            self.closed=True

class Tests(unittest.TestCase):
    def code(self,code,fn,*args,**kw):
        with self.assertRaises(p.Blocked) as cm:
            fn(*args,**kw)
        self.assertEqual(cm.exception.code,code)
        self.assertNotIn(SECRET,str(cm.exception))
    def test_offline_default_never_connects(self):
        with patch.object(p,"check_runtime",side_effect=AssertionError),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(p.main([]),0)
    def test_all_approval_flags_required_before_runtime_or_secret(self):
        args=["--collect-dev-metadata","--project-id",p.PROJECT,"--separate-readonly-approval",
              "--confirmed-trusted-runtime-and-egress","--confirmed-quiet-window"]
        for remove in (2,3,4,5):
            a=args.copy()
            if remove==2: a[2]="incorrect-project"
            else: a.pop(remove)
            with self.subTest(remove=remove),patch.object(p,"check_runtime",side_effect=AssertionError),contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(p.main(a),1)
    def test_unknown_argument_not_echoed(self):
        out=io.StringIO()
        with contextlib.redirect_stderr(out),self.assertRaises(SystemExit):
            p.main(["--password",SECRET])
        self.assertNotIn(SECRET,out.getvalue())
    def test_environment_override_rejected(self):
        for k in ("PGHOST","PGSERVICE","PGPASSWORD","PGSSLROOTCERT","PGOPTIONS","HG_DEV_ROLLBACK_DSN",
                  "HG_DEV_PREFLIGHT_DSN","LD_PRELOAD","PYTHONPATH","OPENSSL_CONF"):
            with self.subTest(k=k): self.code("unsafe_environment",p.check_environment,{k:""})
        p.check_environment({"PATH":"/bin","HOME":"/nonexistent"})
    def test_unreviewed_runtime_rejected_without_driver(self):
        with patch.object(p.os,"geteuid",return_value=0):
            self.code("runtime_mismatch",p.check_runtime)
    def test_ca_bad_hash_and_relative_rejected(self):
        self.code("ca_invalid",p.check_ca,"relative.crt",FP)
        self.code("ca_invalid",p.check_ca,"/nonexistent","invalid")
    def test_fixed_connect_parameters(self):
        driver=NS(connect=Mock(return_value="fake connection"))
        with patch.object(p,"check_environment"),patch.object(p,"check_runtime",return_value=driver),patch.object(p,"check_ca",return_value="/safe/ca.crt"):
            self.assertEqual(p.connect(TAG,SECRET,"/safe/ca.crt",FP),"fake connection")
        args,kw=driver.connect.call_args
        self.assertFalse(args)
        self.assertEqual((kw["host"],kw["port"],kw["dbname"],kw["user"]),(p.HOST,5432,"postgres","postgres"))
        self.assertEqual((kw["sslmode"],kw["gssencmode"],kw["sslcertmode"]),("verify-full","disable","disable"))
        self.assertEqual((kw["connect_timeout"],kw["autocommit"],kw["password"]),(5,True,SECRET))
        self.assertIn("default_transaction_read_only=on",kw["options"])
        self.assertNotIn("hostaddr",kw)
    def test_connection_error_sanitized(self):
        driver=NS(connect=Mock(side_effect=RuntimeError(SECRET)))
        with patch.object(p,"check_environment"),patch.object(p,"check_runtime",return_value=driver),patch.object(p,"check_ca",return_value="/safe/ca.crt"):
            self.code("connection_failed",p.connect,TAG,SECRET,"/safe/ca.crt",FP)
    def test_tag_invalid_before_connect(self):
        self.code("credentials_unavailable",p.connect,"unexpected",SECRET,"/safe",FP)
    def test_target_or_tls_mismatch_before_any_query(self):
        for attr,value in (("host","wrong"),("port",6543),("dbname","wrong"),("user","anon")):
            c=Fake(); setattr(c.info,attr,value)
            self.code("connection_mismatch",p.check_connection,c,TAG)
            self.assertEqual(c.calls,[])
        c=Fake(); c.pgconn.ssl_in_use=False
        self.code("connection_mismatch",p.check_connection,c,TAG); self.assertEqual(c.calls,[])
    def test_wrong_target_session_closes_without_SQL(self):
        c=Fake(); c.info.host="wrong"
        self.code("connection_mismatch",p.session_work,"collect",TAG,SECRET,"/ca",FP,"/unused",None,lambda _:None,
                  connector=lambda *a:c)
        self.assertEqual(c.calls,[]); self.assertTrue(c.closed)
    def test_unsupported_pg_version(self):
        for v in (150000,170000):
            c=Fake(); c.info.server_version=v
            self.code("unsupported_server",p.check_connection,c,TAG)
            self.assertFalse(c.calls)
    def test_settings_readonly_rejected(self):
        c=Fake(); c.readonly="off"
        self.code("settings_mismatch",p.check_connection,c,TAG)
    def test_bad_initial_transaction_state(self):
        c=Fake(); c.info.transaction_status=2
        self.code("state_mismatch",p.check_connection,c,TAG)
    def test_identity_crosscheck_and_timestamp(self):
        c=Fake()
        self.assertEqual(p.read_identity(c,TAG),(117,STAMP,TAG))
        for val in ((0,STAMP,TAG),(117,"2026-01-01",TAG),(117,STAMP,"other"),(True,STAMP,TAG)):
            self.code("identity_invalid",p.validate_identity,val,TAG)
    def test_begin_actual_mode_verified(self):
        for k,v in (("tx_readonly","off"),("tx_isolation","read committed")):
            c=Fake(); setattr(c,k,v)
            self.code("state_mismatch",p.start_readonly,c)
            p.rollback(c)
            self.assertEqual(c.info.transaction_status,0)
    def test_query_registry_fixed_and_catalog_only(self):
        self.assertEqual(len(p.QUERIES),28)
        for k,q in p.QUERIES.items():
            with self.subTest(k=k):
                self.assertRegex(q.sql,r"^(SELECT|WITH) ")
                self.assertTrue(q.sql.endswith(f"LIMIT {q.maximum+1}"))
                self.assertNotIn(";",q.sql)
                self.assertNotRegex(q.sql,r"(?i)\b(?:FROM|JOIN)\s+(?:auth|app_private|public)\.")
                self.assertNotRegex(q.sql,r"(?i)\b(?:nextval|setval|pg_terminate_backend|pg_cancel_backend|pg_advisory_lock)\s*\(")
                self.assertNotRegex(q.sql,r"(?i)\b(?:subconninfo|rolpassword|srvoptions|umoptions|query)\b")
        with self.assertRaises(TypeError): p.QUERIES["arbitrary"]=None
    def test_query_unknown_and_bad_state(self):
        c=Fake()
        self.code("query_not_allowed",p.query_metadata,c,"SELECT 1")
        self.code("state_mismatch",p.query_metadata,c,"rpc")
        self.assertFalse(c.calls)
    def test_control_query_injection_rejected(self):
        c=Fake()
        self.code("query_not_allowed",p.one,c,"SELECT 1",0)
        self.code("query_not_allowed",p.one,c,p.IDENTITY,0,("injected",))
        self.assertFalse(c.calls)
    def test_query_shape_null_type_count_and_duplicates(self):
        q=p.QUERIES["memberships"]
        for rows,code in (([(1,2,3,True,False)],"result_invalid"),
                          ([(1,2,3,1,False,True)],"result_invalid"),
                          ([(None,2,3,True,False,True)],"result_invalid"),
                          ([(1,2,3,True,False,True)]*2,"result_invalid"),
                          ([(1,2,3,True,False,True)]*(q.maximum+1),"result_limit")):
            self.code(code,p.validated_rows,rows,q)
        self.code("result_invalid",p.validated_rows,[],p.QUERIES["rpc"])
    def test_field_size_rejected(self):
        q=p.QUERIES["extensions"]
        self.code("result_limit",p.validated_rows,[(1,"a"*(p.MAX_FIELD_BYTES+1),"v","s")],q)
    def test_complete_fixture(self):
        d=fixture()
        p.review_contract(d)
        c=Fake(data=d); p.start_readonly(c)
        self.assertEqual(p.collect_catalogs(c),d)
        p.rollback(c)
        self.assertEqual(c.info.transaction_status,0)
    def test_rpc_security_and_fingerprint_fail_closed(self):
        for key,value in (("definer",False),("return_type","text"),("fingerprint","wrong"),("empty_search_path",False),("defaults",4),("strict",True),("parallel","s")):
            d=fixture(); d["rpc"][0][key]=value
            self.code("rpc_mismatch",p.review_contract,d)
    def test_early_privilege_exposure_stops_collection(self):
        for k in ("anon_execute","authenticated_execute","public_execute"):
            d=fixture(); d["rpc"][0][k]=True
            c=Fake(data=d); p.start_readonly(c)
            self.code("privilege_exposed",p.collect_catalogs,c)
            self.assertNotIn(p.QUERIES["roles"].sql,[q for q,_ in c.calls])
    def test_public_acl_and_role_effective_and_set_role(self):
        d=fixture(); d["rpc_acl"].append(record("rpc_acl",grantor=1,grantee=0,privilege="EXECUTE"))
        self.code("privilege_exposed",p.review_contract,d)
        d=fixture(); d["roles"][1]["rpc_execute"]=True
        self.code("privilege_exposed",p.review_contract,d)
        d=fixture(); d["memberships"]=[record("memberships",role=1,member=2,grantor=1,set_role=True)]
        self.code("privilege_exposed",p.review_contract,d)
    def test_missing_relation_and_unsupported_kind(self):
        d=fixture(); d["relations"].pop()
        self.code("relation_mismatch",p.review_contract,d)
        d=fixture(); d["relations"][0]["kind"]="f"
        self.code("relation_mismatch",p.review_contract,d)
    def test_missing_column_and_enum(self):
        d=fixture(); d["columns"].pop()
        self.code("contract_mismatch",p.review_contract,d)
        d=fixture(); d["enums"].pop()
        self.code("contract_mismatch",p.review_contract,d)
    def test_missing_rights_and_dependency_evidence(self):
        for k in ("table_rights","column_rights","types","routines"):
            d=fixture(); d[k].pop()
            if k=="routines":
                self.code("contract_mismatch",p.review_contract,d)
            else: self.code("contract_mismatch",p.review_contract,d)
    def test_identity_sequence_and_revision_contract(self):
        d=fixture(); d["sequences"]=[]
        self.code("contract_mismatch",p.review_contract,d)
        d=fixture()
        next(c for c in d["columns"] if c["relation"]=="app_private.permission_audit_events" and c["name"]=="id")["identity"]=""
        self.code("contract_mismatch",p.review_contract,d)
    def test_rpc_definition_consistency(self):
        d=fixture(); d["routines"][0]["definition"]="unexpected"
        self.code("rpc_mismatch",p.review_contract,d)
    def test_fresh_rollback_on_query_error(self):
        c=Fake(); c.fail_sql=p.QUERIES["rpc"].sql
        self.code("query_failed",p.session_work,"collect",TAG,SECRET,"/ca",FP,"/unused",None,lambda _:None,connector=lambda *a:c)
        self.assertEqual(c.calls[-1][0],p.ROLLBACK); self.assertTrue(c.closed)
        self.assertEqual(c.info.transaction_status,0)
    def test_rollback_ack_and_idle_missing(self):
        for attr in ("rollback_ack","rollback_idle"):
            c=Fake(); setattr(c,attr,False)
            self.code("cleanup_uncertain",p.session_work,"collect",TAG,SECRET,"/ca",FP,"/unused",None,lambda _:None,connector=lambda *a:c)
            self.assertTrue(c.closed)
    def test_connection_close_uncertain(self):
        c=Fake(); c.close_ok=False
        self.code("cleanup_uncertain",p.session_work,"collect",TAG,SECRET,"/ca",FP,"/unused",None,lambda _:None,connector=lambda *a:c)
    def test_success_private_evidence_only_after_ack_and_close(self):
        c=Fake()
        with tempfile.TemporaryDirectory() as folder:
            digest=p.session_work("collect",TAG,SECRET,"/ca",FP,folder,None,lambda _:None,connector=lambda *a:c)
            f=Path(folder)/"metadata.private.json"
            self.assertEqual(p.read_private_digest(f),digest)
            self.assertEqual(f.stat().st_mode & 0o777,0o600)
            content=f.read_text()
            self.assertNotIn(SECRET,content)
            self.assertEqual(json.loads(content)["status"],"COLLECTED_NOT_APPROVED")
            self.assertTrue(c.closed)
    def test_private_artifact_no_overwrite_or_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            f=Path(folder)/"out"
            p.private_write(f,{"a":1})
            self.code("evidence_failed",p.private_write,f,{"a":2})
            g=Path(folder)/"symlink"; g.symlink_to(f)
            self.code("evidence_failed",p.read_private_digest,g)
    def test_evidence_root_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            x=Path(folder)
            os.chmod(x,0o755)
            self.code("evidence_failed",p.evidence_dir,folder)
            os.chmod(x,0o700)
            self.assertEqual(p.evidence_dir(folder).stat().st_mode&0o777,0o700)
    def test_absence_poll_fresh_transactions(self):
        c=Fake(); c.absence=[1,0]
        p.verify_absence(c,TAG,(117,STAMP,TAG),sleep=lambda _:None)
        self.assertEqual(sum(q==p.BEGIN for q,_ in c.calls),2)
        self.assertEqual(sum(q==p.ROLLBACK for q,_ in c.calls),2)
        self.assertEqual([a for q,a in c.calls if q==p.ABSENT],[(TAG,117,STAMP)]*2)
    def test_absence_invalid_or_query_failure_never_retries(self):
        c=Fake(); c.absence=[False]
        self.code("result_invalid",p.verify_absence,c,TAG,(117,STAMP,TAG))
        self.assertEqual(sum(q==p.ABSENT for q,_ in c.calls),1)
        c=Fake(); c.fail_sql=p.ABSENT
        self.code("query_failed",p.verify_absence,c,TAG,(117,STAMP,TAG))
        self.assertEqual(sum(q==p.ABSENT for q,_ in c.calls),1)
    def test_absence_deadline_and_late_zero(self):
        c=Fake(); c.absence=[1]
        t=[0.]
        self.code("backend_present",p.verify_absence,c,TAG,(117,STAMP,TAG),clock=lambda:t[0],sleep=lambda x:t.__setitem__(0,t[0]+x))
        c=Fake(); ticks=iter([0.,0.,9.,9.])
        self.code("backend_present",p.verify_absence,c,TAG,(117,STAMP,TAG),clock=lambda:next(ticks))
    def test_verifier_uses_distinct_tag_and_closes(self):
        c=Fake(tag=TAG+"-verify",pid=118)
        self.assertEqual(p.session_work("verify",TAG,SECRET,"/ca",FP,"/unused",(117,STAMP,TAG),lambda _:None,connector=lambda *a:c),"backend_absent")
        self.assertTrue(c.closed)
        self.assertNotIn(p.QUERIES["rpc"].sql,[q for q,_ in c.calls])
    def test_collection_failure_still_attempts_cleanup(self):
        calls=[]
        def supervisor(phase,tag,pw,ca,sha,folder,ids):
            calls.append(phase)
            if phase=="collect": raise p.Blocked("query_failed")
            ids["verify"]=(118,STAMP,tag+"-verify")
            return "backend_absent"
        with tempfile.TemporaryDirectory() as folder:
            self.assertFalse(p.execute_collection(SECRET,"/ca",FP,folder,supervisor=supervisor))
            status=json.loads((Path(folder)/"status.json").read_text())
            self.assertEqual(status["status"],"HOLD")
            self.assertFalse(status["exact_collector_identity_retained"])
            self.assertEqual(calls,["collect","verify"])
    def test_success_never_authorizes_and_independent_failure_holds(self):
        for fail in (False,True):
            def supervisor(phase,tag,pw,ca,sha,folder,ids):
                ids[phase]=(117 if phase=="collect" else 118,STAMP,tag if phase=="collect" else tag+"-verify")
                if phase=="collect":
                    return p.private_write(Path(folder)/"metadata.private.json",{"fixture":True})
                if fail: raise p.Blocked("backend_present")
                return "backend_absent"
            with tempfile.TemporaryDirectory() as folder:
                self.assertEqual(p.execute_collection(SECRET,"/ca",FP,folder,supervisor=supervisor),not fail)
                status=json.loads((Path(folder)/"status.json").read_text())
                self.assertFalse(status["live_authorization_test_approved"])
                self.assertTrue(status["requires_human_review"])
                self.assertEqual(status["status"],"HOLD" if fail else "COLLECTED_PENDING_REVIEW")
    def test_digest_mismatch_and_identity_collision_hold(self):
        for collision in (True,False):
            def supervisor(phase,tag,pw,ca,sha,folder,ids):
                ids[phase]=(117 if collision or phase=="collect" else 118,STAMP,tag if phase=="collect" else tag+"-verify")
                if phase=="collect":
                    digest=p.private_write(Path(folder)/"metadata.private.json",{"fixture":True})
                    return digest if collision else FP
                return "backend_absent"
            with tempfile.TemporaryDirectory() as folder:
                self.assertFalse(p.execute_collection(SECRET,"/ca",FP,folder,supervisor=supervisor))

# Harmless local IPC workers. They never call the connector or SQL methods.
def stub_worker(ch,phase,tag,password,ca,sha,folder,identity):
    try:
        deadline=time.monotonic()+3
        if p.receive(ch,deadline)!={"kind":"start"}: return
        p.send(ch,{"kind":"identity","value":[117,STAMP,tag]},deadline)
        if p.receive(ch,deadline)!={"kind":"continue"}: return
        p.send(ch,{"kind":"result","value":FP},deadline)
    finally: ch.close()

def stub_bad(ch,*args):
    try:
        p.receive(ch,time.monotonic()+3)
        p.send(ch,{"kind":"identity","value":[True,STAMP,"wrong"]},time.monotonic()+3)
    finally: ch.close()

def stub_hang(ch,*args):
    signal.signal(signal.SIGINT,signal.SIG_IGN)
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
    p.receive(ch,time.monotonic()+3)
    time.sleep(30)


class WorkerTests(unittest.TestCase):
    def test_private_ipc_success_and_retains_identity(self):
        ids={}
        self.assertEqual(p.supervise("collect",TAG,SECRET,"/ca",FP,"/unused",ids,entry=stub_worker),FP)
        self.assertEqual(ids["collect"],(117,STAMP,TAG))
    def test_bad_identity_rejected(self):
        ids={}
        with self.assertRaises(p.Blocked):
            p.supervise("collect",TAG,SECRET,"/ca",FP,"/unused",ids,entry=stub_bad)
        self.assertNotIn("collect",ids)
    def test_hang_reaped(self):
        before={x.pid for x in multiprocessing.active_children()}
        with patch.object(p,"PHASE_SECONDS",1),patch.object(p,"STOP_GRACE",.15):
            with self.assertRaises(p.Blocked) as cm:
                p.supervise("collect",TAG,SECRET,"/ca",FP,"/unused",{},entry=stub_hang)
            self.assertEqual(cm.exception.code,"worker_timeout")
        self.assertEqual({x.pid for x in multiprocessing.active_children()},before)

if __name__=="__main__":
    unittest.main()
