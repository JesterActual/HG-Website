"""Offline stdlib fixtures only. Every connection is fake; local IPC workers
are harmless. No database driver, integration harness, Docker or SQL execution."""
import contextlib
import io
import json
import multiprocessing
import os
from pathlib import Path
import signal
import tempfile
import time
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace as NS
from unittest.mock import patch, Mock

import dev_readonly_preflight as p

TAG="hg-preflight97-"+"a"*32
STAMP="2026-12-26T17:00:00+00:00"
FP="b"*64
PW="synthetic-not-a-real-credential"
PROV={"reviewed_commit":"a"*40,"source_sha256":FP,"fixture":True,"reviewed_server_version":160016}

def record(key,**kw):
    return {name:kw.get(name,None if kind.startswith("?") else {"s":"x","i":0,"b":False}[kind[-1]])
            for name,kind in p.QUERIES[key].fields}

def defaults():
    nodes=[]
    for oid in p.ARG_OIDS[2:]:
        if oid==20: attrs=":constcollid 0 :constlen 8 :constbyval true"
        else: attrs=":constcollid 100 :constlen -1 :constbyval false"
        nodes.append("{CONST :consttype "+str(oid)+" :consttypmod -1 "+attrs+
                     " :constisnull true :location -1 :constvalue <>}")
    return "("+" ".join(nodes)+")"

def recount(d):
    roles={r["oid"]:r for r in d["roles"]}
    implicit=next(r["oid"] for r in roles.values() if r["name"]=="pg_database_owner")
    edges=d["memberships"]+[dict(role=implicit,member=d["database"][0]["owner"],inherit=True,set_role=True,admin=False)]
    def reached(start,flag):
        seen={start}
        while True:
            more={m["role"] for m in edges if m["member"] in seen and (flag is None or m[flag])}
            if more<=seen: return seen
            seen|=more
    d["role_paths"]=[]
    for oid,r in roles.items():
        members=reached(oid,None)
        inherited=reached(oid,"inherit")
        sets=reached(oid,"set_role")
        admin={m["role"] for m in edges if m["member"] in members and m["admin"]}-{oid}
        for target in roles:
            d["role_paths"].append(record("role_paths",role=oid,target=target,
                member=r["super"] or target in members,inherit=r["super"] or target in inherited,
                set_role=r["super"] or target in sets,admin=r["super"] or target in admin))
    d["graph_counts"]=[record("graph_counts",**{k:len(d[k]) for k,_ in p.QUERIES["graph_counts"].fields})]
    return d

def fixture():
    d={k:[] for k in p.STRUCTURAL_QUERIES}
    args=" ".join(map(str,p.ARG_OIDS))
    config=r'{"search_path=\"\""}'
    ns={"pg_catalog":11,"public":2200,"auth":16001,"app_private":16002}
    d["rpc"]=[record("rpc",oid=12,owner="postgres",owner_oid=1,language="plpgsql",return_oid=3802,
        kind="f",volatility="v",definer=True,set_return=False,nargs=7,defaults=5,parallel="u",
        empty_search_path=True,args=args,raw_defaults=defaults(),namespace_oid=2200,language_oid=16390,
        config=config,cost="100",rows="0",raw_acl="{postgres=X*/postgres}",
        acl_count=1,schema_acl="{postgres=U/postgres,=U/postgres}",schema_owner=1,schema_acl_count=2)]
    d["rpc_acl"]=[record("rpc_acl",grantor=1,grantee=1,privilege="EXECUTE",grantable=True)]
    d["schema_acl"]=[record("schema_acl",grantor=1,grantee=1,privilege="USAGE"),
                     record("schema_acl",grantor=1,grantee=0,privilege="USAGE")]
    d["roles"]=[record("roles",oid=i,name=name,rpc_execute=(i==1),schema_usage=True,login=i==1,
                              rpc_grant=i==1,schema_usage_grant=i==1,schema_create_grant=i==1)
        for i,name in enumerate(("postgres","anon","authenticated","service_role","authenticator","pg_database_owner","custom","pg_read_all_data","pg_write_all_data","pg_execute_server_program","pg_read_server_files","pg_write_server_files"),1)]
    # Retain legacy synthetic fixture role IDs except the bootstrap owner.
    d["roles"][9]["oid"]=4572
    d["roles"].append(record("roles",oid=10,name="bootstrap_fixture",schema_usage=True))
    d["roles"].append(record("roles",oid=16020,name="unprivileged_fixture",schema_usage=True))
    d["namespaces"]=[record("namespaces",oid=oid,name=name,owner=10 if name=="pg_catalog" else 1)
                     for name,oid in ns.items()]
    d["languages"]=[record("languages",oid=12,name="internal"),record("languages",oid=13,name="c"),
                    record("languages",oid=14,name="sql",trusted=True),
                    record("languages",oid=16390,name="plpgsql",procedural=True,trusted=True,handler=16391)]
    d["database"]=[record("database",oid=500,owner=1)]
    d["server_version"]=[record("server_version",version=160016)]
    d["relations"]=[record("relations",name=t,oid=i,owner=1,schema_owner=1,kind="r",persistence="p",namespace_oid=ns[t.split(".")[0]])
                     for i,t in enumerate(p.TABLES,100)]
    d["relation_catalog"]=[record("relation_catalog",oid=r["oid"],schema=r["name"].split(".")[0],
                              name=r["name"].split(".")[1],kind="r",persistence="p",owner=1,namespace=r["namespace_oid"]) for r in d["relations"]]
    d["relation_catalog"].append(record("relation_catalog",oid=200,schema="app_private",name="audit_seq",kind="S",owner=1,persistence="p",namespace=ns["app_private"]))
    d["columns"]=[record("columns",relation=t,number=i,name=c,type_oid=20,typmod="-1",identity="",generated="")
                  for t,n in p.REQUIRED_COLUMNS.items() for i,c in enumerate(n.split(),1)]
    for c in d["columns"]:
        if c["relation"]=="app_private.permission_audit_events" and c["name"]=="id":
            c.update(identity="a")
            d["sequences"]=[record("sequences",oid=200,schema="app_private",name="audit_seq",relation=c["relation"],column=c["number"],dependency="i",cache=1)]
    d["sequence_catalog"]=[record("sequence_catalog",oid=200,type=20,cache=1)]
    rel_ids={r["name"]:r["oid"] for r in d["relations"]}
    d["dependency_columns"]=[record("dependency_columns",relation=rel_ids[c["relation"]],
            column=c["number"],type=c["type_oid"],identity=c["identity"]) for c in d["columns"]]
    # Realistic positive ordinary index relationship; independent scope copy.
    d["relation_catalog"].append(record("relation_catalog",oid=300,schema="auth",name="users_id_idx",
        kind="i",owner=1,persistence="p",namespace=ns["auth"]))
    d["index_catalog"]=[record("index_catalog",oid=300,relation=100,valid=True,ready=True,unique=True,
        columns="1",keys=1,attributes=1,live=True)]
    d["indexes"]=[record("indexes",oid=300,relation="auth.users",relation_oid=100,
        valid=True,ready=True,unique=True,columns="1",opclasses="3124",collations="0")]
    d["enums"]=[record("enums",type=t,order=str(i),label=v) for i,(t,v) in enumerate(
        (("factor_type","totp"),("factor_status","verified"),("factor_status","unverified")))]
    # Ordinary ACL, grant-option and PUBLIC schema rights are separate fixture facts.
    for rel in d["relations"]:
        rel["acl"]="{}"; rel["schema_acl"]="{}"
        t=rel["name"]
        if t.startswith("public."):
            rel["schema_acl"]=d["rpc"][0]["schema_acl"]
            for a in d["schema_acl"]:
                d["target_acl"].append(record("target_acl",relation=t,scope="schema",column=0,**a))
    for r in d["roles"]:
        oid=r["oid"]; reader=r["name"]=="pg_read_all_data"; writer=r["name"]=="pg_write_all_data"
        for t in p.TABLES:
            d["table_rights"].append(record("table_rights",relation=t,role=oid,
                usage=reader or writer or t.startswith("public."),select=reader,insert=writer,update=writer,delete=writer,
                usage_grant=oid==1,create_grant=oid==1,**{k+"_grant":oid==1 for k in p.TABLE_PRIVS}))
        for c in d["columns"]:
            d["column_rights"].append(record("column_rights",relation=c["relation"],role=oid,column=c["number"],
                select=reader,insert=writer,update=writer,**{k+"_grant":oid==1 for k in p.COLUMN_PRIVS}))
    d["target_acl_counts"]=[record("target_acl_counts",relation=t,scope=k,column=0,
                            count=len(d["schema_acl"]) if k=="schema" and t.startswith("public.") else 0)
                            for t in p.TABLES for k in ("table","schema")]
    d["target_acl_counts"] += [record("target_acl_counts",relation=c["relation"],scope="column",column=c["number"],count=0)
                            for c in d["columns"]]
    d["routines"]=[record("routines",oid=12,schema="public",name="hg_admin_change_authorization",
                        owner=1,kind="f",language="plpgsql",args=args,return_oid=3802,raw_defaults=defaults(),definer=True,volatility="v",
                        namespace=2200,language_oid=16390,config=config,parallel="u",nargs=7,defaults=5,cost="100",rows="0"),
                   record("routines",oid=13,schema="auth",name="uid",owner=1,kind="f",language="sql",args="",return_oid=2950,
                          namespace=ns["auth"],language_oid=14,parallel="s",volatility="s",cost="100",rows="0"),
                   record("routines",oid=14,schema="auth",name="jwt",owner=1,kind="f",language="sql",args="",return_oid=3802,
                          namespace=ns["auth"],language_oid=14,parallel="s",volatility="s",cost="100",rows="0")]
    d["routine_catalog"]=[record("routine_catalog",**r,has_binary=r["raw_binary"] is not None,
        has_sql_body=r["raw_sql_body"] is not None) for r in d["routines"]]
    d["routine_catalog"].append(record("routine_catalog",oid=16391,schema="pg_catalog",name="plpgsql_call_handler",
        namespace=11,owner=10,language="c",language_oid=13,kind="f",return_oid=2280,args="",has_binary=True,
        parallel="u",volatility="v",cost="1",rows="0"))
    for oid,(name,inp,out) in {**p.BUILTIN_TYPES,2275:("cstring","cstring_in","cstring_out")}.items():
        inoid,outoid={**p.BUILTIN_IO_OIDS,2275:(2292,2293)}[oid]
        category,length,byval,collation={**p.BUILTIN_LAYOUT,2275:("P","-2",False,0)}[oid]
        d["types"].append(record("types",oid=oid,schema="pg_catalog",name=name,kind="p" if oid==2275 else "b",input=inoid,output=outoid,
            owner=10,namespace=11,defined=True,category=category,length=length,byval=byval,collation=collation))
        for rid,rname,arg,ret in ((inoid,inp,2275,oid),(outoid,out,oid,2275)):
            d["routine_catalog"].append(record("routine_catalog",oid=rid,schema="pg_catalog",name=rname,
                owner=10,language="internal",kind="f",return_oid=ret,args=str(arg),internal_source=rname,
                namespace=11,language_oid=12,strict=True,parallel="s",volatility="i",nargs=1,cost="1",rows="0"))
    d["types"].append(record("types",oid=2279,schema="pg_catalog",name="trigger",kind="p",
        namespace=11,owner=10,defined=True,category="P",length="4",byval=True))
    d["types"].append(record("types",oid=2280,schema="pg_catalog",name="language_handler",kind="p",
        namespace=11,owner=10,defined=True,category="P",length="4",byval=True))
    d["casts"]=[record("casts",oid=125,source=20,target=25,method="i")]
    d["catalog_ids"]=[record("catalog_ids",name=n,oid=i) for n,i in sorted(p.CATALOG_OIDS.items())]
    ids={r["name"]:r["oid"] for r in d["catalog_ids"]}
    d["dependencies"]=[record("dependencies",**{"class":ids["pg_class"],"object":100,
        "refclass":ids["pg_type"],"refobject":20,"kind":"n"}),
        record("dependencies",**{"class":ids["pg_class"],"object":200,
        "refclass":ids["pg_class"],"refobject":rel_ids["app_private.permission_audit_events"],"refsub":1,"kind":"i"}),
        record("dependencies",**{"class":ids["pg_class"],"object":300,
        "refclass":ids["pg_class"],"refobject":100,"refsub":1,"kind":"a"})]
    d["preload"]=[record("preload",shared="",session="",local="")]
    return recount(d)

def add_fk(d,*,external=False):
    ref=9999 if external else 100
    rel=101
    idx=301 if external else 300
    if external:
        d["relation_catalog"].extend([
            record("relation_catalog",oid=ref,schema="public",name="extra",kind="r",persistence="p",owner=1,namespace=2200),
            record("relation_catalog",oid=idx,schema="public",name="extra_idx",kind="i",persistence="p",owner=1,namespace=2200)])
        d["dependency_columns"].append(record("dependency_columns",relation=ref,column=1,type=20,identity=""))
        d["index_catalog"].append(record("index_catalog",oid=idx,relation=ref,valid=True,ready=True,
            unique=True,columns="1",keys=1,attributes=1,live=True))
    d["constraints"].append(record("constraints",oid=910,relation=rel,referenced=ref,kind="f",
        columns="{1}",referenced_columns="{1}",index_oid=idx,validated=True))
    r=record("routines",oid=700,schema="pg_catalog",name="synthetic_ri_fixture",owner=10,kind="f",
        language="internal",language_oid=12,namespace=11,args="",return_oid=2279,raw_source="synthetic_ri_fixture",
        volatility="v",parallel="u",cost="1",rows="0")
    d["routines"].append(r)
    d["routine_catalog"].append(record("routine_catalog",**r,internal_source=r["raw_source"]))
    d["triggers"].append(record("triggers",oid=911,relation=p.TABLES[1],function=700,
        constraint_relation=ref,constraint_oid=910,index_oid=idx,internal=True))
    cls=p.CATALOG_OIDS["pg_class"]; co=p.CATALOG_OIDS["pg_constraint"]; tr=p.CATALOG_OIDS["pg_trigger"]
    for cl,obj,rc,ro,rs,k in ((co,910,cls,idx,0,"n"),(co,910,cls,rel,1,"a"),(co,910,cls,ref,1,"n"),
                              (tr,911,co,910,0,"i")):
        d["dependencies"].append(record("dependencies",**{"class":cl,"object":obj,
            "refclass":rc,"refobject":ro,"refsub":rs,"kind":k}))
    return recount(d)

class Cursor:
    def __init__(self,rows=(),status="SELECT"): self.rows=rows; self.statusmessage=status
    def fetchmany(self,n): return list(self.rows[:n])

class Fake:
    def __init__(self,tag=TAG,data=None,pid=117):
        self.autocommit=True; self.closed=False
        self.info=NS(host=p.HOST,port=5432,dbname="postgres",user="postgres",transaction_status=0,
                     server_version=160016,backend_pid=pid)
        self.pgconn=NS(ssl_in_use=True); self.tag=tag; self.calls=[]
        self.data=fixture() if data is None else data
        self.readonly="on"; self.tx_readonly="on"; self.tx_isolation="repeatable read"
        self.fail_sql=None; self.rollback_ack=True; self.rollback_idle=True; self.close_ok=True
        self.absence=[0]
    def execute(self,sql,params=None):
        self.calls.append((sql,params))
        if sql==self.fail_sql: self.info.transaction_status=3; raise RuntimeError(PW)
        if sql==p.SETTINGS:
            limits=("1s","500ms","3s") if self.tag.endswith("-verify") else ("35s","3s","45s")
            return Cursor([("postgres","postgres","postgres",*limits,self.tag,"UTC","ISO, YMD",
                            "pg_catalog",self.readonly,self.readonly,str(self.info.server_version))])
        if sql==p.IDENTITY: return Cursor([(self.info.backend_pid,datetime.fromisoformat(STAMP),self.tag)])
        if sql==p.BEGIN: self.info.transaction_status=2; return Cursor(status="BEGIN")
        if sql==p.TX_STATE: return Cursor([(self.tx_readonly,self.tx_isolation,"postgres","postgres")])
        if sql==p.ROLLBACK:
            if self.rollback_idle: self.info.transaction_status=0
            return Cursor(status="ROLLBACK" if self.rollback_ack else "UNKNOWN")
        if sql==p.ABSENT: return Cursor([(self.absence.pop(0) if len(self.absence)>1 else self.absence[0],)])
        if sql==p.DEFINITION_QUERIES["rpc_definition"].sql: return Cursor([(12,"fixture definition",FP,1,self.data["rpc"][0]["config"],self.data["rpc"][0]["raw_acl"])])
        keys=[k for k,q in p.STRUCTURAL_QUERIES.items() if q.sql==sql]
        if len(keys)!=1: raise AssertionError("Not allowlisted")
        k=keys[0]
        return Cursor([tuple(r[n] for n,_ in p.QUERIES[k].fields) for r in self.data[k]])
    def close(self):
        if self.close_ok: self.closed=True

@contextlib.contextmanager
def private_folder():
    # Test real Linux directory-fd operations on local private storage, not /tmp
    # (sticky world-writable ancestry is correctly rejected).
    with tempfile.TemporaryDirectory(dir=Path.home()) as root:
        rf=p.evidence_root(root)
        try:
            fd=p.run_folder(rf,TAG,create=True)
            try: yield fd,Path(root)/TAG,rf
            finally: os.close(fd)
        finally: os.close(rf)

def fake_evidence(fd,op,args=None):
    if op=="digest": return p.read_private_digest(fd)
    if op=="status": return p.private_write(fd,"status.json",args)
    raise AssertionError(op)

def make_phase(phase,tag,fd,*,fail=None,supervisor_fail=None,reaped=True,identity=True,
               trust=True,cleanup=(),normal=True,write=True):
    t=p.phase_template()
    if identity: t["identity"]=(117 if phase=="collect" else 118,STAMP,tag if phase=="collect" else tag+"-verify")
    t.update(start_sent=True,continued=identity,worker_reaped=reaped,normal_exit=normal,supervisor_failure=supervisor_fail)
    r=p.report_template()
    r.update(connected=trust,trusted_identity=trust and identity,transaction_attempted=trust and identity,
             rollback_ack_idle=trust and identity,closed=trust,failure=fail,cleanup_failures=list(cleanup))
    if not fail and not supervisor_fail and not cleanup:
        if phase=="collect":
            r["value"]=p.private_write(fd,"metadata.private.json",{"fixture":True}) if write else FP
            r["inventory_sha256"]=FP
        else: r.update(value="backend_absent",absence_observed=True)
    t["report"]=r
    return t

class Tests(unittest.TestCase):
    def code(self,code,fn,*args,**kw):
        with self.assertRaises(p.Blocked) as cm: fn(*args,**kw)
        self.assertEqual(cm.exception.code,code)
        self.assertNotIn(PW,str(cm.exception))
    def test_offline_default(self):
        with patch.object(p,"check_runtime",side_effect=AssertionError),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(p.main([]),0)
    def test_missing_live_approval_blocks_before_runtime(self):
        with patch.object(p,"check_runtime",side_effect=AssertionError),contextlib.redirect_stderr(io.StringIO()):
            for a in (["--stage","structural"],["--stage","definition"],["--stage","structural","--project-id",p.PROJECT]):
                self.assertEqual(p.main(a),1)
    def test_definition_requires_separate_prior_receipts(self):
        args=["--stage","definition","--project-id",p.PROJECT,"--separate-readonly-approval",
              "--confirmed-trusted-runtime-and-egress","--confirmed-quiet-window","--confirmed-local-private-storage"]
        with patch.object(p,"check_runtime",side_effect=AssertionError),contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(p.main(args),1)
    def test_unknown_cli_not_echoed(self):
        out=io.StringIO()
        with contextlib.redirect_stderr(out),self.assertRaises(SystemExit): p.main(["--password",PW])
        self.assertNotIn(PW,out.getvalue())
    def test_environment_rejected(self):
        for k in ("PGHOST","PGSERVICE","PGPASSWORD","PGSSLROOTCERT","PGOPTIONS","HG_DEV_ROLLBACK_DSN",
                  "HG_DEV_PREFLIGHT_DSN","LD_PRELOAD","PYTHONPATH","OPENSSL_CONF"):
            self.code("unsafe_environment",p.check_environment,{k:""})
    def test_runtime_rejected_without_driver(self):
        with patch.object(p.os,"geteuid",return_value=0): self.code("runtime_mismatch",p.check_runtime)
    def test_ca_rejected(self):
        self.code("ca_invalid",p.check_ca,"relative.crt",FP)
        self.code("ca_invalid",p.check_ca,"/nonexistent","bad")
    def test_fixed_connection_and_verifier_limits(self):
        driver=NS(connect=Mock(return_value="fake"))
        with patch.object(p,"check_environment"),patch.object(p,"check_runtime",return_value=driver),patch.object(p,"check_ca",return_value="/safe"):
            for tag,opts in ((TAG,p.SESSION_OPTIONS),(TAG+"-verify",p.VERIFY_OPTIONS)):
                p.connect(tag,PW,"/ca",FP)
                args,kw=driver.connect.call_args
                self.assertFalse(args)
                self.assertEqual((kw["host"],kw["port"],kw["dbname"],kw["user"]),(p.HOST,5432,"postgres","postgres"))
                self.assertEqual((kw["sslmode"],kw["gssencmode"],kw["sslcertmode"]),("verify-full","disable","disable"))
                self.assertEqual(kw["options"],opts); self.assertNotIn("hostaddr",kw)
    def test_connection_error_sanitized(self):
        driver=NS(connect=Mock(side_effect=RuntimeError(PW)))
        with patch.object(p,"check_environment"),patch.object(p,"check_runtime",return_value=driver),patch.object(p,"check_ca",return_value="/safe"):
            self.code("connection_failed",p.connect,TAG,PW,"/ca",FP)
    def test_target_mismatch_before_sql(self):
        for attr,value in (("host","other"),("port",6543),("dbname","other"),("user","anon")):
            c=Fake(); setattr(c.info,attr,value)
            self.code("connection_mismatch",p.check_connection,c,TAG); self.assertEqual(c.calls,[])
    def test_tls_missing(self):
        c=Fake(); c.pgconn.ssl_in_use=False
        self.code("connection_mismatch",p.check_connection,c,TAG); self.assertEqual(c.calls,[])
    def test_version_settings_and_state(self):
        c=Fake(); c.info.server_version=170000; self.code("unsupported_server",p.check_connection,c,TAG)
        c=Fake(); c.readonly="off"; self.code("settings_mismatch",p.check_connection,c,TAG)
        c=Fake(); c.info.transaction_status=2; self.code("state_mismatch",p.check_connection,c,TAG)
    def test_identity(self):
        c=Fake(); self.assertEqual(p.read_identity(c,TAG),(117,STAMP,TAG))
        for v in ((0,STAMP,TAG),(True,STAMP,TAG),(117,"2026-01-01",TAG),(117,STAMP,"wrong")):
            self.code("identity_invalid",p.validate_identity,v,TAG)
    def test_transaction_state(self):
        for attr,value in (("tx_readonly","off"),("tx_isolation","read committed")):
            c=Fake(); setattr(c,attr,value)
            self.code("state_mismatch",p.start_readonly,c); p.rollback(c)
    def test_query_registry_catalog_only_no_deparse_in_structural(self):
        for k,q in p.QUERIES.items():
            with self.subTest(k=k):
                self.assertRegex(q.sql,r"^(SELECT|WITH) ")
                self.assertTrue(q.sql.endswith(f"LIMIT {q.maximum+1}"))
                self.assertNotIn(";",q.sql)
                self.assertNotRegex(q.sql,r"(?i)\b(?:FROM|JOIN)\s+(?:auth|app_private|public)\.")
                self.assertNotRegex(q.sql,r"(?i)\b(?:nextval|setval|pg_terminate_backend|pg_cancel_backend|pg_advisory_lock)\s*\(")
                self.assertNotRegex(q.sql,r"(?i)\b(?:subconninfo|rolpassword|srvoptions|umoptions|query)\b")
                if k in p.STRUCTURAL_QUERIES:
                    self.assertNotRegex(q.sql,r"pg_get_|pg_describe_object|format_type")
        self.assertEqual(set(p.DEFINITION_QUERIES),{"rpc_definition"})
        with self.assertRaises(TypeError): p.STRUCTURAL_QUERIES["bad"]=None
    def test_dispatch_denies_definition_and_arbitrary_sql(self):
        c=Fake(); p.start_readonly(c)
        for k in ("rpc_definition","SELECT 1"): self.code("query_not_allowed",p.query_metadata,c,k)
        self.code("deparse_unproven",p.query_metadata,c,"rpc_definition",definition_gate=True)
        self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
    def test_control_query_rejects_injection(self):
        c=Fake(); self.code("query_not_allowed",p.one,c,"SELECT 1",0)
        self.code("query_not_allowed",p.one,c,p.IDENTITY,0,("bad",))
    def test_shape_and_limits(self):
        q=p.QUERIES["memberships"]
        for row,code in (([(1,2,3,True,False)],"result_invalid"), ([(1,2,3,1,False,True)],"result_invalid"),
                         ([(1,2,3,True,False,True)]*2,"result_invalid"), ([(1,2,3,True,False,True)]*(q.maximum+1),"result_limit")):
            self.code(code,p.validated_rows,row,q)
        self.code("result_limit",p.validated_rows,[(1,"a"*(p.MAX_FIELD_BYTES+1),"v","s")],p.QUERIES["extensions"])
    def test_structural_pass_and_no_definition(self):
        c=Fake(); p.start_readonly(c); result=p.collect_catalogs(c)
        self.assertEqual(result["inventory_sha256"],p.inventory_digest(c.data)); self.assertIsNone(result["definition"])
        self.assertEqual(result["analysis"]["dependencies"]["status"],"INVENTORY_ONLY_NOT_SIDE_EFFECT_CLEARANCE")
        self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
        p.rollback(c)
    def test_definition_requires_exact_digest_and_separate_approval(self):
        for approved,digest,code in ((False,FP,"approval_required"),(True,FP,"inventory_drift")):
            c=Fake(); p.start_readonly(c)
            self.code(code,p.collect_catalogs,c,stage="definition",approved_digest=digest,approved=approved)
            self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
    def test_definition_exact_allowed_fixture(self):
        c=Fake(); p.start_readonly(c)
        result=p.collect_catalogs(c,stage="definition",approved_digest=p.inventory_digest(c.data),approved=True)
        self.assertEqual(result["definition"]["fingerprint"],FP)
        self.assertEqual([q for q,_ in c.calls].count(p.DEFINITION_QUERIES["rpc_definition"].sql),1)
    def test_definition_real_structural_drift_fixture(self):
        d=fixture(); old=p.inventory_digest(d); d["routines"][0]["raw_source"]="different"
        c=Fake(data=d); p.start_readonly(c)
        self.code("inventory_drift",p.collect_catalogs,c,stage="definition",approved_digest=old,approved=True)
        self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
    def test_arg_name_drift_blocks_before_definition(self):
        d=fixture(); old=p.inventory_digest(d); d["rpc"][0]["arg_names"]="{changed}"
        d["routines"][0]["arg_names"]="{changed}"
        d["routine_catalog"][0]["arg_names"]="{changed}"
        c=Fake(data=d); p.start_readonly(c)
        self.code("inventory_drift",p.collect_catalogs,c,stage="definition",approved_digest=old,approved=True)
        self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
    def test_deparse_rejects_custom_type_output(self):
        d=fixture(); t=next(x for x in d["types"] if x["oid"]==25)
        r=next(x for x in d["routine_catalog"] if x["oid"]==t["output"]); r["internal_source"]="unreviewed"
        self.code("deparse_unproven",p.approve_definition,d,p.inventory_digest(d),True)
    def test_deparse_rejects_non_null_or_nested_defaults(self):
        for replacement in ("(FUNCEXPR :funcid 111)",defaults().replace(":constisnull true",":constisnull false",1),
                            defaults().replace(":consttype 25",":consttype 9999",1)):
            d=fixture(); d["rpc"][0]["raw_defaults"]=replacement; d["routines"][0]["raw_defaults"]=replacement
            c=Fake(data=d); p.start_readonly(c)
            self.code("deparse_unproven",p.collect_catalogs,c,stage="definition",approved_digest=p.inventory_digest(d),approved=True)
            self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
    def test_rpc_mismatch(self):
        for key,value in (("definer",False),("return_oid",25),("empty_search_path",False),("defaults",4),("strict",True),("args","25"),("sql_body","ast")):
            d=fixture(); d["rpc"][0][key]=value; self.code("rpc_mismatch",p.review_contract,d)
    def test_privilege_early_denial(self):
        for k in ("anon_execute","authenticated_execute","public_execute"):
            d=fixture(); d["rpc"][0][k]=True; c=Fake(data=d); p.start_readonly(c)
            self.code("privilege_exposed",p.collect_catalogs,c)
            self.assertNotIn(p.QUERIES["roles"].sql,[q for q,_ in c.calls])
    def test_missing_managed_roles_even_with_complete_remaining_rights(self):
        for name in ("service_role","authenticator"):
            d=fixture(); d["roles"]=[r for r in d["roles"] if r["name"]!=name]
            ids={r["oid"] for r in d["roles"]}
            for k in ("table_rights","column_rights"): d[k]=[r for r in d[k] if r["role"] in ids]
            self.code("privilege_incomplete",p.review_contract,recount(d))
    def test_acl_count_and_effective_mismatch(self):
        d=fixture(); d["rpc_acl"]=[]; self.code("privilege_incomplete",p.review_contract,d)
        d=fixture(); d["roles"][3]["rpc_execute"]=True; self.code("privilege_incomplete",p.review_contract,d)
        d=fixture(); d["schema_acl"].pop(); self.code("privilege_incomplete",p.review_contract,d)
    def test_missing_grant_option_reconciliation(self):
        d=fixture(); d["roles"][1]["rpc_grant"]=True
        self.code("privilege_incomplete",p.review_contract,d)
        d=fixture(); d["rpc_acl"].append(record("rpc_acl",grantor=1,grantee=2,privilege="EXECUTE",grantable=True))
        d["rpc"][0]["acl_count"]=2; d["roles"][1].update(rpc_execute=True,rpc_grant=True)
        self.code("privilege_exposed",p.review_contract,d)
    def test_table_column_acl_reconciliation(self):
        d=fixture(); d["table_rights"][0]["select"]=True
        self.code("privilege_incomplete",p.review_contract,d)
        d=fixture(); d["column_rights"][0]["select"]=True
        self.code("privilege_incomplete",p.review_contract,d)
        d=fixture(); d["target_acl_counts"][0]["count"]=1
        self.code("privilege_incomplete",p.review_contract,d)
    def test_predefined_data_roles_schema_usage_without_explicit_grant(self):
        d=fixture(); d["schema_acl"].pop(); d["rpc"][0]["schema_acl_count"]=1
        d["rpc"][0]["schema_acl"]="{postgres=U/postgres}"
        next(r for r in d["relations"] if r["name"].startswith("public."))["schema_acl"]=d["rpc"][0]["schema_acl"]
        d["target_acl"]=[a for a in d["target_acl"] if a["grantee"]!=0]
        for a in d["target_acl_counts"]:
            if a["relation"].startswith("public.") and a["scope"]=="schema": a["count"]=1
        for a in d["table_rights"]:
            if a["relation"].startswith("public."): a["usage"]=a["role"] in (1,8,9)
        for r in d["roles"]: r["schema_usage"]=r["name"] in ("postgres","pg_read_all_data","pg_write_all_data")
        p.review_contract(d)
    def test_public_exec_denied(self):
        d=fixture(); d["rpc_acl"].append(record("rpc_acl",grantor=1,grantee=0,privilege="EXECUTE"))
        d["rpc"][0]["acl_count"]=2; self.code("privilege_exposed",p.review_contract,d)
    def test_transitive_set_and_inheritance(self):
        d=fixture()
        d["memberships"]=[record("memberships",role=7,member=2,grantor=1,set_role=True),
                          record("memberships",role=1,member=7,grantor=1,inherit=True)]
        d["roles"][6]["rpc_execute"]=True; d["roles"][6]["rpc_grant"]=True; d["roles"][6]["schema_usage_grant"]=True; d["roles"][6]["schema_create_grant"]=True
        self.code("privilege_exposed",p.review_contract,recount(d))
    def test_admin_option_exposure(self):
        d=fixture(); d["memberships"]=[record("memberships",role=7,member=2,grantor=1,admin=True)]
        self.code("privilege_exposed",p.review_contract,recount(d))
    def test_privileged_custom_and_platform_roles_reported(self):
        d=fixture(); d["rpc_acl"].append(record("rpc_acl",grantor=1,grantee=4,privilege="EXECUTE"))
        d["rpc"][0]["acl_count"]=2; d["rpc"][0]["raw_acl"]="{postgres=X*/postgres,service_role=X/postgres}"; d["roles"][3]["rpc_execute"]=True
        d["memberships"]=[record("memberships",role=4,member=5,grantor=1,set_role=True)]
        result=p.review_contract(recount(d))["privileges"]
        self.assertEqual(next(r for r in result if r["role"]=="authenticator")["set_execute_roles"],[4])
        self.assertTrue(any(r["role"]=="custom" for r in result))
    def test_missing_graph_rows_not_silent(self):
        d=fixture(); d["dependencies"].pop(); self.code("dependency_unresolved",p.review_contract,d)
    def test_partition_foreign_and_inheritance_blocked(self):
        for k,v in (("kind","f"),("partition",True)):
            d=fixture(); d["relations"][0][k]=v; self.code("relation_mismatch",p.review_contract,d)
        d=fixture(); d["inheritance"]=[record("inheritance",child=101,parent=100,seq=1)]
        self.code("relation_mismatch",p.review_contract,recount(d))
    def test_missing_dependency_and_column_rights(self):
        d=fixture(); d["column_rights"].pop(); self.code("privilege_incomplete",p.review_contract,d)
        d=fixture(); d["casts"][0]["source"]=999999; self.code("dependency_unresolved",p.review_contract,d)
    def test_expanded_dependency_reaches_sequence_and_unclassified(self):
        d=fixture(); ids={r["name"]:r["oid"] for r in d["catalog_ids"]}
        d["dependencies"].append(record("dependencies",**{"class":ids["pg_type"],"object":20,
            "refclass":ids["pg_extension"],"refobject":900,"kind":"n"}))
        d["extensions"]=[record("extensions",oid=900,name="synthetic",version="1",schema="public")]
        dep=p.review_contract(recount(d))["dependencies"]
        self.assertIn((ids["pg_extension"],900),dep["unclassified_oid_pairs"])
        self.assertIn(200,dep["referenced_sequences"])
        self.assertIn("dynamic_sql_and_wrapper_paths",dep["outstanding"])
    def test_missing_sequence_and_required_column(self):
        d=fixture(); d["sequences"]=[]; self.code("contract_mismatch",p.review_contract,d)
        d=fixture(); d["columns"].pop(); self.code("contract_mismatch",p.review_contract,d)
    def test_wrong_target_closes_without_sql(self):
        c=Fake(); c.info.host="wrong"
        r=p.session_work("collect",TAG,PW,"/ca",FP,-1,None,lambda _:None,"structural",PROV,connector=lambda *a:c)
        self.assertEqual(r["failure"],"connection_mismatch"); self.assertTrue(r["closed"]); self.assertFalse(c.calls)
    def test_original_and_cleanup_failures_retained(self):
        c=Fake(); c.fail_sql=p.QUERIES["rpc"].sql; c.rollback_ack=False
        r=p.session_work("collect",TAG,PW,"/ca",FP,-1,None,lambda _:None,"structural",PROV,connector=lambda *a:c)
        self.assertEqual(r["failure"],"query_failed"); self.assertEqual(r["cleanup_failures"],["cleanup_uncertain"])
        self.assertTrue(r["closed"]); self.assertFalse(r["rollback_ack_idle"])
    def test_nonidle_rollback_and_close_failure(self):
        for k in ("rollback_idle","close_ok"):
            c=Fake(); setattr(c,k,False)
            r=p.session_work("collect",TAG,PW,"/ca",FP,-1,None,lambda _:None,"structural",PROV,connector=lambda *a:c)
            self.assertIn("cleanup_uncertain",r["cleanup_failures"]); self.assertIsNone(r["value"])
    def test_private_evidence_only_after_rollback_and_close(self):
        with private_folder() as (fd,path,_):
            c=Fake()
            r=p.session_work("collect",TAG,PW,"/ca",FP,fd,None,lambda _:None,"structural",PROV,connector=lambda *a:c)
            self.assertTrue(r["rollback_ack_idle"] and r["closed"])
            self.assertEqual(p.read_private_digest(fd),r["value"])
            file=path/"metadata.private.json"; self.assertEqual(file.stat().st_mode&0o777,0o600)
            self.assertNotIn(PW,file.read_text()); self.assertEqual(json.loads(file.read_text())["provenance"],PROV)
    def test_evidence_fd_resists_path_replacement(self):
        with private_folder() as (fd,path,_):
            moved=path.with_name("renamed"); path.rename(moved); path.mkdir(mode=0o700)
            p.private_write(fd,"metadata.private.json",{"safe":True})
            self.assertFalse((path/"metadata.private.json").exists()); self.assertTrue((moved/"metadata.private.json").exists())
    def test_fifo_symlink_and_hardlink_rejected_nonblocking(self):
        with private_folder() as (fd,path,_):
            f=path/"metadata.private.json"; os.mkfifo(f,0o600)
            before=time.monotonic(); self.code("evidence_failed",p.read_private_digest,fd)
            self.assertLess(time.monotonic()-before,1)
            f.unlink(); f.symlink_to("/dev/null"); self.code("evidence_failed",p.read_private_digest,fd)
            f.unlink(); p.private_write(fd,"metadata.private.json",{"a":1})
            os.link(f,path/"copy"); self.code("evidence_failed",p.read_private_digest,fd)
    def test_private_exclusive_and_unsafe_ancestor(self):
        with private_folder() as (fd,path,_):
            p.private_write(fd,"status.json",{"x":1}); self.code("evidence_failed",p.private_write,fd,"status.json",{"x":2})
            self.code("evidence_failed",p.private_write,fd,"../escape",{})
        with tempfile.TemporaryDirectory(dir=Path.home()) as root:
            os.chmod(root,0o777)
            child=Path(root)/"private"; child.mkdir(mode=0o700)
            self.code("evidence_failed",p.evidence_root,str(child))
    def test_prior_metadata_and_status_receipt(self):
        with private_folder() as (fd,_,_):
            c=Fake()
            r=p.session_work("collect",TAG,PW,"/ca",FP,fd,None,lambda _:None,"structural",PROV,connector=lambda *a:c)
            digest=r["inventory_sha256"]; md=r["value"]
            collect=make_phase("collect",TAG,fd,write=False); collect["report"]=r
            verify=make_phase("verify",TAG,fd)
            sd=p.private_write(fd,"status.json",{"run_id":TAG,"stage":"structural","project":p.PROJECT,
                "provenance":PROV,"time_utc":datetime.now(timezone.utc).isoformat(),
                "approved_prior_inventory_sha256":None,"collection":collect,"verification":verify,
                "cleanup_disposition":"EXACT_IDENTITY_ABSENT","requires_human_review":True,
                "status":"STRUCTURAL_PENDING_REVIEW","metadata_sha256":md,"inventory_sha256":digest,
                "failure_categories":[],"cleanup_failure_categories":[],"exact_backend_absence_verified":True,
                "live_authorization_test_approved":False})
            self.assertTrue(p.validate_prior(fd,TAG,digest,md,sd,PROV))
            self.code("inventory_drift",p.validate_prior,fd,TAG,digest,md,FP,PROV)
            self.code("inventory_drift",p.validate_prior,fd,TAG,digest,md,sd,{"other":"value"})
    def test_provenance_source_mismatch(self):
        self.code("provenance_mismatch",p.provenance,"a"*40,FP,"sha256:"+FP,FP,160016,FP)
        a=p.provenance("a"*40,p.source_digest(),"sha256:"+FP,FP,160016,FP)
        self.assertEqual(a["query_inventory_sha256"],p.query_digest())
    def test_exact_absence_fresh_tx_and_no_tag_only(self):
        c=Fake(tag=TAG+"-verify"); c.absence=[1,0]
        p.verify_absence(c,TAG,(117,STAMP,TAG),sleep=lambda _:None)
        self.assertEqual([a for q,a in c.calls if q==p.ABSENT],[(TAG,117,STAMP)]*2)
        self.assertEqual(sum(q==p.ROLLBACK for q,_ in c.calls),2)
        self.code("identity_invalid",p.verify_absence,Fake(),TAG,None)
    def test_absence_late_result_rejected(self):
        c=Fake(tag=TAG+"-verify"); ticks=iter([0.,0.,0.,9.])
        self.code("deadline_exceeded",p.verify_absence,c,TAG,(117,STAMP,TAG),clock=lambda:next(ticks))
        self.assertEqual(c.calls[-1][0],p.ROLLBACK)
    def test_absence_query_error_retains_cleanup(self):
        c=Fake(tag=TAG+"-verify"); c.fail_sql=p.ABSENT; c.rollback_ack=False
        with self.assertRaises(p.PhaseFailure) as cm: p.verify_absence(c,TAG,(117,STAMP,TAG))
        self.assertEqual(cm.exception.code,"query_failed"); self.assertEqual(cm.exception.cleanup,("cleanup_uncertain",))
    def test_no_reconnect_after_trust_or_reap_failure(self):
        for fail,reaped,identity in (("connection_mismatch",True,False),("runtime_mismatch",True,False),
            ("ca_invalid",True,False),("settings_mismatch",True,False),("identity_invalid",True,False),
            ("worker_protocol",True,True),("query_failed",False,True),("state_mismatch",True,True)):
            calls=[]
            def supervisor(phase,tag,pw,ca,sha,fd,*args):
                calls.append(phase)
                return make_phase(phase,tag,fd,fail=fail,reaped=reaped,identity=identity,trust=identity)
            with private_folder() as (fd,path,_):
                self.assertFalse(p.execute_collection(PW,"/ca",FP,fd,TAG,"structural",PROV,supervisor=supervisor,evidence=fake_evidence))
                self.assertEqual(calls,["collect"]); self.assertEqual(json.loads((path/"status.json").read_text())["status"],"HOLD")
    def test_trusted_failed_collection_checks_absence_without_claiming_success(self):
        calls=[]
        def supervisor(phase,tag,pw,ca,sha,fd,*args):
            calls.append(phase); return make_phase(phase,tag,fd,fail="query_failed" if phase=="collect" else None)
        with private_folder() as (fd,path,_):
            self.assertFalse(p.execute_collection(PW,"/ca",FP,fd,TAG,"structural",PROV,supervisor=supervisor,evidence=fake_evidence))
            s=json.loads((path/"status.json").read_text())
            self.assertEqual(calls,["collect","verify"]); self.assertTrue(s["exact_backend_absence_verified"])
            self.assertEqual(s["failure_categories"],["query_failed"])
    def test_watchdog_absence_never_claims_rollback_ack(self):
        def supervisor(phase,tag,pw,ca,sha,fd,*args):
            t=make_phase(phase,tag,fd,supervisor_fail="worker_timeout" if phase=="collect" else None)
            if phase=="collect": t["report"]=None; t["normal_exit"]=False
            return t
        with private_folder() as (fd,path,_):
            self.assertFalse(p.execute_collection(PW,"/ca",FP,fd,TAG,"structural",PROV,supervisor=supervisor,evidence=fake_evidence))
            s=json.loads((path/"status.json").read_text())
            self.assertTrue(s["exact_backend_absence_verified"]); self.assertIsNone(s["collection"]["report"])
    def test_interrupt_between_phases_never_reconnects(self):
        calls=[]
        def supervisor(phase,tag,pw,ca,sha,fd,*args):
            calls.append(phase); p.STOP_REQUESTED=True; return make_phase(phase,tag,fd)
        try:
            with private_folder() as (fd,path,_):
                self.assertFalse(p.execute_collection(PW,"/ca",FP,fd,TAG,"structural",PROV,supervisor=supervisor,evidence=fake_evidence))
                self.assertEqual(calls,["collect"]); self.assertIn("operator_interrupted",json.loads((path/"status.json").read_text())["failure_categories"])
        finally: p.STOP_REQUESTED=False
    def test_success_is_pending_review_only(self):
        def supervisor(phase,tag,pw,ca,sha,fd,*args): return make_phase(phase,tag,fd)
        with private_folder() as (fd,path,_):
            self.assertTrue(p.execute_collection(PW,"/ca",FP,fd,TAG,"structural",PROV,supervisor=supervisor,evidence=fake_evidence))
            s=json.loads((path/"status.json").read_text()); self.assertEqual(s["status"],"STRUCTURAL_PENDING_REVIEW")
            self.assertFalse(s["live_authorization_test_approved"])
    def test_digest_or_verifier_failure_holds(self):
        for fail in (True,False):
            def supervisor(phase,tag,pw,ca,sha,fd,*args):
                return make_phase(phase,tag,fd,fail="backend_present" if fail and phase=="verify" else None,write=fail)
            with private_folder() as (fd,path,_):
                self.assertFalse(p.execute_collection(PW,"/ca",FP,fd,TAG,"structural",PROV,supervisor=supervisor,evidence=fake_evidence))
                self.assertEqual(json.loads((path/"status.json").read_text())["status"],"HOLD")

class Step99Tests(unittest.TestCase):
    code=Tests.code
    def test_99_exact_io_contract(self):
        for field,value in (("owner",99),("args",""),("return_oid",25),("language_oid",99),
                            ("strict",False),("parallel","u"),("has_binary",True),("defaults",1)):
            d=fixture()
            row=next(r for r in d["routine_catalog"] if r["oid"]==2952)
            row[field]=value
            # Missing return type/arg can produce dependency rejection earlier.
            self.code("dependency_unresolved" if field in ("owner","language_oid") else "deparse_unproven",p.approve_definition,d,p.inventory_digest(d),True)
    def test_99_exact_type_layout_and_oid(self):
        for field,value in (("owner",1),("input",47),("namespace",99),("defined",False),("length","8"),("byval",True)):
            d=fixture(); next(t for t in d["types"] if t["oid"]==25)[field]=value
            self.code("dependency_unresolved" if field=="namespace" else "deparse_unproven",p.approve_definition,d,p.inventory_digest(d),True)
    def test_99_server_version_drift_denies_definition(self):
        c=Fake(); old=p.inventory_digest(c.data); c.info.server_version=160017
        c.data["server_version"][0]["version"]=160017
        p.start_readonly(c)
        self.code("inventory_drift",p.collect_catalogs,c,stage="definition",approved_digest=old,approved=True)
        self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
        c=Fake(); c.info.server_version=160017
        r=p.session_work("collect",TAG,PW,"/ca",FP,-1,None,lambda _:None,"structural",PROV,connector=lambda *a:c)
        self.assertEqual(r["failure"],"unsupported_server"); self.assertTrue(r["closed"])
        self.assertNotIn(p.BEGIN,[q for q,_ in c.calls])
    def test_99_set_reachable_attributes(self):
        for k in ("create_role","create_db","replication","bypass_rls"):
            d=fixture(); d["roles"][6][k]=True
            d["memberships"]=[record("memberships",role=7,member=2,grantor=1,set_role=True)]
            self.code("privilege_exposed",p.review_contract,recount(d))
    def test_99_sensitive_role_via_inherit_and_set(self):
        for via_set in (False,True):
            d=fixture()
            d["memberships"]=[record("memberships",role=4572,member=7 if via_set else 2,grantor=1,inherit=True)]
            if via_set: d["memberships"].append(record("memberships",role=7,member=2,grantor=1,set_role=True))
            self.code("privilege_exposed",p.review_contract,recount(d))
    def test_99_admin_via_no_inherit_no_set(self):
        d=fixture(); d["memberships"]=[record("memberships",role=7,member=2,grantor=1),
            record("memberships",role=4,member=7,grantor=1,admin=True)]
        self.code("privilege_exposed",p.review_contract,recount(d))
    def test_99_independent_role_path_inconsistency(self):
        for key in ("member","inherit","set_role","admin"):
            d=fixture(); d["role_paths"][0][key]=not d["role_paths"][0][key]
            self.code("privilege_incomplete",p.review_contract,d)
        d=fixture(); d["role_paths"].pop(); self.code("privilege_incomplete",p.review_contract,d)
    def test_99_all_target_grant_option_and_create_mismatch(self):
        for scope,fields in (("table_rights",("usage_grant","create_grant","create",*(k+"_grant" for k in p.TABLE_PRIVS))),
                             ("column_rights",tuple(k+"_grant" for k in p.COLUMN_PRIVS))):
            for key in fields:
                d=fixture(); d[scope][0][key]=not d[scope][0][key]
                self.code("privilege_incomplete",p.review_contract,d)
    def test_99_raw_acl_and_public_grant_option(self):
        d=fixture(); d["relations"][0]["acl"]="{anon=r*/postgres}"
        self.code("privilege_incomplete",p.review_contract,d)
        d=fixture(); t=d["relations"][0]["name"]
        d["target_acl"].append(record("target_acl",relation=t,scope="table",column=0,
            grantor=1,grantee=0,privilege="SELECT",grantable=True))
        d["target_acl_counts"][0]["count"]=1
        self.code("privilege_incomplete",p.review_contract,d)
    def test_99_acl_grant_option_positive_and_independent_false(self):
        d=fixture(); t=d["relations"][0]["name"]
        d["relations"][0]["acl"]="{anon=r*/postgres}"
        d["target_acl"].append(record("target_acl",relation=t,scope="table",column=0,
            grantor=1,grantee=2,privilege="SELECT",grantable=True))
        d["target_acl_counts"][0]["count"]=1
        for row in d["table_rights"]+d["column_rights"]:
            if row["relation"]==t and row["role"]==2: row.update(select=True,select_grant=True)
        p.review_contract(d)
        next(row for row in d["table_rights"] if row["relation"]==t and row["role"]==2)["select_grant"]=False
        self.code("privilege_incomplete",p.review_contract,d)
    def test_99_fk_and_trigger_pointer_rejection(self):
        d=fixture(); d["constraints"]=[record("constraints",oid=910,relation=100,referenced=9999,kind="f")]
        self.code("dependency_unresolved",p.review_contract,recount(d))
        d=fixture(); d["triggers"]=[record("triggers",oid=911,relation=p.TABLES[0],function=13,constraint_relation=9999)]
        self.code("dependency_unresolved",p.review_contract,recount(d))
        d=fixture(); d["relation_catalog"][0]["owner"]=7
        self.code("dependency_unresolved",p.review_contract,d)
    def test_99_fk_anchor_without_pg_depend_edge(self):
        d=fixture(); add_fk(d,external=True)
        dep=p.review_contract(recount(d))["dependencies"]
        self.assertIn(9999,dep["additional_relation_review_required"])
    def test_99_shared_owner_and_scope_count(self):
        d=fixture(); ids={r["name"]:r["oid"] for r in d["catalog_ids"]}
        d["shared_dependencies"]=[record("shared_dependencies",database=500,**{"class":ids["pg_class"]},
            object=100,refclass=ids["pg_authid"],refobject=7,kind="o")]
        self.code("dependency_unresolved",p.review_contract,recount(d))
        d=fixture(); d["graph_counts"][0]["triggers"]=1
        self.code("dependency_unresolved",p.review_contract,d)
    def test_99_prior_receipt_contradictions(self):
        import hashlib
        from copy import deepcopy
        with private_folder() as (fd,path,_):
            c=Fake()
            r=p.session_work("collect",TAG,PW,"/ca",FP,fd,None,lambda _:None,"structural",PROV,connector=lambda *a:c)
            digest=r["inventory_sha256"]; meta=json.loads((path/"metadata.private.json").read_text())
            collect=make_phase("collect",TAG,fd,write=False); collect["report"]=r
            verify=make_phase("verify",TAG,fd)
            status={"run_id":TAG,"stage":"structural","project":p.PROJECT,"provenance":PROV,
                "time_utc":datetime.now(timezone.utc).isoformat(),"approved_prior_inventory_sha256":None,
                "collection":collect,"verification":verify,"cleanup_disposition":"EXACT_IDENTITY_ABSENT",
                "requires_human_review":True,"status":"STRUCTURAL_PENDING_REVIEW",
                "metadata_sha256":r["value"],"inventory_sha256":digest,"failure_categories":[],
                "cleanup_failure_categories":[],"exact_backend_absence_verified":True,"live_authorization_test_approved":False}
            # Prove a positive receipt with a distinct backend, including a
            # legitimately reused PID with a different backend-start instant.
            for ident in ((118,STAMP,TAG+"-verify"),(117,STAMP.replace("+00:00",".000001+00:00"),TAG+"-verify")):
                good=deepcopy(status); good["verification"]["identity"]=ident
                raw=p.canon(meta); statraw=p.canon(good)
                with patch.object(p,"private_read",side_effect=[raw,statraw]):
                    self.assertTrue(p.validate_prior(fd,TAG,digest,r["value"],hashlib.sha256(statraw).hexdigest(),PROV))
            for mutate in (
                lambda m,s:m.update(project="wrong"),lambda m,s:m.update(server_version=170000),
                lambda m,s:m["session"].update(collector_closed=False),
                lambda m,s:s["collection"].update(worker_reaped=False),
                lambda m,s:s["collection"]["report"].update(rollback_ack_idle=False),
                lambda m,s:s["verification"].update(identity=(117,STAMP,TAG+"-verify")),
                lambda m,s:s["verification"].update(identity=(117,STAMP.replace("+00:00",".000000+00:00"),TAG+"-verify")),
                lambda m,s:s["verification"].update(identity=(117,STAMP.replace("+00:00","Z"),TAG+"-verify")),
                lambda m,s:s["verification"]["report"].update(inventory_sha256=FP),
                lambda m,s:m.update(analysis={}),lambda m,s:s.pop("collection"),
            ):
                m,st=deepcopy(meta),deepcopy(status); mutate(m,st)
                raw=p.canon(m); md=hashlib.sha256(raw).hexdigest(); st["metadata_sha256"]=md
                statraw=p.canon(st); sd=hashlib.sha256(statraw).hexdigest()
                with patch.object(p,"private_read",side_effect=[raw,statraw]):
                    with self.assertRaises(p.Blocked): p.validate_prior(fd,TAG,digest,md,sd,PROV)
    def test_99_finalization_failure_preserves_categories(self):
        def supervisor(phase,tag,pw,ca,sha,fd,*args):
            return make_phase(phase,tag,fd,fail="query_failed" if phase=="collect" else "backend_present",
                              cleanup=("cleanup_uncertain",) if phase=="collect" else ())
        def evidence(*args): raise p.Blocked("evidence_failed")
        with private_folder() as (fd,_,_),contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertFalse(p.execute_collection(PW,"/ca",FP,fd,TAG,"structural",PROV,supervisor=supervisor,evidence=evidence))
            for word in ("query_failed","backend_present","cleanup_uncertain","evidence_failed"):
                self.assertIn(word,err.getvalue())
            self.assertNotIn(PW,err.getvalue())
    def test_99_preconnection_interrupt_and_deadline(self):
        for sig,code in ((signal.SIGINT,"operator_interrupted"),(signal.SIGTERM,"operator_interrupted"),
                         (signal.SIGALRM,"deadline_exceeded")):
            with self.assertRaises(p.Blocked) as cm:
                with p.preconnection_deadline(1): signal.raise_signal(sig)
            self.assertEqual(cm.exception.code,code)
    def test_99_cancellation_before_start(self):
        def interrupted(*args,**kw): p.STOP_REQUESTED=True
        try:
            with private_folder() as (fd,_,_),patch.object(p,"send_folder",side_effect=interrupted),patch.object(p,"STOP_GRACE",.1):
                t=p.supervise("collect",TAG,PW,"/ca",FP,fd,None,"structural",PROV,entry=stub_worker)
                self.assertFalse(t["start_sent"]); self.assertTrue(t["worker_reaped"])
                self.assertEqual(t["supervisor_failure"],"operator_interrupted")
        finally: p.STOP_REQUESTED=False

# Harmless spawned IPC fixtures only. Never call connector or session_work.
class Step101Tests(unittest.TestCase):
    code=Tests.code

    def assert_definition_denied(self,d,code):
        c=Fake(data=recount(d)); p.start_readonly(c)
        self.code(code,p.collect_catalogs,c,stage="definition",approved_digest=p.inventory_digest(d),approved=True)
        self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])

    def test_101_generic_rpc_overlap_must_agree(self):
        for k,v in (("strict",True),("set_return",True),("parallel","s"),("variadic",25),("nargs",6),
                    ("defaults",0),("namespace",999999),("language_oid",99),("has_sql_body",True),
                    ("has_binary",True),("config","{}"),("all_args","{25}"),("modes","{o}"),
                    ("arg_names","{different}"),("cost","9"),("rows","1"),("transforms","{25}"),("leakproof",True)):
            with self.subTest(k=k):
                d=fixture(); d["routine_catalog"][0][k]=v
                self.assert_definition_denied(d,"rpc_mismatch")

    def test_101_rpc_anchor_independent_and_exact_config(self):
        for key,field,value in (("namespace_oid","namespace",99999),("language_oid","language_oid",99)):
            d=fixture(); d["rpc"][0][key]=value
            d["routines"][0][field]=d["routine_catalog"][0][field]=value
            self.assert_definition_denied(d,"rpc_mismatch")
        d=fixture()
        for k in ("rpc","routines","routine_catalog"): d[k][0]["config"]="{}"
        self.assert_definition_denied(d,"rpc_mismatch")
        d=fixture(); d["languages"][-1]["name"]="unknown"
        self.assert_definition_denied(d,"rpc_mismatch")
        d=fixture(); d["languages"][-1]["handler"]=13
        self.assert_definition_denied(d,"rpc_mismatch")

    def test_101_cstring_anchor_and_io(self):
        for k,v in (("defined",False),("length","4"),("kind","b"),("input",46)):
            d=fixture(); next(t for t in d["types"] if t["oid"]==2275)[k]=v
            self.assert_definition_denied(d,"deparse_unproven")
        d=fixture(); next(r for r in d["routine_catalog"] if r["oid"]==2292)["internal_source"]="other"
        self.assert_definition_denied(d,"deparse_unproven")

    def test_101_fixed_catalog_oid_anchor(self):
        d=fixture(); next(r for r in d["catalog_ids"] if r["name"]=="pg_class")["oid"]=123456
        self.code("dependency_unresolved",p.review_contract,d)

    def test_101_fk_both_trigger_endpoints_and_external_relation(self):
        d=add_fk(fixture()); p.review_contract(d)
        d["triggers"][0].update(relation=p.TABLES[0],constraint_relation=101)
        p.review_contract(recount(d))
        d=add_fk(fixture(),external=True)
        dep=p.review_contract(d)["dependencies"]
        self.assertIn(9999,dep["additional_relation_review_required"])
        self.assertIn(301,dep["additional_relation_review_required"])

    def test_101_wrong_fk_trigger_relation_or_index_denied(self):
        for key,value in (("relation",p.TABLES[2]),("constraint_relation",103),("index_oid",0),
                          ("internal",False),("function",13)):
            d=add_fk(fixture()); d["triggers"][0][key]=value
            self.assert_definition_denied(d,"dependency_unresolved")

    def test_101_wrong_fk_endpoint_key_or_support_index_denied(self):
        for key,value in (("columns","{999}"),("referenced_columns","{2}"),("index_oid",0),
                          ("referenced",103)):
            d=add_fk(fixture()); d["constraints"][0][key]=value
            self.assert_definition_denied(d,"dependency_unresolved")
        d=add_fk(fixture()); d["index_catalog"][0]["relation"]=101
        self.assert_definition_denied(d,"dependency_unresolved")

    def test_101_fk_dependency_edge_mismatch(self):
        for refsub,kind in ((0,"n"),(1,"n"),(1,"a")):
            d=add_fk(fixture())
            # remove precisely the referenced-index, referenced-column, or
            # referencing-column edge; counts are not a substitute for edges.
            row=next(r for r in d["dependencies"] if r["object"]==910 and r["refsub"]==refsub and r["kind"]==kind)
            d["dependencies"].remove(row)
            self.assert_definition_denied(d,"dependency_unresolved")

    def test_101_index_constraint_ownership_and_auto_edge(self):
        d=fixture(); c=p.CATALOG_OIDS
        edge=next(x for x in d["dependencies"] if x["object"]==300)
        d["dependencies"].remove(edge)
        d["constraints"].append(record("constraints",oid=912,relation=100,kind="p",columns="{1}",index_oid=300))
        d["dependencies"].append(record("dependencies",**{"class":c["pg_class"],"object":300,
            "refclass":c["pg_constraint"],"refobject":912,"kind":"i"}))
        p.review_contract(recount(d))
        d["dependencies"][-1]["refobject"]=999
        self.assert_definition_denied(d,"dependency_unresolved")
        d=fixture(); d["dependencies"]=[r for r in d["dependencies"] if r["object"]!=300]
        self.assert_definition_denied(d,"dependency_unresolved")

    def test_101_identity_sequence_dependency_exact(self):
        for key,value in (("refobject",100),("refsub",2),("sub",1),("kind","a")):
            d=fixture(); next(x for x in d["dependencies"] if x["object"]==200)[key]=value
            self.assert_definition_denied(d,"dependency_unresolved")
        d=fixture(); d["sequence_catalog"][0]["type"]=999999
        self.assert_definition_denied(d,"dependency_unresolved")
        d=fixture(); next(r for r in d["relation_catalog"] if r["oid"]==200)["owner"]=7
        self.assert_definition_denied(d,"dependency_unresolved")

    def test_101_dependency_columns_independent_copy(self):
        d=fixture(); d["dependency_columns"][0]["type"]=25
        self.assert_definition_denied(d,"dependency_unresolved")
        d=add_fk(fixture(),external=True); d["dependency_columns"].pop()
        self.assert_definition_denied(d,"dependency_unresolved")

    def test_101_scoped_shared_acl_exact_unpinned_role(self):
        d=fixture(); t=d["relations"][0]["name"]; oid=d["relations"][0]["oid"]
        d["relations"][0]["acl"]="{unprivileged_fixture=r/postgres}"
        d["target_acl"].append(record("target_acl",relation=t,scope="table",column=0,grantor=1,
                                     grantee=16020,privilege="SELECT"))
        d["target_acl_counts"][0]["count"]=1
        for r in d["table_rights"]+d["column_rights"]:
            if (r["relation"],r["role"])==(t,16020): r["select"]=True
        d["shared_dependencies"]=[record("shared_dependencies",database=500,
            **{"class":p.CATALOG_OIDS["pg_class"],"object":oid,"refclass":p.CATALOG_OIDS["pg_authid"],
               "refobject":16020,"kind":"a"})]
        p.review_contract(recount(d))
        self.assert_definition_denied({**d,"shared_dependencies":[]},"dependency_unresolved")
        d["shared_dependencies"][0]["sub"]=999
        self.assert_definition_denied(d,"dependency_unresolved")

    def test_101_scoped_shared_owner_and_policy_edges(self):
        d=fixture(); c=p.CATALOG_OIDS
        d["policies"].append(record("policies",oid=923,relation=p.TABLES[0],roles="{16020}",permissive=True))
        d["shared_dependencies"].append(record("shared_dependencies",database=500,
            **{"class":c["pg_policy"],"object":923,"refclass":c["pg_authid"],"refobject":16020,"kind":"r"}))
        p.review_contract(recount(d))
        d["shared_dependencies"].clear()
        self.assert_definition_denied(d,"dependency_unresolved")
        # Isolated ownership checker: nonpinned ownership requires a matching
        # shared edge even if no ordinary ACL is involved.
        d=fixture(); seq=next(r for r in d["relation_catalog"] if r["oid"]==200)
        seq["owner"]=16020
        rel={r["oid"]:r for r in d["relation_catalog"]}
        args=(d,c,rel,{r["oid"]:r for r in d["routine_catalog"]},{r["name"]:r["oid"] for r in d["relations"]},{(c["pg_class"],200)})
        self.code("dependency_unresolved",p.validate_shared_relationships,*args)
        d["shared_dependencies"]=[record("shared_dependencies",database=500,
            **{"class":c["pg_class"],"object":200,"refclass":c["pg_authid"],"refobject":16020,"kind":"o"})]
        p.validate_shared_relationships(*args)

    def test_101_identity_semantic_normalization_and_reuse(self):
        for stamp in (STAMP.replace("+00:00","Z"),STAMP.replace("+00:00",".000000+00:00"),
                      STAMP.replace("+00:00",".0+00:00")):
            self.assertEqual(p.validate_identity((117,stamp,TAG),TAG),(117,STAMP,TAG))
            self.assertFalse(p.distinct_backends((117,STAMP,TAG),(117,stamp,TAG+"-verify"),TAG))
        self.assertTrue(p.distinct_backends((117,STAMP,TAG),(117,STAMP.replace("+00:00",".000001+00:00"),TAG+"-verify"),TAG))
        self.assertTrue(p.distinct_backends((117,STAMP,TAG),(118,STAMP,TAG+"-verify"),TAG))
        for bad in ("2026-12-26 17:00:00+00:00",STAMP.replace("+00:00",".0000001+00:00"),STAMP.replace("+00:00","+01:00")):
            self.code("identity_invalid",p.validate_identity,(117,bad,TAG),TAG)

    def test_101_worker_refuses_same_identity_before_absence_query(self):
        c=Fake(tag=TAG+"-verify",pid=117); notify=Mock()
        r=p.session_work("verify",TAG,PW,"/ca",FP,-1,(117,STAMP.replace("+00:00","Z"),TAG),
            notify,"structural",PROV,connector=lambda *a:c)
        self.assertEqual(r["failure"],"identity_invalid"); self.assertTrue(r["closed"])
        self.assertFalse(r["absence_observed"]); notify.assert_not_called()
        self.assertNotIn(p.BEGIN,[q for q,_ in c.calls]); self.assertNotIn(p.ABSENT,[q for q,_ in c.calls])

    def test_101_parent_same_semantic_identity_never_success(self):
        def supervisor(phase,tag,pw,ca,sha,fd,*args):
            result=make_phase(phase,tag,fd)
            if phase=="verify": result["identity"]=(117,STAMP.replace("+00:00",".000000+00:00"),tag+"-verify")
            return result
        with private_folder() as (fd,path,_):
            self.assertFalse(p.execute_collection(PW,"/ca",FP,fd,TAG,"structural",PROV,supervisor=supervisor,evidence=fake_evidence))
            status=json.loads((path/"status.json").read_text())
            self.assertEqual(status["status"],"HOLD"); self.assertFalse(status["exact_backend_absence_verified"])

    def test_101_supervisor_rejects_reused_identity_before_continue(self):
        proc=Mock(pid=999,exitcode=0); proc.is_alive.return_value=False
        ctx=Mock(); ctx.Process.return_value=proc
        with patch.object(p.multiprocessing,"get_context",return_value=ctx),patch.object(p,"send_folder"),              patch.object(p,"send") as send,patch.object(p,"receive",return_value={
                 "kind":"identity","value":[117,STAMP.replace("+00:00","Z"),TAG+"-verify"]}):
            r=p.supervise("verify",TAG,PW,"/ca",FP,-1,(117,STAMP,TAG),"structural",PROV)
        self.assertEqual(r["supervisor_failure"],"identity_invalid"); self.assertFalse(r["continued"])
        self.assertEqual([c.args[1] for c in send.call_args_list],[{"kind":"start"}])

    def test_101_evidence_reap_exception_preserves_primary_and_cleanup(self):
        proc=Mock(pid=999,exitcode=0); proc.is_alive.return_value=False
        ctx=Mock(); ctx.Process.return_value=proc
        with patch.object(p.multiprocessing,"get_context",return_value=ctx),patch.object(p,"send_folder"),              patch.object(p,"receive",return_value={"kind":"failure","code":"inventory_drift"}),              patch.object(p,"stop_worker",side_effect=OSError(PW)):
            with self.assertRaises(p.PhaseFailure) as cm: p.bounded_evidence(-1,"prior")
        self.assertEqual(cm.exception.code,"inventory_drift"); self.assertEqual(cm.exception.cleanup,("cleanup_uncertain",))
        self.assertNotIn(PW,str(cm.exception)); proc.close.assert_called_once()

    def test_101_socket_or_process_close_does_not_override_primary(self):
        for failed in ("socket","process"):
            proc=Mock(pid=999,exitcode=0); proc.is_alive.return_value=False
            ctx=Mock(); ctx.Process.return_value=proc
            parent=Mock(); child=Mock()
            if failed=="socket": parent.close.side_effect=OSError(PW)
            else: proc.close.side_effect=OSError(PW)
            with patch.object(p.multiprocessing,"get_context",return_value=ctx),                  patch.object(p.socket,"socketpair",return_value=(parent,child)),patch.object(p,"send_folder"),                  patch.object(p,"receive",return_value={"kind":"failure","code":"inventory_drift"}):
                with self.assertRaises(p.PhaseFailure) as cm: p.bounded_evidence(-1,"prior")
            self.assertEqual((cm.exception.code,cm.exception.cleanup),("inventory_drift",("cleanup_uncertain",)))
            proc.close.assert_called_once(); child.close.assert_called()

    def test_101_stop_worker_continues_bounded_escalation(self):
        proc=Mock(pid=999,exitcode=-9); proc.is_alive.side_effect=[True,True,True,False]
        proc.terminate.side_effect=PermissionError(PW)
        proc.join.side_effect=[OSError(PW),None,None]
        with patch.object(p.os,"kill",side_effect=OSError(PW)):
            self.code("cleanup_uncertain",p.stop_worker,proc)
        proc.kill.assert_called_once()
        self.assertEqual([c.args for c in proc.join.call_args_list],[(p.STOP_GRACE,)]*3)

    def test_101_bounded_open_closes_received_fd_if_finalization_fails(self):
        proc=Mock(pid=999,exitcode=0); proc.is_alive.return_value=False
        proc.close.side_effect=OSError(PW); ctx=Mock(); ctx.Process.return_value=proc
        with patch.object(p.multiprocessing,"get_context",return_value=ctx),              patch.object(p,"receive_folder",return_value=1234),patch.object(p.os,"close") as close:
            with self.assertRaises(p.PhaseFailure) as cm: p.bounded_open("/synthetic")
        self.assertEqual(cm.exception.code,"cleanup_uncertain"); close.assert_called_once_with(1234)

    def test_101_supervisor_exceptional_cleanup_keeps_outcome(self):
        proc=Mock(pid=999,exitcode=0); proc.is_alive.return_value=False
        proc.close.side_effect=OSError(PW)
        ctx=Mock(); ctx.Process.return_value=proc
        with patch.object(p.multiprocessing,"get_context",return_value=ctx),patch.object(p,"send_folder"), \
             patch.object(p,"send"),patch.object(p,"receive",side_effect=p.Blocked("operator_interrupted")):
            r=p.supervise("collect",TAG,PW,"/ca",FP,-1,None,"structural",PROV)
        self.assertEqual(r["supervisor_failure"],"operator_interrupted")
        self.assertEqual(r["supervisor_cleanup_failures"],["cleanup_uncertain"])
        self.assertFalse(p.eligible_verifier(r))

    def test_101_preconnection_timer_finalization_preserves_primary(self):
        handlers={sig:signal.getsignal(sig) for sig in (signal.SIGALRM,signal.SIGINT,signal.SIGTERM)}
        with patch.object(p.signal,"setitimer",side_effect=[None,OSError(PW)]):
            with self.assertRaises(p.PhaseFailure) as cm:
                with p.preconnection_deadline(1): raise p.Blocked("deadline_exceeded")
        self.assertEqual((cm.exception.code,cm.exception.cleanup),("deadline_exceeded",("cleanup_uncertain",)))
        self.assertEqual(handlers,{sig:signal.getsignal(sig) for sig in handlers})

    def test_101_preconnection_wrappers_preserve_typed_errors(self):
        for code in ("operator_interrupted","deadline_exceeded"):
            with patch.object(p.Path,"resolve",side_effect=p.Blocked(code)):
                self.code(code,p.check_ca,"/synthetic",FP)
            with patch.object(p.os,"geteuid",side_effect=p.Blocked(code)):
                self.code(code,p.check_runtime)



def stub_worker(ch,phase,tag,password,ca,sha,*args):
    fd=p.receive_folder(ch,time.monotonic()+3)
    try:
        deadline=time.monotonic()+3
        if p.receive(ch,deadline)!={"kind":"start"}: return
        p.send(ch,{"kind":"identity","value":[117,STAMP,tag]},deadline)
        if p.receive(ch,deadline)!={"kind":"continue"}: return
        r=p.report_template()
        r.update(connected=True,trusted_identity=True,transaction_attempted=True,rollback_ack_idle=True,
                 closed=True,value=FP,inventory_sha256=FP)
        p.send(ch,{"kind":"report","value":r},deadline)
    finally: os.close(fd); ch.close()
def stub_hang(ch,phase,tag,password,ca,sha,*args):
    fd=p.receive_folder(ch,time.monotonic()+3)
    try:
        signal.signal(signal.SIGINT,signal.SIG_IGN); signal.signal(signal.SIGTERM,signal.SIG_IGN)
        p.receive(ch,time.monotonic()+3); time.sleep(30)
    finally: os.close(fd); ch.close()
def stub_identity_hang(ch,phase,tag,password,ca,sha,*args):
    fd=p.receive_folder(ch,time.monotonic()+3)
    try:
        signal.signal(signal.SIGINT,signal.SIG_IGN); signal.signal(signal.SIGTERM,signal.SIG_IGN)
        deadline=time.monotonic()+3
        p.receive(ch,deadline); p.send(ch,{"kind":"identity","value":[117,STAMP,tag]},deadline)
        p.receive(ch,deadline); time.sleep(30)
    finally: os.close(fd); ch.close()
def stub_bad(ch,phase,tag,password,ca,sha,*args):
    fd=p.receive_folder(ch,time.monotonic()+3)
    try:
        p.receive(ch,time.monotonic()+3); p.send(ch,{"kind":"identity","value":[True,STAMP,"wrong"]},time.monotonic()+3)
    finally: os.close(fd); ch.close()

def stub_evidence_hang(ch,operation,args):
    fd=p.receive_folder(ch,time.monotonic()+3)
    try:
        signal.signal(signal.SIGINT,signal.SIG_IGN); signal.signal(signal.SIGTERM,signal.SIG_IGN)
        time.sleep(30)
    finally: os.close(fd); ch.close()

class WorkerTests(unittest.TestCase):
    def test_ipc_success_and_identity(self):
        with private_folder() as (fd,_,_):
            t=p.supervise("collect",TAG,PW,"/ca",FP,fd,None,"structural",PROV,entry=stub_worker)
            self.assertTrue(p.clean_phase(t)); self.assertEqual(t["identity"],(117,STAMP,TAG))
    def test_bad_identity_no_reconnect(self):
        with private_folder() as (fd,_,_):
            t=p.supervise("collect",TAG,PW,"/ca",FP,fd,None,"structural",PROV,entry=stub_bad)
            self.assertFalse(p.eligible_verifier(t)); self.assertEqual(t["supervisor_failure"],"identity_invalid")
    def test_hung_worker_bounded_and_reaped(self):
        before={x.pid for x in multiprocessing.active_children()}
        with private_folder() as (fd,_,_),patch.object(p,"PHASE_SECONDS",1),patch.object(p,"STOP_GRACE",.15):
            t=p.supervise("collect",TAG,PW,"/ca",FP,fd,None,"structural",PROV,entry=stub_hang)
            self.assertEqual(t["supervisor_failure"],"worker_timeout"); self.assertTrue(t["worker_reaped"])
            self.assertFalse(p.eligible_verifier(t))
        self.assertEqual({x.pid for x in multiprocessing.active_children()},before)
    def test_watchdog_after_identity_preserves_reap_and_allows_only_cleanup(self):
        with private_folder() as (fd,_,_),patch.object(p,"PHASE_SECONDS",1),patch.object(p,"STOP_GRACE",.15):
            t=p.supervise("collect",TAG,PW,"/ca",FP,fd,None,"structural",PROV,entry=stub_identity_hang)
            self.assertEqual(t["supervisor_failure"],"worker_timeout"); self.assertTrue(t["worker_reaped"])
            self.assertTrue(p.eligible_verifier(t)); self.assertIsNone(t["report"])
    def test_bounded_open_root_and_run_uses_descriptor(self):
        with tempfile.TemporaryDirectory(dir=Path.home()) as root:
            rootfd=p.bounded_open(root)
            try:
                fd=p.bounded_open(rootfd,TAG,create=True)
                try: self.assertEqual(p.private_write(fd,"status.json",{"safe":True}),p.read_private_digest(fd,"status.json"))
                finally: os.close(fd)
            finally: os.close(rootfd)
    def test_evidence_worker_timeout_reaped_without_receipt(self):
        before={x.pid for x in multiprocessing.active_children()}
        with private_folder() as (fd,_,_),patch.object(p,"EVIDENCE_SECONDS",1),patch.object(p,"STOP_GRACE",.15):
            with self.assertRaisesRegex(p.Blocked,"evidence_failed"):
                p.bounded_evidence(fd,"status",{"safe":True},entry=stub_evidence_hang)
            with self.assertRaises(FileNotFoundError):
                os.stat("status.json",dir_fd=fd)
        self.assertEqual({x.pid for x in multiprocessing.active_children()},before)
    def test_evidence_worker_digest_and_status(self):
        with private_folder() as (fd,_,_):
            digest=p.private_write(fd,"metadata.private.json",{"x":1})
            self.assertEqual(p.bounded_evidence(fd,"digest"),digest)
            self.assertEqual(p.bounded_evidence(fd,"status",{"x":2}),p.read_private_digest(fd,"status.json"))

if __name__=="__main__": unittest.main()
