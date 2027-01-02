"""Offline stdlib fixtures only. Every connection is fake; local IPC workers
are harmless. No database driver, integration harness, Docker or SQL execution."""
import contextlib
from copy import deepcopy
import io
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import signal
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS
from unittest.mock import patch, Mock

import dev_readonly_preflight as p

TAG="hg-preflight128-"+"a"*32
STAMP="2026-12-26T17:00:00+00:00"
FP="b"*64
PW="synthetic-not-a-real-credential"
PROFILE_ARGS=["--confirmed-provider-version-mapping","--confirmed-no-login-event-or-startup-hooks",
              "--confirmed-replication-collation-baseline"]
# Fixed synthetic facts, never credentials or actual DEV metadata.
FIXTURE_DATABASE=dict(oid=500,owner=1,has_login_event=False,locale_provider="c",
    collate="C",ctype="C",locale=None,icu_rules=None,coll_version=None,
    default_collation_oid=100,default_collation_name="default",default_collation_namespace=11,
    default_collation_owner=10,default_collation_provider="d")
FIXTURE_PRELOAD=[{"shared":"","session":"","local":""}]
PROFILE_KW=dict(reported_provider_version="17.12.0.002",provider_mapping_reviewed=True,
    startup_hooks_reviewed=True,replication_collation_reviewed=True,
    locale_sha=p.locale_digest(FIXTURE_DATABASE),preload_sha=p.sha(FIXTURE_PRELOAD))
# A fresh, synthetic operator receipt only. No real project evidence or access.
NOW=p.utc_now()
STARTUP=p.startup_receipt_payload("a"*40,p.source_digest(),"sha256:"+FP,FP,FP,
    PROFILE_KW["locale_sha"],PROFILE_KW["preload_sha"],database_oid=500,
    login_event_flag=False,login_evidence_sha="c"*64,quiet_evidence_sha="d"*64,
    observed_at=(NOW-timedelta(seconds=1)).isoformat(),
    quiet_start=(NOW-timedelta(seconds=5)).isoformat(),quiet_end=(NOW+timedelta(minutes=45)).isoformat())
STARTUP_RECORDS={kind:p.startup_evidence_record(STARTUP,kind) for kind in ("login","quiet")}
STARTUP.update(login_flag_evidence_sha256=p.sha(STARTUP_RECORDS["login"]),
               quiet_window_evidence_sha256=p.sha(STARTUP_RECORDS["quiet"]))
PROFILE_KW.update(startup_receipt=STARTUP,startup_receipt_sha=p.sha(STARTUP),
                  startup_evidence_records=STARTUP_RECORDS)
PROV=p.provenance("a"*40,p.source_digest(),"sha256:"+FP,FP,170012,FP,**PROFILE_KW)
DEFINITION_TEXT="fixture definition"
DEFINITION_PAYLOAD=json.dumps([DEFINITION_TEXT,1,['search_path=""'],["postgres=X*/postgres"]],ensure_ascii=False)
DEFINITION_FP=hashlib.sha256(DEFINITION_PAYLOAD.encode("utf-8")).hexdigest()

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
    d["roles"].append(record("roles",oid=10,name="bootstrap_fixture",super=True,schema_usage=True,rpc_execute=True,
        rpc_grant=True,schema_usage_grant=True,schema_create=True,schema_create_grant=True))
    d["roles"].append(record("roles",oid=16020,name="unprivileged_fixture",schema_usage=True))
    d["roles"].append(record("roles",oid=6337,name="pg_maintain",inherit=True,schema_usage=True))
    d["namespaces"]=[record("namespaces",oid=oid,name=name,owner=10 if name=="pg_catalog" else 1)
                     for name,oid in ns.items()]
    d["languages"]=[record("languages",oid=12,name="internal",owner=10,validator=2246),
                    record("languages",oid=13,name="c",owner=10,validator=2247),
                    record("languages",oid=14,name="sql",trusted=True,owner=10,validator=2248),
                    record("languages",oid=16390,name="plpgsql",procedural=True,trusted=True,handler=16391,
                           inline=16392,validator=16393,owner=1)]
    d["database"]=[record("database",**FIXTURE_DATABASE)]
    d["server_version"]=[record("server_version",version=170012)]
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
        oid=r["oid"]; superuser=r["super"]; reader=r["name"]=="pg_read_all_data"; writer=r["name"]=="pg_write_all_data"
        for t in p.TABLES:
            d["table_rights"].append(record("table_rights",relation=t,role=oid,
                usage=superuser or reader or writer or t.startswith("public."),create=superuser,
                select=superuser or reader,insert=superuser or writer,update=superuser or writer,delete=superuser or writer,
                truncate=superuser,references=superuser,trigger=superuser,maintain=superuser or oid==6337,
                usage_grant=superuser or oid==1,create_grant=superuser or oid==1,
                **{k+"_grant":superuser or oid==1 for k in p.TABLE_PRIVS}))
        for c in d["columns"]:
            d["column_rights"].append(record("column_rights",relation=c["relation"],role=oid,column=c["number"],
                select=superuser or reader,insert=superuser or writer,update=superuser or writer,references=superuser,
                **{k+"_grant":superuser or oid==1 for k in p.COLUMN_PRIVS}))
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
        has_sql_body=r["raw_sql_body"] is not None,has_arg_defaults=r["raw_defaults"] is not None) for r in d["routines"]]
    for oid,name,ret,args,strict in ((16391,"plpgsql_call_handler",2280,"",False),
                (16392,"plpgsql_inline_handler",2278,"2281",True),(16393,"plpgsql_validator",2278,"26",True)):
        d["routine_catalog"].append(record("routine_catalog",oid=oid,schema="pg_catalog",name=name,
            namespace=11,owner=10,language="c",language_oid=13,kind="f",return_oid=ret,args=args,
            nargs=len(args.split()),strict=strict,has_binary=True,standard_plpgsql_symbol=True,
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
    next(t for t in d["types"] if t["oid"]==2275).update(receive=2500,send=2501)
    for rid,name,arg,ret in ((2500,"cstring_recv",2281,2275),(2501,"cstring_send",2275,17),
                              (2246,"fmgr_internal_validator",26,2278)):
        d["routine_catalog"].append(record("routine_catalog",oid=rid,schema="pg_catalog",name=name,
            owner=10,language="internal",kind="f",return_oid=ret,args=str(arg),internal_source=name,
            namespace=11,language_oid=12,strict=True,parallel="s",volatility="s",nargs=1,cost="1",rows="0"))
    d["types"].append(record("types",oid=2279,schema="pg_catalog",name="trigger",kind="p",
        namespace=11,owner=10,defined=True,category="P",length="4",byval=True))
    d["types"].append(record("types",oid=2280,schema="pg_catalog",name="language_handler",kind="p",
        namespace=11,owner=10,defined=True,category="P",length="4",byval=True,input=2302,output=2303))
    for oid,name,ret,args,strict in ((2302,"language_handler_in",2280,"2275",False),
                                    (2303,"language_handler_out",2275,"2280",True)):
        d["routine_catalog"].append(record("routine_catalog",oid=oid,schema="pg_catalog",name=name,
            namespace=11,owner=10,language="internal",language_oid=12,kind="f",return_oid=ret,args=args,
            nargs=1,strict=strict,internal_source=name,parallel="s",volatility="i",cost="1",rows="0"))
    # Independently spelled out PostgreSQL 17 datatype/I/O fixture facts.
    for oid,name,kind,category,length,byval,inp,out,recv,send in (
            (2278,"void","p","P","4",True,2298,2299,3120,3121),
            (2281,"internal","p","P","8",True,2304,2305,0,0),
            (26,"oid","b","N","4",True,1798,1799,2418,2419),
            (17,"bytea","b","U","-1",False,1244,31,2412,2413)):
        d["types"].append(record("types",oid=oid,schema="pg_catalog",name=name,kind=kind,
            category=category,length=length,byval=byval,input=inp,output=out,receive=recv,send=send,
            namespace=11,owner=10,defined=True))
    for rid,name,arg,ret,strict in (
            (2298,"void_in",2275,2278,True),(2299,"void_out",2278,2275,True),
            (3120,"void_recv",2281,2278,True),(3121,"void_send",2278,17,True),
            (2304,"internal_in",2275,2281,False),(2305,"internal_out",2281,2275,True),
            (1798,"oidin",2275,26,True),(1799,"oidout",26,2275,True),
            (2418,"oidrecv",2281,26,True),(2419,"oidsend",26,17,True),
            (1244,"byteain",2275,17,True),(31,"byteaout",17,2275,True),
            (2412,"bytearecv",2281,17,True),(2413,"byteasend",17,17,True)):
        d["routine_catalog"].append(record("routine_catalog",oid=rid,schema="pg_catalog",name=name,
            namespace=11,owner=10,language="internal",language_oid=12,kind="f",return_oid=ret,args=str(arg),
            nargs=1,strict=strict,internal_source=name,parallel="s",volatility="i",cost="1",rows="0"))
    d["extensions"]=[record("extensions",oid=16389,name="plpgsql",version="1.0",schema="pg_catalog",owner=1,namespace=11)]
    d["casts"]=[record("casts",oid=125,source=20,target=25,method="i")]
    d["catalog_ids"]=[record("catalog_ids",name=n,oid=i) for n,i in sorted(p.CATALOG_OIDS.items())]
    ids={r["name"]:r["oid"] for r in d["catalog_ids"]}
    d["dependencies"]=[record("dependencies",**{"class":ids["pg_class"],"object":100,
        "refclass":ids["pg_type"],"refobject":20,"kind":"n"}),
        record("dependencies",**{"class":ids["pg_class"],"object":200,
        "refclass":ids["pg_class"],"refobject":rel_ids["app_private.permission_audit_events"],"refsub":1,"kind":"i"}),
        record("dependencies",**{"class":ids["pg_class"],"object":300,
        "refclass":ids["pg_class"],"refobject":100,"refsub":1,"kind":"a"})]
    for cl,obj,rc,ro,kind in [
            (ids["pg_language"],16390,ids["pg_extension"],16389,"e"),
            *((ids["pg_language"],16390,ids["pg_proc"],oid,"n") for oid in (16391,16392,16393)),
            *((ids["pg_proc"],oid,ids["pg_extension"],16389,"e") for oid in (16391,16392,16393))]:
        d["dependencies"].insert(0,record("dependencies",**{"class":cl,"object":obj,
            "refclass":rc,"refobject":ro,"kind":kind}))
    d["preload"]=deepcopy(FIXTURE_PRELOAD)
    return recount(d)

def add_dep(d,cl,obj,rc,ro,kind,refsub=0):
    d["dependencies"].append(record("dependencies",**{"class":p.CATALOG_OIDS[cl],"object":obj,
        "refclass":p.CATALOG_OIDS[rc],"refobject":ro,"refsub":refsub,"kind":kind}))

def add_builtin_trigger(d,oid,name):
    if any(r["oid"]==oid for r in d["routine_catalog"]): return
    r=record("routines",oid=oid,schema="pg_catalog",name=name,owner=10,kind="f",
        language="internal",language_oid=12,namespace=11,args="",return_oid=2279,raw_source=name,
        strict=True,volatility="v",parallel="s",cost="1",rows="0")
    d["routines"].append(r)
    d["routine_catalog"].append(record("routine_catalog",**r,internal_source=name))

def add_fk(d,*,external=False,reverse=False,self_fk=False,delete_action="a",update_action="a",deferred=False):
    ref=9999 if external and not reverse else 100
    rel=9999 if reverse else 100 if self_fk else 101
    idx=301 if external and not reverse else 300
    if external or reverse:
        d["relation_catalog"].append(record("relation_catalog",oid=9999,schema="public",name="extra",
            kind="r",persistence="p",owner=1,namespace=2200))
        d["dependency_columns"].append(record("dependency_columns",relation=9999,column=1,type=20,identity=""))
        if idx==301:
            d["relation_catalog"].append(record("relation_catalog",oid=idx,schema="public",name="extra_idx",
                kind="i",persistence="p",owner=1,namespace=2200))
            d["index_catalog"].append(record("index_catalog",oid=idx,relation=ref,valid=True,ready=True,
                unique=True,columns="1",keys=1,attributes=1,live=True))
    c=record("constraints",oid=910,relation=rel,referenced=ref,kind="f",
        columns="{1}",referenced_columns="{1}",index_oid=idx,validated=True,
        update_action=update_action,delete_action=delete_action,deferrable=deferred,deferred=deferred)
    d["constraints"].append(c)
    names={r["oid"]:r["name"] for r in d["relations"]}
    # Explicit expected catalog facts, independent of the collector's helper.
    actions={"a":(1654,1655,"noaction"),"r":(1648,1649,"restrict"),"c":(1646,1647,"cascade"),
             "n":(1650,1651,"setnull"),"d":(1652,1653,"setdefault")}
    dl,_,dn=actions[delete_action]; _,up,un=actions[update_action]
    spec=((rel,ref,5,1644,"RI_FKey_check_ins",deferred),
          (rel,ref,17,1645,"RI_FKey_check_upd",deferred),
          (ref,rel,9,dl,"RI_FKey_"+dn+"_del",deferred and delete_action=="a"),
          (ref,rel,17,up,"RI_FKey_"+un+"_upd",deferred and update_action=="a"))
    for i,(attached,opposite,event,proc,name,deferrable) in enumerate(spec,911):
        if attached in names:
            add_builtin_trigger(d,proc,name)
            d["triggers"].append(record("triggers",oid=i,relation=names[attached],function=proc,
                constraint_relation=opposite,constraint_oid=910,index_oid=idx,internal=True,type=event,
                columns="",args="",deferrable=deferrable,deferred=deferrable,enabled="O"))
        add_dep(d,"pg_trigger",i,"pg_constraint",910,"i")
    add_dep(d,"pg_constraint",910,"pg_class",idx,"n")
    add_dep(d,"pg_constraint",910,"pg_class",rel,"a",1)
    add_dep(d,"pg_constraint",910,"pg_class",ref,"n",1)
    return recount(d)

class Cursor:
    def __init__(self,rows=(),status="SELECT"): self.rows=rows; self.statusmessage=status
    def fetchmany(self,n): return list(self.rows[:n])

class Fake:
    def __init__(self,tag=TAG,data=None,pid=117):
        self.autocommit=True; self.closed=False
        self.info=NS(host=p.HOST,port=5432,dbname="postgres",user="postgres",transaction_status=0,
                     server_version=170012,backend_pid=pid)
        self.pgconn=NS(ssl_in_use=True); self.tag=tag; self.calls=[]
        self.data=fixture() if data is None else data
        self.readonly="on"; self.tx_readonly="on"; self.tx_isolation="repeatable read"
        self.fail_sql=None; self.rollback_ack=True; self.rollback_idle=True; self.close_ok=True
        self.event_triggers="on"; self.transaction_timeout=None; self.tx_timeout=None
        self.definition_payload=DEFINITION_PAYLOAD; self.definition_fp=DEFINITION_FP
        self.absence=[0]
    def execute(self,sql,params=None):
        self.calls.append((sql,params))
        if sql==self.fail_sql: self.info.transaction_status=3; raise RuntimeError(PW)
        if sql==p.SETTINGS:
            limits=("1s","500ms","3s","4s") if self.tag.endswith("-verify") else ("35s","3s","45s","48s")
            if self.transaction_timeout is not None: limits=(*limits[:3],self.transaction_timeout)
            return Cursor([("postgres","postgres","postgres",*limits,self.event_triggers,self.tag,"UTC","ISO, YMD",
                            "pg_catalog",self.readonly,self.readonly,str(self.info.server_version))])
        if sql==p.IDENTITY: return Cursor([(self.info.backend_pid,datetime.fromisoformat(STAMP),self.tag)])
        if sql==p.BEGIN: self.info.transaction_status=2; return Cursor(status="BEGIN")
        if sql==p.TX_STATE:
            limits=("1s","500ms","3s","4s") if self.tag.endswith("-verify") else ("35s","3s","45s","48s")
            if self.tx_timeout is not None: limits=(*limits[:3],self.tx_timeout)
            return Cursor([(self.tx_readonly,self.tx_isolation,"postgres","postgres",*limits,
                self.event_triggers,str(self.info.server_version),self.readonly,"pg_catalog")])
        if sql==p.ROLLBACK:
            if self.rollback_idle: self.info.transaction_status=0
            return Cursor(status="ROLLBACK" if self.rollback_ack else "UNKNOWN")
        if sql==p.ABSENT: return Cursor([(self.absence.pop(0) if len(self.absence)>1 else self.absence[0],)])
        if sql==p.DEFINITION_QUERIES["rpc_definition"].sql: return Cursor([(12,DEFINITION_TEXT,self.definition_fp,1,self.data["rpc"][0]["config"],self.data["rpc"][0]["raw_acl"],self.definition_payload)])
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
                p.connect(tag,PW,"/ca",FP,PROV)
                args,kw=driver.connect.call_args
                self.assertFalse(args)
                self.assertEqual((kw["host"],kw["port"],kw["dbname"],kw["user"]),(p.HOST,5432,"postgres","postgres"))
                self.assertEqual((kw["sslmode"],kw["gssencmode"],kw["sslcertmode"]),("verify-full","disable","disable"))
                self.assertEqual(kw["options"],opts); self.assertNotIn("hostaddr",kw)
    def test_connection_error_sanitized(self):
        driver=NS(connect=Mock(side_effect=RuntimeError(PW)))
        with patch.object(p,"check_environment"),patch.object(p,"check_runtime",return_value=driver),patch.object(p,"check_ca",return_value="/safe"):
            self.code("connection_failed",p.connect,TAG,PW,"/ca",FP,PROV)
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
        self.code("result_limit",p.validated_rows,[(1,"a"*(p.MAX_FIELD_BYTES+1),"v","s",1,11,False)],p.QUERIES["extensions"])
    def test_structural_pass_and_no_definition(self):
        c=Fake(); p.start_readonly(c); result=p.collect_catalogs(c,prov=PROV)
        self.assertEqual(result["inventory_sha256"],p.inventory_digest(c.data)); self.assertIsNone(result["definition"])
        self.assertEqual(result["analysis"]["dependencies"]["status"],"INVENTORY_ONLY_NOT_SIDE_EFFECT_CLEARANCE")
        self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
        p.rollback(c)
    def test_definition_requires_exact_digest_and_separate_approval(self):
        for approved,digest,code in ((False,FP,"approval_required"),(True,FP,"inventory_drift")):
            c=Fake(); p.start_readonly(c)
            self.code(code,p.collect_catalogs,c,prov=PROV,stage="definition",approved_digest=digest,approved=approved)
            self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
    def test_definition_exact_allowed_fixture(self):
        c=Fake(); p.start_readonly(c)
        result=p.collect_catalogs(c,prov=PROV,stage="definition",approved_digest=p.inventory_digest(c.data),approved=True)
        self.assertEqual(result["definition"]["fingerprint"],DEFINITION_FP)
        self.assertEqual([q for q,_ in c.calls].count(p.DEFINITION_QUERIES["rpc_definition"].sql),1)
    def test_definition_real_structural_drift_fixture(self):
        d=fixture(); old=p.inventory_digest(d); d["routines"][0]["raw_source"]="different"
        c=Fake(data=d); p.start_readonly(c)
        self.code("inventory_drift",p.collect_catalogs,c,prov=PROV,stage="definition",approved_digest=old,approved=True)
        self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
    def test_arg_name_drift_blocks_before_definition(self):
        d=fixture(); old=p.inventory_digest(d); d["rpc"][0]["arg_names"]="{changed}"
        d["routines"][0]["arg_names"]="{changed}"
        d["routine_catalog"][0]["arg_names"]="{changed}"
        c=Fake(data=d); p.start_readonly(c)
        self.code("inventory_drift",p.collect_catalogs,c,prov=PROV,stage="definition",approved_digest=old,approved=True)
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
            self.code("deparse_unproven",p.collect_catalogs,c,prov=PROV,stage="definition",approved_digest=p.inventory_digest(d),approved=True)
            self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
    def test_rpc_mismatch(self):
        for key,value in (("definer",False),("return_oid",25),("empty_search_path",False),("defaults",4),("strict",True),("args","25"),("sql_body","ast")):
            d=fixture(); d["rpc"][0][key]=value; self.code("rpc_mismatch",p.review_contract,d)
    def test_privilege_early_denial(self):
        for k in ("anon_execute","authenticated_execute","public_execute"):
            d=fixture(); d["rpc"][0][k]=True; c=Fake(data=d); p.start_readonly(c)
            self.code("privilege_exposed",p.collect_catalogs,c,prov=PROV)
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
            if a["relation"].startswith("public."): a["usage"]=a["role"] in (1,8,9,10)
        for r in d["roles"]: r["schema_usage"]=r["super"] or r["name"] in ("postgres","pg_read_all_data","pg_write_all_data")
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
        d["extensions"].append(record("extensions",oid=900,name="synthetic",version="1",schema="public",owner=1,namespace=2200))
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
            self.code("provenance_mismatch",p.validate_prior,fd,TAG,digest,md,sd,{"other":"value"})
    def test_provenance_source_mismatch(self):
        self.code("provenance_mismatch",p.provenance,"a"*40,FP,"sha256:"+FP,FP,170012,FP,**PROFILE_KW)
        a=p.provenance("a"*40,p.source_digest(),"sha256:"+FP,FP,170012,FP,**PROFILE_KW)
        self.assertEqual(a["query_inventory_sha256"],p.query_digest())
    def test_exact_absence_fresh_tx_and_no_tag_only(self):
        c=Fake(tag=TAG+"-verify"); c.absence=[1,0]
        p.verify_absence(c,TAG,(117,STAMP,TAG),prov=PROV,sleep=lambda _:None)
        self.assertEqual([a for q,a in c.calls if q==p.ABSENT],[(TAG,117,STAMP)]*2)
        self.assertEqual(sum(q==p.ROLLBACK for q,_ in c.calls),2)
        self.code("identity_invalid",p.verify_absence,Fake(),TAG,None,prov=PROV)
    def test_absence_late_result_rejected(self):
        c=Fake(tag=TAG+"-verify"); ticks=iter([0.,0.,0.,9.])
        self.code("deadline_exceeded",p.verify_absence,c,TAG,(117,STAMP,TAG),prov=PROV,clock=lambda:next(ticks))
        self.assertEqual(c.calls[-1][0],p.ROLLBACK)
    def test_absence_query_error_retains_cleanup(self):
        c=Fake(tag=TAG+"-verify"); c.fail_sql=p.ABSENT; c.rollback_ack=False
        with self.assertRaises(p.PhaseFailure) as cm: p.verify_absence(c,TAG,(117,STAMP,TAG),prov=PROV)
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
        c=Fake(); old=p.inventory_digest(c.data); c.info.server_version=170013
        c.data["server_version"][0]["version"]=170013
        self.code("unsupported_server",p.collect_catalogs,c,prov=PROV,stage="definition",approved_digest=old,approved=True)
        self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])
        c=Fake(); c.info.server_version=170013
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
        self.code(code,p.collect_catalogs,c,prov=PROV,stage="definition",approved_digest=p.inventory_digest(d),approved=True)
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
        p.review_contract(add_fk(fixture(),self_fk=True))
        p.review_contract(add_fk(fixture(),reverse=True))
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
        add_dep(d,"pg_constraint",912,"pg_class",100,"a",1)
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
        with patch.object(p.multiprocessing,"get_context",return_value=ctx),patch.object(p,"send_folder"),              patch.object(p,"receive",return_value={"kind":"failure","code":"inventory_drift","cleanup":[]}),              patch.object(p,"stop_worker",side_effect=OSError(PW)):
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
            with patch.object(p.multiprocessing,"get_context",return_value=ctx),                  patch.object(p.socket,"socketpair",return_value=(parent,child)),patch.object(p,"send_folder"),                  patch.object(p,"receive",return_value={"kind":"failure","code":"inventory_drift","cleanup":[]}):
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
        with patch.object(p.multiprocessing,"get_context",return_value=ctx),              patch.object(p,"receive_folder",return_value=1234),patch.object(p,"receive",return_value={"kind":"result","value":"descriptor_closed"}),patch.object(p.os,"close") as close:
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



class Step103Tests(unittest.TestCase):
    code=Tests.code
    assert_definition_denied=Step101Tests.assert_definition_denied

    def test_103_language_handler_flags_exact(self):
        for key,value in (("definer",True),("strict",True),("variadic",25),("defaults",4),
                          ("has_arg_defaults",True),("set_return",True),("volatility","s"),("parallel","s"),
                          ("support",1644),("leakproof",True),("all_args","{25}"),("modes","{i}"),
                          ("config","{}"),("transforms","{25}"),("arg_names","{x}"),("cost","9"),
                          ("rows","1"),("standard_plpgsql_symbol",False),("has_binary",False),("owner",7)):
            with self.subTest(key=key):
                d=fixture(); next(r for r in d["routine_catalog"] if r["oid"]==16391)[key]=value
                self.assert_definition_denied(d,"rpc_mismatch")

    def test_103_handler_return_type_and_io_anchors(self):
        for key,value in (("name","other"),("defined",False),("input",2292),("output",2293),
                          ("category","U"),("byval",False),("length","8"),("receive",2302),("owner",1)):
            with self.subTest(key=key):
                d=fixture(); next(t for t in d["types"] if t["oid"]==2280)[key]=value
                self.assert_definition_denied(d,"rpc_mismatch")
        d=fixture(); d["types"]=[t for t in d["types"] if t["oid"]!=2280]
        self.assert_definition_denied(d,"rpc_mismatch")
        for oid in (2302,2303):
            d=fixture(); next(r for r in d["routine_catalog"] if r["oid"]==oid)["internal_source"]="changed"
            self.assert_definition_denied(d,"rpc_mismatch")

    def test_103_inline_validator_and_extension_catalog(self):
        for oid in (16392,16393):
            d=fixture(); next(r for r in d["routine_catalog"] if r["oid"]==oid)["standard_plpgsql_symbol"]=False
            self.assert_definition_denied(d,"rpc_mismatch")
        for key,value in (("schema","public"),("version","2"),("owner",7),("relocatable",True)):
            d=fixture(); d["extensions"][0][key]=value
            self.assert_definition_denied(d,"rpc_mismatch")
        d=fixture(); d["languages"][-1]["validator"]=16392
        self.assert_definition_denied(d,"rpc_mismatch")
        d=fixture(); d["languages"][1]["validator"]=2246
        self.assert_definition_denied(d,"rpc_mismatch")

    def test_103_language_extension_and_shared_dependency_must_match(self):
        d=fixture(); dep=p.review_contract(d)["dependencies"]; c=p.CATALOG_OIDS
        self.assertIn((c["pg_language"],16390),map(tuple,dep["reachable_oid_pairs"]))
        self.assertIn(16389,dep["reachable_extension_oids"])
        self.assertTrue({16391,16392,16393}<=set(dep["additional_routines"]))
        self.assertIn(2280,dep["reachable_types"])
        for cl,oid,kind in ((c["pg_language"],16390,"n"),(c["pg_language"],16390,"e"),
                            (c["pg_proc"],16391,"e"),(c["pg_proc"],16392,"e"),(c["pg_proc"],16393,"e")):
            d=fixture(); edge=next(e for e in d["dependencies"] if (e["class"],e["object"],e["kind"])==(cl,oid,kind))
            d["dependencies"].remove(edge)
            self.assert_definition_denied(d,"rpc_mismatch")
        d=fixture(); d["extensions"][0]["owner"]=d["languages"][-1]["owner"]=16020
        self.assert_definition_denied(d,"rpc_mismatch")
        for cl,oid in ((c["pg_extension"],16389),(c["pg_language"],16390)):
            d["shared_dependencies"].append(record("shared_dependencies",database=500,**{"class":cl},
                object=oid,refclass=c["pg_authid"],refobject=16020,kind="o"))
        p.review_contract(recount(d))
        d["shared_dependencies"][-1]["refobject"]=7
        self.assert_definition_denied(d,"rpc_mismatch")

    def test_103_ordinary_index_every_direct_column_and_include(self):
        d=fixture()
        d["index_catalog"][0].update(columns="1 2",keys=1,attributes=2)
        d["indexes"][0].update(columns="1 2",collations="0")
        self.assert_definition_denied(d,"dependency_unresolved")
        add_dep(d,"pg_class",300,"pg_class",100,"a",2)
        p.review_contract(recount(d))
        # Extra expression/predicate dependencies on valid columns permitted.
        d["index_catalog"][0].update(columns="1 0",keys=2,attributes=2)
        d["indexes"][0].update(columns="1 0",raw_expression="opaque",collations="0 0")
        p.review_contract(recount(d))
        d["dependencies"][-1]["refsub"]=999
        self.assert_definition_denied(d,"dependency_unresolved")

    def test_103_expression_only_index_requires_whole_relation_edge(self):
        d=fixture(); d["indexes"][0].update(columns="0",raw_expression="opaque")
        d["index_catalog"][0]["columns"]="0"
        self.assert_definition_denied(d,"dependency_unresolved")
        add_dep(d,"pg_class",300,"pg_class",100,"a")
        p.review_contract(recount(d))

    def test_103_fk_exact_four_scoped_triggers_or_two_offscope(self):
        for kw,count in (({},4),({"self_fk":True},4),({"external":True},2),({"reverse":True},2)):
            with self.subTest(kw=kw):
                d=add_fk(fixture(),**kw); self.assertEqual(len(d["triggers"]),count)
                dep=p.review_contract(d)["dependencies"]
                self.assertEqual(dep["external_fk_trigger_metadata_unresolved"],[(910,9999)] if count==2 else [])
                for t in list(d["triggers"]):
                    changed=deepcopy(d); changed["triggers"].remove(t)
                    self.assert_definition_denied(changed,"dependency_unresolved")
        d=add_fk(fixture()); d["triggers"]=[]
        self.assert_definition_denied(d,"dependency_unresolved")

    def test_103_fk_action_event_flags_and_identity(self):
        for action in ("a","r","c","n","d"):
            d=add_fk(fixture(),delete_action=action,update_action=action,deferred=True)
            p.review_contract(d)
        for key,value in (("type",17),("function",1645),("deferrable",False),("deferred",False),
                          ("columns","1"),("args","00"),("raw_condition","opaque")):
            d=add_fk(fixture(),deferred=True); d["triggers"][0][key]=value
            self.assert_definition_denied(d,"dependency_unresolved")
        d=add_fk(fixture(),delete_action="c"); d["constraints"][0]["delete_action"]="n"
        self.assert_definition_denied(d,"dependency_unresolved")
        d=add_fk(fixture()); next(r for r in d["routine_catalog"] if r["oid"]==1644)["internal_source"]="changed"
        self.assert_definition_denied(d,"dependency_unresolved")

    def test_103_fk_trigger_internal_edges_exact(self):
        for key,value in (("kind","n"),("refsub",1),("sub",1),("refobject",99999)):
            d=add_fk(fixture()); next(e for e in d["dependencies"] if e["object"]==911)[key]=value
            self.assert_definition_denied(d,"dependency_unresolved")
        d=add_fk(fixture(),external=True)
        d["dependencies"]=[e for e in d["dependencies"] if e["object"]!=914]
        self.assert_definition_denied(d,"dependency_unresolved")
        d=add_fk(fixture()); add_dep(d,"pg_trigger",999,"pg_constraint",910,"i")
        self.assert_definition_denied(d,"dependency_unresolved")

    def test_103_ordinary_trigger_independent_function_table_and_column_edges(self):
        d=fixture()
        r=record("routines",oid=16400,schema="public",name="ordinary_fixture",owner=1,kind="f",
            language="sql",language_oid=14,namespace=2200,args="",return_oid=2279,raw_source="opaque",
            volatility="v",parallel="u",cost="100",rows="0")
        d["routines"].append(r); d["routine_catalog"].append(record("routine_catalog",**r))
        d["triggers"].append(record("triggers",oid=921,relation=p.TABLES[0],function=16400,type=17,
            columns="1",args="",enabled="O"))
        add_dep(d,"pg_trigger",921,"pg_proc",16400,"n")
        add_dep(d,"pg_trigger",921,"pg_class",100,"a")
        add_dep(d,"pg_trigger",921,"pg_class",100,"n",1)
        p.review_contract(recount(d))
        for edge in d["dependencies"][-3:]:
            changed=deepcopy(d); changed["dependencies"].remove(edge)
            self.assert_definition_denied(changed,"dependency_unresolved")
        changed=deepcopy(d); changed["triggers"]=[]
        self.assert_definition_denied(changed,"dependency_unresolved")
        for cl,rc,obj,ro,kind in (("pg_trigger","pg_constraint",921,9999,"i"),
                ("pg_constraint","pg_trigger",9999,921,"i"),("pg_trigger","pg_proc",921,13,"n")):
            changed=deepcopy(d); add_dep(changed,cl,obj,rc,ro,kind)
            self.assert_definition_denied(changed,"dependency_unresolved")

    def test_103_relabelled_internal_trigger_and_user_constraint_rejected(self):
        d=add_fk(fixture())
        d["triggers"][0].update(internal=False,constraint_oid=0,index_oid=0,constraint_relation=0)
        add_dep(d,"pg_trigger",911,"pg_class",101,"a")
        self.assert_definition_denied(d,"dependency_unresolved")
        d=fixture(); d["constraints"].append(record("constraints",oid=919,kind="t",relation=100))
        self.assert_definition_denied(d,"dependency_unresolved")

    def test_103_deferrable_unique_recheck_complete(self):
        d=fixture(); d["dependencies"]=[e for e in d["dependencies"] if e["object"]!=300]
        d["constraints"].append(record("constraints",oid=919,kind="u",relation=100,columns="{1}",
            index_oid=300,deferrable=True,deferred=True))
        add_dep(d,"pg_class",300,"pg_constraint",919,"i")
        add_dep(d,"pg_constraint",919,"pg_class",100,"a",1)
        add_builtin_trigger(d,1250,"unique_key_recheck")
        d["triggers"].append(record("triggers",oid=920,relation=p.TABLES[0],function=1250,type=21,
            constraint_oid=919,index_oid=300,internal=True,deferrable=True,deferred=True,columns="",args="",enabled="O"))
        add_dep(d,"pg_trigger",920,"pg_constraint",919,"i")
        p.review_contract(recount(d))
        d["triggers"].clear()
        self.assert_definition_denied(d,"dependency_unresolved")

    def test_103_malformed_descriptor_packet_closes_all_independently(self):
        for flags in (0,p.socket.MSG_CTRUNC):
            ch=Mock()
            ch.recvmsg.return_value=(b"FD",[(p.socket.SOL_SOCKET,p.socket.SCM_RIGHTS,p.array.array("i",[123,124]).tobytes())],flags,None)
            with patch.object(p.os,"close",side_effect=[OSError(PW),None]) as close:
                with self.assertRaises(p.PhaseFailure) as cm: p.receive_folder(ch,time.monotonic()+1)
            self.assertEqual((cm.exception.code,cm.exception.cleanup),("worker_protocol",("cleanup_uncertain",)))
            self.assertEqual([call.args for call in close.call_args_list],[(123,),(124,)])
            self.assertNotIn(PW,str(cm.exception))

    def test_103_descriptor_verification_failure_retained(self):
        ch=Mock(); ch.recvmsg.return_value=(b"FD",[(p.socket.SOL_SOCKET,p.socket.SCM_RIGHTS,p.array.array("i",[123]).tobytes())],0,None)
        with patch.object(p,"check_dir",side_effect=p.Blocked("evidence_failed")),patch.object(p.os,"close",side_effect=OSError(PW)) as close:
            with self.assertRaises(p.PhaseFailure) as cm: p.receive_folder(ch,time.monotonic()+1)
        self.assertEqual((cm.exception.code,cm.exception.cleanup),("evidence_failed",("cleanup_uncertain",)))
        close.assert_called_once_with(123)

    def test_103_worker_and_evidence_transfer_cleanup_report(self):
        exc=p.PhaseFailure("worker_protocol",("cleanup_uncertain",))
        for worker,args in ((p.worker,("collect",TAG,PW,"/ca",FP,None,"structural",PROV,None,False)),
                            (p.evidence_worker,("digest",None)),
                            (p.open_folder_worker,(None,TAG,True))):
            with patch.object(p,"receive_folder",side_effect=exc),patch.object(p,"send") as send,patch.object(p,"connect",side_effect=AssertionError):
                worker(Mock(),*args)
            msg=send.call_args.args[1]
            if msg["kind"]=="report":
                self.assertEqual(msg["value"]["failure"],"worker_protocol")
                self.assertEqual(msg["value"]["cleanup_failures"],["cleanup_uncertain"])
            else: self.assertEqual(msg,{"kind":"failure","code":"worker_protocol","cleanup":["cleanup_uncertain"]})

    def test_103_evidence_final_fd_close_invalidates_result(self):
        with patch.object(p,"receive_folder",return_value=123),patch.object(p,"read_private_digest",return_value=FP),                 patch.object(p.os,"close",side_effect=OSError(PW)),patch.object(p,"send") as send:
            p.evidence_worker(Mock(),"digest",None)
        self.assertEqual(send.call_args.args[1],{"kind":"failure","code":"cleanup_uncertain","cleanup":["cleanup_uncertain"]})
        proc=Mock(pid=999,exitcode=0); proc.is_alive.return_value=False
        ctx=Mock(); ctx.Process.return_value=proc
        with patch.object(p.multiprocessing,"get_context",return_value=ctx),patch.object(p,"send_folder"),                 patch.object(p,"receive",return_value={"kind":"failure","code":"inventory_drift","cleanup":["cleanup_uncertain"]}):
            with self.assertRaises(p.PhaseFailure) as cm: p.bounded_evidence(-1,"prior")
        self.assertEqual((cm.exception.code,cm.exception.cleanup),("inventory_drift",("cleanup_uncertain",)))

    def test_103_open_worker_failure_packet_and_close_failure(self):
        failure={"kind":"failure","code":"evidence_failed","cleanup":["cleanup_uncertain"]}
        ch=Mock(); ch.recvmsg.return_value=(p.canon(failure),[],0,None)
        with self.assertRaises(p.PhaseFailure) as cm: p.receive_folder(ch,time.monotonic()+1,verify=False,allow_failure=True)
        self.assertEqual((cm.exception.code,cm.exception.cleanup),("evidence_failed",("cleanup_uncertain",)))
        with patch.object(p,"receive_folder",return_value=123),patch.object(p,"run_folder",return_value=124),                 patch.object(p,"send_folder"),patch.object(p,"send") as send,                 patch.object(p.os,"close",side_effect=[OSError(PW),None]) as close:
            p.open_folder_worker(Mock(),None,TAG,True)
        self.assertEqual([c.args for c in close.call_args_list],[(124,),(123,)])
        self.assertEqual(send.call_args.args[1],{"kind":"failure","code":"cleanup_uncertain","cleanup":["cleanup_uncertain"]})

    def test_103_cli_late_interrupt_with_and_without_close_failure(self):
        args=["--stage","structural","--project-id",p.PROJECT,"--separate-readonly-approval",
              "--confirmed-trusted-runtime-and-egress","--confirmed-quiet-window","--confirmed-local-private-storage",
              "--confirmed-structural-server-catalog-safety",*PROFILE_ARGS]
        for sig,fail in ((None,False),(None,True),(signal.SIGINT,False),(signal.SIGTERM,False),
                         (signal.SIGINT,True),(signal.SIGTERM,True)):
            with self.subTest(sig=sig,fail=fail):
                out,err=io.StringIO(),io.StringIO(); closed=[]
                def execute(*a,receipt_sink,**kw):
                    receipt_sink(FP); return True
                def close(fd):
                    closed.append(fd)
                    self.assertNotIn("Private status receipt SHA-256",out.getvalue())
                    if fd==124:
                        if sig: signal.raise_signal(sig)
                        if fail: raise OSError(PW)
                handlers={s:signal.getsignal(s) for s in (signal.SIGINT,signal.SIGTERM,signal.SIGALRM)}
                try:
                    with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err),                             patch.object(p.sys.stdin,"isatty",return_value=True),patch.object(err,"isatty",return_value=True),                             patch.object(p,"check_environment"),patch.object(p,"check_runtime"),                             patch.object(p,"check_ca",return_value="/synthetic"),patch.object(p,"provenance",return_value=PROV),patch.object(p,"source_digest",return_value=PROV["source_sha256"]),                             patch.object(p,"read_startup_evidence",return_value=STARTUP_RECORDS),patch.object(p,"bounded_open",side_effect=[123,124]),patch.object(p.getpass,"getpass",return_value=PW),                             patch.object(p,"execute_collection",side_effect=execute),patch.object(p.os,"close",side_effect=close),                             patch.object(p,"connect",side_effect=AssertionError):
                        rc=p.main(args)
                    self.assertEqual(closed,[124,123])
                    # The staged CLI now retains its fail-closed signal
                    # handler through actual exit, not inherited restoration.
                    self.assertEqual(handlers[signal.SIGALRM],signal.getsignal(signal.SIGALRM))
                    self.assertTrue(callable(signal.getsignal(signal.SIGTERM)))
                    self.assertEqual(rc,1 if sig or fail else 0)
                    self.assertEqual("Private status receipt SHA-256:" in out.getvalue(),rc==0)
                    self.assertEqual("Metadata collected;" in out.getvalue(),rc==0)
                    if sig: self.assertIn("operator_interrupted",err.getvalue())
                    if fail: self.assertIn("cleanup_uncertain",err.getvalue())
                    self.assertNotIn(PW,out.getvalue()+err.getvalue())
                finally:
                    for signo,handler in handlers.items(): signal.signal(signo,handler)
                    p.STOP_REQUESTED=False


class Step105Tests(unittest.TestCase):
    code=Tests.code
    assert_definition_denied=Step101Tests.assert_definition_denied

    def test_105_declaration_types_and_binary_io_positive(self):
        d=fixture()
        ids=set(p.review_contract(d)["dependencies"]["reachable_types"])
        self.assertTrue({17,26,2278,2281}<=ids)
        self.assertEqual(p.approve_definition(d,p.inventory_digest(d),True),p.inventory_digest(d))

    def test_105_declaration_type_every_projected_field(self):
        for oid in (2278,2281,26,17):
            for key,value in (("length","999"),("byval",None),("category","Z"),("kind","e"),
                    ("name","incorrect"),("owner",1),("schema","public"),("namespace",2200),
                    ("defined",False),("input",2302),("output",2303),("receive",2302),
                    ("send",2303),("collation",100),("base",20),("element",20),("relation",100),
                    ("typmodin",1798),("typmodout",1799),("raw_default","unexpected"),("default","x")):
                with self.subTest(oid=oid,key=key):
                    d=fixture(); row=next(t for t in d["types"] if t["oid"]==oid)
                    # Valid boolean value with opposite layout; exercise the
                    # actual catalog contract rather than field decoder.
                    row[key]=not row[key] if key=="byval" else value
                    self.assert_definition_denied(d,"rpc_mismatch")
            d=fixture(); d["types"]=[x for x in d["types"] if x["oid"]!=oid]
            self.assert_definition_denied(d,"rpc_mismatch")

    def test_105_every_declaration_io_routine_exact(self):
        for rid in (2298,2299,3120,3121,2304,2305,1798,1799,2418,2419,1244,31,2412,2413):
            d=fixture(); d["routine_catalog"]=[r for r in d["routine_catalog"] if r["oid"]!=rid]
            self.assert_definition_denied(d,"rpc_mismatch")
            for key,value in (("internal_source","other"),("return_oid",20),("args","20"),
                    ("strict",None),("volatility","v"),("parallel","u"),("has_binary",True),
                    ("definer",True),("owner",1),("nargs",2)):
                with self.subTest(rid=rid,key=key):
                    d=fixture(); r=next(x for x in d["routine_catalog"] if x["oid"]==rid)
                    r[key]=not r[key] if key=="strict" else value
                    self.assert_definition_denied(d,"rpc_mismatch")

    def owned_index(self,kind="u",columns="1 2",keys=1):
        d=fixture()
        d["dependencies"]=[e for e in d["dependencies"] if e["object"]!=300]
        vector=columns.split()
        d["index_catalog"][0].update(columns=columns,keys=keys,attributes=len(vector),unique=kind!="x")
        d["indexes"][0].update(columns=columns,unique=kind!="x",raw_expression="opaque" if "0" in vector else None,collations=" ".join("0" for _ in range(keys)))
        d["constraints"].append(record("constraints",oid=919,kind=kind,relation=100,
            columns="{"+",".join(vector[:keys])+"}",index_oid=300))
        add_dep(d,"pg_class",300,"pg_constraint",919,"i")
        for c in {int(x) for x in vector if x!="0"} or {0}:
            add_dep(d,"pg_constraint",919,"pg_class",100,"a",c)
        return recount(d)

    def test_105_pk_unique_include_complete_ownership(self):
        for kind in ("p","u"):
            d=self.owned_index(kind)
            p.review_contract(d)
            for edge in [e for e in d["dependencies"] if e["object"]==919]:
                changed=deepcopy(d); changed["dependencies"].remove(edge)
                self.assert_definition_denied(changed,"dependency_unresolved")
            for refsub in (1,2,999):
                changed=deepcopy(d); add_dep(changed,"pg_class",300,"pg_class",100,"a",refsub)
                self.assert_definition_denied(changed,"dependency_unresolved")
            changed=deepcopy(d); add_dep(changed,"pg_constraint",919,"pg_class",100,"a",999)
            self.assert_definition_denied(changed,"dependency_unresolved")

    def test_105_exclusion_expression_include_and_predicate(self):
        d=self.owned_index("x","0 1 2",2)
        # In one catalog ownership-dependency batch a positive column
        # address supersedes the whole-relation address. The expression
        # and predicate can add separate direct index dependency edges.
        d["indexes"][0]["raw_predicate"]="opaque"
        add_dep(d,"pg_class",300,"pg_class",100,"a",1)
        p.review_contract(recount(d))
        changed=deepcopy(d); changed["dependencies"].remove(next(e for e in changed["dependencies"] if
            e["object"]==919 and e["refsub"]==2))
        self.assert_definition_denied(changed,"dependency_unresolved")
        changed=deepcopy(d); add_dep(changed,"pg_constraint",919,"pg_class",100,"a",0)
        self.assert_definition_denied(changed,"dependency_unresolved")
        entire=self.owned_index("x","0",1)
        p.review_contract(entire)
        entire["dependencies"].remove(next(e for e in entire["dependencies"] if e["object"]==919))
        self.assert_definition_denied(entire,"dependency_unresolved")
        for key,val in (("sub",1),("refsub",999),("kind","i"),("refobject",101)):
            changed=deepcopy(d); changed["dependencies"][-1][key]=val
            self.assert_definition_denied(changed,"dependency_unresolved")

    def test_105_plain_index_extra_vs_expression_predicate_edges(self):
        for extra in (0,2,999):
            d=fixture(); add_dep(d,"pg_class",300,"pg_class",100,"a",extra)
            self.assert_definition_denied(d,"dependency_unresolved")
        for field in ("raw_predicate","raw_expression"):
            d=fixture(); d["indexes"][0][field]="opaque"
            if field=="raw_expression":
                d["indexes"][0].update(columns="1 0",collations="0 0"); d["index_catalog"][0].update(columns="1 0",keys=2,attributes=2)
            add_dep(d,"pg_class",300,"pg_class",100,"a",2)
            p.review_contract(recount(d))
            d["dependencies"][-1]["refsub"]=999
            self.assert_definition_denied(d,"dependency_unresolved")

    def test_105_check_constraint_ownership_and_expression(self):
        for columns in (None,"{1}"):
            d=fixture()
            d["constraints"].append(record("constraints",oid=919,kind="c",relation=100,
                columns=columns,raw_expression="opaque"))
            add_dep(d,"pg_constraint",919,"pg_class",100,"a",1 if columns else 0)
            if columns: add_dep(d,"pg_constraint",919,"pg_class",100,"n",1)
            p.review_contract(recount(d))
            add_dep(d,"pg_constraint",919,"pg_class",100,"n",999)
            self.assert_definition_denied(d,"dependency_unresolved")

    def trigger_fixture(self):
        d=fixture()
        r=record("routines",oid=16400,schema="public",name="ordinary_fixture",owner=1,kind="f",
            language="sql",language_oid=14,namespace=2200,args="",return_oid=2279,raw_source="opaque",
            volatility="v",parallel="u",cost="100",rows="0")
        d["routines"].append(r); d["routine_catalog"].append(record("routine_catalog",**r))
        d["triggers"].append(record("triggers",oid=921,relation=p.TABLES[0],function=16400,type=17,
            columns="1",args="",enabled="O"))
        add_dep(d,"pg_trigger",921,"pg_proc",16400,"n")
        add_dep(d,"pg_trigger",921,"pg_class",100,"a")
        add_dep(d,"pg_trigger",921,"pg_class",100,"n",1)
        return recount(d)

    def test_105_trigger_no_when_vs_when_valid_subobjects(self):
        d=self.trigger_fixture(); p.review_contract(d)
        for rel,col in ((100,2),(100,999),(101,0),(100,0)):
            changed=deepcopy(d); add_dep(changed,"pg_trigger",921,"pg_class",rel,"n",col)
            self.assert_definition_denied(changed,"dependency_unresolved")
        d["triggers"][0]["raw_condition"]="opaque"
        add_dep(d,"pg_trigger",921,"pg_class",100,"n",2)
        add_dep(d,"pg_trigger",921,"pg_class",100,"n",0)
        p.review_contract(recount(d))
        for key,value in (("refsub",999),("sub",1),("kind","i"),("refobject",99999)):
            changed=deepcopy(d); changed["dependencies"][-1][key]=value
            self.assert_definition_denied(changed,"dependency_unresolved")

    def test_105_fk_relation_subobjects_exact(self):
        for refsub,kind in ((999,"a"),(999,"n"),(2,"a"),(0,"a")):
            d=add_fk(fixture()); add_dep(d,"pg_constraint",910,"pg_class",100 if kind=="n" else 101,kind,refsub)
            self.assert_definition_denied(d,"dependency_unresolved")

    def test_105_private_io_fault_always_closes_once(self):
        for operation in ("read","write"):
            for close_failure in (False,True):
                with self.subTest(operation=operation,close_failure=close_failure),private_folder() as (parent,_,_):
                    if operation=="read": p.private_write(parent,"metadata.private.json",{"fixture":True})
                    real_open=os.open; real_close=os.close; created=[]; closed=[]
                    def track_open(*a,**kw):
                        fd=real_open(*a,**kw); created.append(fd); return fd
                    def track_close(fd):
                        closed.append(fd); real_close(fd)
                        if close_failure: raise OSError(PW)
                    fn=p.private_read if operation=="read" else p.private_write
                    args=(parent,"metadata.private.json") if operation=="read" else (parent,"status.json",{"fixture":True})
                    with patch.object(p.os,"open",side_effect=track_open),patch.object(p.os,"close",side_effect=track_close),                             patch.object(p.os,operation,side_effect=OSError(PW)):
                        with self.assertRaises(p.Blocked) as cm: fn(*args)
                    self.assertEqual(cm.exception.code,"evidence_failed")
                    self.assertEqual(getattr(cm.exception,"cleanup",()),("cleanup_uncertain",) if close_failure else ())
                    self.assertEqual(created,closed); self.assertEqual(len(created),1)
                    with self.assertRaises(OSError): os.fstat(created[0])
                    self.assertNotIn(PW,str(cm.exception))

    def test_105_private_no_wrapper_partial_io_and_close_uncertainty(self):
        with private_folder() as (fd,_,_):
            real_write=os.write; real_read=os.read
            # A wrapper can no longer be invoked. Short raw operations still
            # must produce and independently read the exact same digest.
            with patch.object(p.os,"fdopen",side_effect=AssertionError),                     patch.object(p.os,"write",side_effect=lambda f,b:real_write(f,b[:min(3,len(b))])),                     patch.object(p.os,"read",side_effect=lambda f,n:real_read(f,min(n,2))):
                digest=p.private_write(fd,"metadata.private.json",{"fixture":"short I/O"})
                self.assertEqual(digest,p.read_private_digest(fd))
            real_close=os.close
            def fail_close(f):
                real_close(f); raise OSError(PW)
            for fn,args in ((p.private_read,(fd,"metadata.private.json")),
                            (p.private_write,(fd,"status.json",{"fixture":True}))):
                with patch.object(p.os,"close",side_effect=fail_close) as close:
                    with self.assertRaises(p.PhaseFailure) as cm: fn(*args)
                self.assertEqual((cm.exception.code,cm.exception.cleanup),("cleanup_uncertain",("cleanup_uncertain",)))
                close.assert_called_once()

    def test_105_primary_and_cleanup_preserved_through_both_workers(self):
        exc=p.PhaseFailure("evidence_failed",("cleanup_uncertain",))
        c=Fake()
        with patch.object(p,"private_write",side_effect=exc):
            r=p.session_work("collect",TAG,PW,"/ca",FP,-1,None,lambda _:None,"structural",PROV,connector=lambda *a:c)
        self.assertEqual((r["failure"],r["cleanup_failures"]),("evidence_failed",["cleanup_uncertain"]))
        self.assertTrue(r["rollback_ack_idle"] and r["closed"]); self.assertIsNone(r["value"])
        with patch.object(p,"receive_folder",return_value=123),patch.object(p,"private_write",side_effect=exc),                 patch.object(p.os,"close") as close,patch.object(p,"send") as send:
            p.evidence_worker(Mock(),"status",{})
        close.assert_called_once_with(123)
        self.assertEqual(send.call_args.args[1],{"kind":"failure","code":"evidence_failed","cleanup":["cleanup_uncertain"]})

    def cli_args(self):
        return ["--stage","structural","--project-id",p.PROJECT,"--separate-readonly-approval",
              "--confirmed-trusted-runtime-and-egress","--confirmed-quiet-window","--confirmed-local-private-storage",
              "--confirmed-structural-server-catalog-safety",*PROFILE_ARGS]

    @contextlib.contextmanager
    def cli_fixture(self,out,err,close=None):
        def execute(*a,receipt_sink,**kw):
            receipt_sink(FP); return True
        handlers={s:signal.getsignal(s) for s in (signal.SIGINT,signal.SIGTERM,signal.SIGALRM)}
        try:
            with contextlib.ExitStack() as stack:
                stack.enter_context(contextlib.redirect_stdout(out)); stack.enter_context(contextlib.redirect_stderr(err))
                for obj,key,opts in (
                    (p.sys.stdin,"isatty",{"return_value":True}),(err,"isatty",{"return_value":True}),
                    (p,"check_environment",{}),(p,"check_runtime",{}),(p,"check_ca",{"return_value":"/synthetic"}),
                    (p,"provenance",{"return_value":PROV}),(p,"source_digest",{"return_value":PROV["source_sha256"]}),(p,"read_startup_evidence",{"return_value":STARTUP_RECORDS}),(p,"bounded_open",{"side_effect":[123,124]}),
                    (p.getpass,"getpass",{"return_value":PW}),(p,"execute_collection",{"side_effect":execute}),
                    (p.os,"close",{"side_effect":close}),(p,"connect",{"side_effect":AssertionError})):
                    stack.enter_context(patch.object(obj,key,**opts))
                yield
        finally:
            for sig,handler in handlers.items(): signal.signal(sig,handler)
            p.STOP_REQUESTED=False

    def test_105_inherited_ignored_or_custom_never_restored_until_exit(self):
        for sig in (signal.SIGINT,signal.SIGTERM):
            for inherited in (signal.SIG_IGN,lambda *_:None):
                with self.subTest(sig=sig,inherited=inherited):
                    original=signal.signal(sig,inherited)
                    try:
                        out=io.StringIO(); err=io.StringIO(); closes=[]
                        with self.cli_fixture(out,err,closes.append):
                            self.assertEqual(p.main(self.cli_args()),0)
                            self.assertEqual(closes,[124,123])
                            self.assertIsNot(signal.getsignal(sig),inherited)
                            # Reproduce the main-return / SystemExit handoff:
                            # an interrupt must supersede the pending rc 0.
                            with self.assertRaises(SystemExit) as cm: signal.raise_signal(sig)
                            self.assertEqual(cm.exception.code,1)
                            self.assertTrue(p.STOP_REQUESTED)
                    finally: signal.signal(sig,original)

    def test_105_terminal_receipt_or_completion_interruption(self):
        for sig in (signal.SIGINT,signal.SIGTERM):
            for marker in ("Private status receipt SHA-256:","Metadata collected;"):
                class InterruptOutput(io.StringIO):
                    def write(self,chunk):
                        n=super().write(chunk)
                        if marker in chunk: signal.raise_signal(sig)
                        return n
                out=InterruptOutput(); err=io.StringIO(); closed=[]
                with self.cli_fixture(out,err,closed.append):
                    self.assertEqual(p.main(self.cli_args()),1)
                self.assertEqual(closed,[124,123])
                self.assertIn("operator_interrupted",err.getvalue())
                self.assertNotIn(PW,out.getvalue()+err.getvalue())

    def test_105_interrupt_during_preconnection_handler_handoff(self):
        for sig in (signal.SIGINT,signal.SIGTERM):
            out=io.StringIO(); err=io.StringIO(); closed=[]
            real=signal.signal; installed=[]; fired=[]
            def tracked(signo,handler):
                prev=real(signo,handler)
                if signo==sig:
                    installed.append(handler)
                    # Initial install, temporary deadline handler, restore
                    # our cooperative handler (never inherited disposition).
                    if len(installed)==3: fired.append(signo); signal.raise_signal(signo)
                return prev
            with self.cli_fixture(out,err,closed.append),patch.object(p.signal,"signal",side_effect=tracked):
                self.assertEqual(p.main(self.cli_args()),1)
                p.execute_collection.assert_not_called()
            self.assertEqual(fired,[sig]); self.assertEqual(closed,[123])
            self.assertIn("operator_interrupted",err.getvalue())

    def test_105_inherited_signal_mask_refuses_before_runtime(self):
        old=signal.pthread_sigmask(signal.SIG_BLOCK,[signal.SIGTERM])
        try:
            out=io.StringIO()
            with contextlib.redirect_stderr(out),patch.object(p,"check_runtime",side_effect=AssertionError) as check:
                self.assertEqual(p.main(self.cli_args()),1)
            check.assert_not_called()
            self.assertIn("unsafe_environment",out.getvalue())
        finally: signal.pthread_sigmask(signal.SIG_SETMASK,old)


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

class Step107Tests(unittest.TestCase):
    code=Tests.code

    def check_fixture(self,columns="{1,2}",raw_expression="opaque"):
        d=fixture()
        d["constraints"].append(record("constraints",oid=919,kind="c",relation=100,
            columns=columns,raw_expression=raw_expression,validated=True))
        keys=[] if columns is None or columns=="{}" else [int(k) for k in columns[1:-1].split(",")]
        for k in set(keys) or {0}:
            add_dep(d,"pg_constraint",919,"pg_class",100,"a",k)
        for k in set(keys):
            add_dep(d,"pg_constraint",919,"pg_class",100,"n",k)
        return recount(d)

    def assert_blocked_both_stages(self,d):
        # Even with a matching approved digest, the simulated connection
        # must not receive the definition query when its catalog is invalid.
        d=recount(d)
        for stage in ("structural","definition"):
            with self.subTest(stage=stage):
                c=Fake(data=d); p.start_readonly(c)
                self.code("dependency_unresolved",p.collect_catalogs,c,prov=PROV,stage=stage,
                          approved_digest=p.inventory_digest(d),approved=True)
                self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,[q for q,_ in c.calls])

    def test_107_valid_check_positive_and_constant(self):
        for columns in ("{1}","{1,2}","{2,1}",None):
            with self.subTest(columns=columns):
                d=self.check_fixture(columns)
                c=Fake(data=d); p.start_readonly(c)
                result=p.collect_catalogs(c,prov=PROV,stage="definition",approved_digest=p.inventory_digest(d),approved=True)
                self.assertIsNotNone(result["definition"])
                self.assertEqual([q for q,_ in c.calls].count(p.DEFINITION_QUERIES["rpc_definition"].sql),1)

    def test_107_missing_or_empty_expression(self):
        for columns in ("{1}",None):
            for expr in (None,"","   "):
                with self.subTest(columns=columns,expr=expr):
                    self.assert_blocked_both_stages(self.check_fixture(columns,expr))

    def test_107_missing_required_normal_dependency(self):
        for missing in ({1},{2},{1,2}):
            with self.subTest(missing=missing):
                d=self.check_fixture()
                d["dependencies"]=[e for e in d["dependencies"] if not
                    (e["class"]==p.CATALOG_OIDS["pg_constraint"] and e["object"]==919
                     and e["kind"]=="n" and e["refsub"] in missing)]
                self.assert_blocked_both_stages(d)

    def test_107_extra_or_substituted_normal_dependency(self):
        for columns,relation,refsub in (("{1}",100,2),("{1}",100,0),(None,100,1),
                                         ("{1}",100,999)):
            with self.subTest(columns=columns,relation=relation,refsub=refsub):
                d=self.check_fixture(columns)
                add_dep(d,"pg_constraint",919,"pg_class",relation,"n",refsub)
                self.assert_blocked_both_stages(d)
        # An otherwise valid normal edge to another independently inventoried
        # relation does not substitute for the mandatory owning-table column.
        d=self.check_fixture("{1}")
        d["dependencies"][-1]["refobject"]=101
        d["dependencies"][-1]["refsub"]=0
        self.assert_blocked_both_stages(d)

    def test_107_noncanonical_check_columns(self):
        for columns in ("{1,1}","{}"):
            with self.subTest(columns=columns):
                self.assert_blocked_both_stages(self.check_fixture(columns))

    def test_107_valid_whole_relation_expression_dependencies(self):
        # A Const referencing a relation (e.g. a regclass OID) is different
        # from a Var; permit the normal whole-relation reference without
        # fabricating conkey or treating it as a required column edge.
        for columns,relation in ((None,100),(None,101),("{1}",101)):
            with self.subTest(columns=columns,relation=relation):
                d=self.check_fixture(columns)
                add_dep(d,"pg_constraint",919,"pg_class",relation,"n",0)
                d=recount(d)
                c=Fake(data=d); p.start_readonly(c)
                result=p.collect_catalogs(c,prov=PROV,stage="definition",approved_digest=p.inventory_digest(d),approved=True)
                self.assertIsNotNone(result["definition"])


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


class Step118Tests(unittest.TestCase):
    code = Tests.code
    """Compatibility regressions use only core fake connections and metadata."""
    def structural(self, conn, **kw):
        try:
            p.start_readonly(conn)
            return p.collect_catalogs(conn,prov=PROV, **kw)
        finally:
            p.rollback(conn)
            self.assertEqual(conn.info.transaction_status, 0)

    def no_definition(self, conn):
        self.assertNotIn(p.DEFINITION_QUERIES["rpc_definition"].sql,
                         [sql for sql, _ in conn.calls])

    def rejected_both(self, data, code):
        for stage in ("structural", "definition"):
            conn = Fake(data=deepcopy(data))
            self.code(code, self.structural, conn, stage=stage,
                      approved_digest=p.inventory_digest(data), approved=True)
            self.no_definition(conn)

    def test_118_dependency_multiplicity_retained(self):
        old = fixture()
        data = deepcopy(old)
        data["dependencies"].append(dict(next(e for e in data["dependencies"] if e["object"] == 300)))
        recount(data)
        conn = Fake(data=data)
        result = self.structural(conn)
        self.assertEqual(result["catalogs"]["dependencies"], data["dependencies"])
        self.assertEqual(result["catalogs"]["graph_counts"][0]["dependencies"], len(data["dependencies"]))
        self.assertEqual(result["inventory_sha256"], p.inventory_digest(data))
        self.assertNotEqual(result["inventory_sha256"], p.inventory_digest(old))
        self.no_definition(conn)
        # The extra physical row alone constitutes a different receipt.
        conn = Fake(data=data)
        self.code("inventory_drift", self.structural, conn, stage="definition",
                  approved_digest=p.inventory_digest(old), approved=True)
        self.no_definition(conn)

    def test_118_duplicate_cannot_hide_count_or_relationship(self):
        data = fixture()
        data["dependencies"].append(dict(data["dependencies"][0]))
        self.rejected_both(data, "dependency_unresolved")
        data = fixture()
        total = len(data["dependencies"])
        data["dependencies"] = [e for e in data["dependencies"] if e["object"] != 300]
        data["dependencies"].append(dict(data["dependencies"][0]))
        self.assertEqual(len(data["dependencies"]), total)
        self.rejected_both(recount(data), "dependency_unresolved")

    def test_118_full_row_exception_registry_only(self):
        from dataclasses import replace
        self.assertEqual([k for k,q in p.QUERIES.items() if q.duplicate_full_rows], ["dependencies"])
        q = p.QUERIES["dependencies"]
        row = (1259, 17000, 0, 1259, 17001, 1, "n")
        self.assertEqual(len(p.validated_rows([row,row], q)), 2)
        for wrong in (replace(q,key_count=6), replace(q),
                      replace(p.QUERIES["memberships"],duplicate_full_rows=True)):
            with self.assertRaises(p.QueryIssue) as cm:
                p.validated_rows([row],wrong)
            self.assertEqual((cm.exception.code,cm.exception.detail),("result_invalid","policy_invalid"))
        for rows,code,detail in (([row]*(q.maximum+1),"result_limit","row_limit"),
                                 ([row[:-1]+(None,)],"result_invalid","field_type"),
                                 ([row[:-2]+(-1,"n")],"result_invalid","integer_range"),
                                 ([(True,)+row[1:]],"result_invalid","field_type"),
                                 ([row[:-1]+("x"*(p.MAX_FIELD_BYTES+1),)],"result_limit","field_size")):
            with self.assertRaises(p.QueryIssue) as cm:
                p.validated_rows(rows,q)
            self.assertEqual((cm.exception.code,cm.exception.detail),(code,detail))

    def test_118_other_duplicates_rejected(self):
        data=fixture()
        data["shared_dependencies"]=[record("shared_dependencies",database=500,object=100,kind="o")]
        for key in ("roles","target_acl","target_acl_counts","rpc_acl","table_rights","column_rights","shared_dependencies"):
            with self.subTest(key=key):
                q=p.QUERIES[key]
                rows=[tuple(r[n] for n,_ in q.fields) for r in data[key]]
                with self.assertRaises(p.QueryIssue) as cm:
                    p.validated_rows(rows+[rows[0]],q)
                self.assertEqual((cm.exception.code,cm.exception.detail),("result_invalid","duplicate_key"))

    def test_118_native_column_acl_fallback(self):
        needle="coalesce(a.attacl,pg_catalog.acldefault('c',c.relowner))"
        for key in ("target_acl","target_acl_counts"):
            sql=p.STRUCTURAL_QUERIES[key].sql
            self.assertEqual(sql.count(needle),1)
            self.assertNotIn("'{}'::pg_catalog.aclitem[]",sql)
            self.assertIn("JOIN pg_catalog.pg_class c ON c.oid=t.oid",sql)
            self.assertIn("WHERE a.attnum>0 AND NOT a.attisdropped",sql)
            self.assertIn("pg_catalog.acldefault('r',c.relowner)",sql)
            self.assertIn("pg_catalog.acldefault('n',n.nspowner)",sql)
        data=fixture()
        conn=Fake(data=data)
        self.assertEqual(self.structural(conn)["inventory_sha256"],p.inventory_digest(data))
        self.assertEqual(len([r for r in data["target_acl_counts"] if r["scope"]=="column" and r["count"]==0]),len(data["columns"]))
        self.assertFalse(any(r["scope"]=="column" for r in data["target_acl"]))
        self.no_definition(conn)

    def test_118_explicit_column_acl_and_grant_option(self):
        data=fixture()
        col=data["columns"][0]; t,n=col["relation"],col["number"]
        col["acl"]="{anon=r*/postgres}"
        data["target_acl"].append(record("target_acl",relation=t,scope="column",column=n,
                                        grantor=1,grantee=2,privilege="SELECT",grantable=True))
        next(r for r in data["target_acl_counts"] if (r["relation"],r["scope"],r["column"])==(t,"column",n))["count"]=1
        next(r for r in data["column_rights"] if (r["relation"],r["role"],r["column"])==(t,2,n)).update(select=True,select_grant=True)
        conn=Fake(data=data)
        self.assertEqual(self.structural(conn)["inventory_sha256"],p.inventory_digest(data))
        self.no_definition(conn)
        for mutation in ("missing_entry","wrong_count","missing_option","missing_scope"):
            bad=deepcopy(data)
            if mutation=="missing_entry": bad["target_acl"].pop()
            elif mutation=="wrong_count":
                next(r for r in bad["target_acl_counts"] if (r["relation"],r["scope"],r["column"])==(t,"column",n))["count"]=0
            elif mutation=="missing_option":
                next(r for r in bad["column_rights"] if (r["relation"],r["role"],r["column"])==(t,2,n))["select_grant"]=False
            else: bad["target_acl_counts"]=[r for r in bad["target_acl_counts"] if (r["relation"],r["scope"],r["column"])!=(t,"column",n)]
            self.rejected_both(bad,"privilege_incomplete")

    def test_118_safe_query_diagnostics_and_rollback(self):
        class DriverFailure(Exception):
            sqlstate="22023"
        class ErrorFake(Fake):
            def execute(self,sql,params=None):
                if sql==self.fail_sql:
                    self.calls.append((sql,params))
                    self.info.transaction_status=3
                    raise DriverFailure(PW)
                return super().execute(sql,params)
        for key,detail in (("target_acl","catalog_query"),("control","control_query")):
            conn=ErrorFake()
            p.start_readonly(conn)
            conn.fail_sql=p.TX_STATE if key=="control" else p.QUERIES[key].sql
            try:
                with self.assertRaises(p.QueryIssue) as cm:
                    p.query_metadata(conn,"target_acl")
                issue=cm.exception
                self.assertEqual((issue.code,issue.detail,issue.sqlstate),("query_failed",detail,"22023"))
                self.assertNotIn(PW,str(issue))
            finally:
                p.rollback(conn)
            self.assertEqual(conn.info.transaction_status,0)
            self.assertEqual([q for q,_ in conn.calls].count(p.ROLLBACK),1)
            self.no_definition(conn)
            for ack in (True,False):
                conn=ErrorFake()
                conn.fail_sql=p.TX_STATE if key=="control" else p.QUERIES[key].sql
                conn.rollback_ack=ack
                with patch.object(p,"private_write") as write:
                    report=p.session_work("collect",TAG,PW,"/ca",FP,-1,None,lambda _:None,
                                          "definition",PROV,p.inventory_digest(conn.data),True,connector=lambda *a:conn)
                    write.assert_not_called()
                self.assertEqual(set(report),set(p.report_template()))
                self.assertEqual(report["failure"],"query_failed")
                self.assertEqual(report["cleanup_failures"],[] if ack else ["cleanup_uncertain"])
                self.assertEqual(report["rollback_ack_idle"],ack)
                self.assertTrue(report["closed"])
                self.assertIsNone(report["value"])
                self.assertIsNone(report["inventory_sha256"])
                self.assertNotIn(PW,json.dumps(report))
                self.assertNotIn("22023",json.dumps(report))
                self.assertNotIn(detail,json.dumps(report))
                p.validate_report(report,"collect",(117,STAMP,TAG))
                self.no_definition(conn)
                # Feed the actual sanitized fake-worker outcome into the parent.
                with private_folder() as (fd,path,_):
                    phases=[]
                    def supervisor(phase,tag,pw,ca,sha,folder,*args):
                        phases.append(phase)
                        t=make_phase(phase,tag,folder,fail="query_failed" if phase=="collect" else None)
                        if phase=="collect": t["report"]=report
                        return t
                    sink=Mock()
                    self.assertFalse(p.execute_collection(PW,"/ca",FP,fd,TAG,"definition",PROV,
                                                         p.inventory_digest(conn.data),True,
                                                         supervisor=supervisor,evidence=fake_evidence,receipt_sink=sink))
                    sink.assert_not_called()
                    self.assertEqual(phases,["collect","verify"])
                    raw=(path/"status.json").read_text()
                    status=json.loads(raw)
                    self.assertEqual(status["status"],"HOLD")
                    self.assertEqual(status["failure_categories"],["query_failed"])
                    self.assertEqual(status["cleanup_failure_categories"],[] if ack else ["cleanup_uncertain"])
                    self.assertTrue(status["exact_backend_absence_verified"])
                    self.assertEqual(status["collection"]["report"]["rollback_ack_idle"],ack)
                    self.assertIsNone(status["metadata_sha256"])
                    self.assertIsNone(status["inventory_sha256"])
                    self.assertNotIn(PW,raw)
                    self.assertNotIn("22023",raw)
                    self.assertNotIn(detail,raw)

    def test_118_malformed_diagnostics_withheld(self):
        for bad in ("password=secret","ABC\n1","abcde","123456",None,12345):
            issue=p.QueryIssue("query_failed","sensitive arbitrary detail",bad)
            self.assertEqual((issue.detail,issue.sqlstate),("policy_invalid",None))
            self.assertNotIn("sensitive",str(issue))
        issue=p.QueryIssue("result_invalid","duplicate_key")
        self.assertEqual((issue.detail,issue.sqlstate),("duplicate_key",None))
        class BadDriver(Exception):
            @property
            def sqlstate(self):
                raise RuntimeError(PW)
        self.assertIsNone(p.safe_sqlstate(BadDriver()))

    def test_118_duplicate_detail_no_success_receipt(self):
        data=fixture(); data["roles"].append(dict(data["roles"][0]))
        conn=Fake(data=data)
        try:
            p.start_readonly(conn)
            with self.assertRaises(p.QueryIssue) as cm:
                p.query_metadata(conn,"roles")
            self.assertEqual((cm.exception.code,cm.exception.detail),("result_invalid","duplicate_key"))
        finally:
            p.rollback(conn)
        self.rejected_both(data,"result_invalid")
        conn=Fake(data=data)
        with patch.object(p,"private_write") as write:
            report=p.session_work("collect",TAG,PW,"/ca",FP,-1,None,lambda _:None,"definition",PROV,
                                  p.inventory_digest(data),True,connector=lambda *a:conn)
            write.assert_not_called()
        self.assertEqual(report["failure"],"result_invalid")
        self.assertTrue(report["rollback_ack_idle"] and report["closed"])
        self.assertIsNone(report["value"])
        self.assertIsNone(report["inventory_sha256"])
        self.no_definition(conn)

    def test_118_exact_reviewed_source_and_manifest(self):
        self.assertEqual(p.source_digest(),"5b5e18be26d9db25b6a66c92e6fe68368f290db9ef0b1628ef3dbd261b00f7be")
        self.assertEqual(p.query_digest(),"f8b9b5f98d0c68b321e1a977935a57045547d094e90b0cd10e41d47731ca4188")
        self.assertEqual((len(p.STRUCTURAL_QUERIES),len(p.DEFINITION_QUERIES)),(46,1))

    def test_118_stale_provenance_rejected_before_connection(self):
        import hashlib
        current=p.provenance("a"*40,p.source_digest(),"sha256:"+FP,FP,170012,FP,**PROFILE_KW)
        stale={"reviewed_commit":"b8306310571ceb8f98f7819030ddd8bd11a097f2",
               "source_sha256":"efcb46719395af1e0ae690396404bb6a7e970aedfdbbdbad43d79cc24693e816",
               "query_inventory_sha256":"364251fbe0aede97a80d839640c2bc049b1211b8de70e36f1693dd6352886ceb"}
        with private_folder() as (fd,path,_):
            conn=Fake()
            report=p.session_work("collect",TAG,PW,"/ca",FP,fd,None,lambda _:None,"structural",current,connector=lambda *a:conn)
            inv=report["inventory_sha256"]
            meta=json.loads((path/"metadata.private.json").read_text())
            collect=make_phase("collect",TAG,fd,write=False); collect["report"]=report
            status={"run_id":TAG,"stage":"structural","project":p.PROJECT,"provenance":current,
                    "time_utc":datetime.now(timezone.utc).isoformat(),"approved_prior_inventory_sha256":None,
                    "collection":collect,"verification":make_phase("verify",TAG,fd),
                    "cleanup_disposition":"EXACT_IDENTITY_ABSENT","requires_human_review":True,
                    "status":"STRUCTURAL_PENDING_REVIEW","metadata_sha256":report["value"],
                    "inventory_sha256":inv,"failure_categories":[],"cleanup_failure_categories":[],
                    "exact_backend_absence_verified":True,"live_authorization_test_approved":False}
            for changes in ({},*({k:v} for k,v in stale.items()),stale):
                m,s=deepcopy(meta),deepcopy(status)
                m["provenance"].update(changes); s["provenance"].update(changes)
                raw=p.canon(m); md=hashlib.sha256(raw).hexdigest()
                s["metadata_sha256"]=md; s["collection"]["report"]["value"]=md
                statraw=p.canon(s); sd=hashlib.sha256(statraw).hexdigest()
                with patch.object(p,"private_read",side_effect=[raw,statraw]):
                    if changes: self.code("inventory_drift",p.validate_prior,fd,TAG,inv,md,sd,current)
                    else: self.assertTrue(p.validate_prior(fd,TAG,inv,md,sd,current))
            args=["--stage","definition","--project-id",p.PROJECT,"--separate-readonly-approval",
                  "--confirmed-trusted-runtime-and-egress","--confirmed-quiet-window","--confirmed-local-private-storage",
                  "--confirmed-structural-server-catalog-safety",*PROFILE_ARGS,"--confirmed-definition-safety-and-privileged-access",
                  "--confirmed-prior-clean-exit","--approved-structural-run",TAG,"--approved-inventory-sha256",inv,
                  "--approved-metadata-sha256",md,"--approved-status-sha256",sd]
            out,err=io.StringIO(),io.StringIO()
            handlers={sig:signal.getsignal(sig) for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGALRM)}
            def prior_check(_fd,op,values):
                self.assertEqual(op,"prior")
                return p.validate_prior(fd,*values)
            try:
                with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err),patch.object(p.sys.stdin,"isatty",return_value=True),patch.object(err,"isatty",return_value=True),patch.object(p,"check_environment"),patch.object(p,"check_runtime"),patch.object(p,"check_ca",return_value="/synthetic"),patch.object(p,"provenance",return_value=current),patch.object(p,"source_digest",return_value=current["source_sha256"]),patch.object(p,"read_startup_evidence",return_value=STARTUP_RECORDS),patch.object(p,"bounded_open",side_effect=[123,124]),patch.object(p,"bounded_evidence",side_effect=prior_check),patch.object(p,"private_read",side_effect=[raw,statraw]),patch.object(p.os,"close"),patch.object(p.getpass,"getpass") as password,patch.object(p,"execute_collection") as execute,patch.object(p,"connect") as connect:
                    self.assertEqual(p.main(args),1)
                    password.assert_not_called(); execute.assert_not_called(); connect.assert_not_called()
                self.assertIn("inventory_drift",err.getvalue())
                self.assertNotIn("Private run receipt",out.getvalue())
            finally:
                for sig,handler in handlers.items(): signal.signal(sig,handler)
                p.STOP_REQUESTED=False

class Step124Tests(unittest.TestCase):
    """PG17 source-contract and synthetic negatives; no driver or database."""
    code=Tests.code
    structural=Step118Tests.structural
    no_definition=Step118Tests.no_definition
    rejected_both=Step118Tests.rejected_both

    def test_124_exact_version_before_any_sql_on_both_paths(self):
        for phase in ("collect","verify"):
            for version in (160016,170000,170011,170013,180000,True):
                tag=TAG if phase=="collect" else TAG+"-verify"
                c=Fake(tag=tag,pid=118 if phase=="verify" else 117)
                c.info.server_version=version
                notify=Mock()
                r=p.session_work(phase,TAG,PW,"/ca",FP,-1,(117,STAMP,TAG),notify,
                                 "structural",PROV,connector=lambda *a:c)
                self.assertEqual(r["failure"],"unsupported_server")
                self.assertFalse(r["trusted_identity"] or r["transaction_attempted"])
                self.assertTrue(r["closed"])
                self.assertEqual(c.calls,[])
                notify.assert_not_called()
        d=fixture(); d["server_version"][0]["version"]=160016
        self.rejected_both(d,"unsupported_server")

    def test_124_missing_or_mixed_profile_before_connector(self):
        for phase in ("collect","verify"):
            for key,value in (("server_profile","pg16"),("reviewed_server_version",160016),
                ("reported_provider_version","17.13.0.001"),("provider_version_mapping_reviewed",False),
                ("startup_hooks_absence_reviewed",False),("replication_collation_baseline_reviewed",False),
                ("reviewed_locale_sha256",""),("reviewed_preload_sha256",""),
                ("query_inventory_sha256",FP),("source_sha256",FP),
                ("runtime_lock_sha256",FP),("authorization_sql_sha256",FP)):
                bad=dict(PROV,**{key:value}); connector=Mock(side_effect=AssertionError)
                r=p.session_work(phase,TAG,PW,"/ca",FP,-1,(117,STAMP,TAG),Mock(),
                                 "structural",bad,connector=connector)
                self.assertEqual(r["failure"],"provenance_mismatch")
                connector.assert_not_called()
        with patch.object(p,"check_runtime",side_effect=AssertionError):
            for flag in PROFILE_ARGS:
                args=["--stage","structural","--project-id",p.PROJECT,
                      "--separate-readonly-approval","--confirmed-trusted-runtime-and-egress",
                      "--confirmed-quiet-window","--confirmed-local-private-storage",
                      "--confirmed-structural-server-catalog-safety",*(a for a in PROFILE_ARGS if a!=flag)]
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(p.main(args),1)

    def maintenance_acl(self,grantee,grant=False,public=False):
        d=fixture(); t=d["relations"][0]["name"]
        name="" if public else next(r["name"] for r in d["roles"] if r["oid"]==grantee)
        d["relations"][0]["acl"]="{"+name+"=m"+("*" if grant else "")+"/postgres}"
        d["target_acl"].append(record("target_acl",relation=t,scope="table",column=0,
            grantor=1,grantee=grantee,privilege="MAINTAIN",grantable=grant))
        next(r for r in d["target_acl_counts"] if (r["relation"],r["scope"])==(t,"table"))["count"]=1
        for r in d["table_rights"]:
            if r["relation"]==t and (public or r["role"]==grantee):
                r["maintain"]=True
                if grant: r["maintain_grant"]=True
        return d

    def test_124_maintain_native_default_grant_and_independent_results(self):
        d=self.maintenance_acl(7,True)
        p.review_contract(d,PROV)
        t=d["relations"][0]["name"]
        for k in ("maintain","maintain_grant"):
            bad=deepcopy(d); next(r for r in bad["table_rights"] if (r["relation"],r["role"])==(t,7))[k]=False
            self.rejected_both(bad,"privilege_incomplete")
        d=fixture(); d["relations"][0]["acl"]=None
        d["target_acl"] += [record("target_acl",relation=t,scope="table",column=0,grantor=1,grantee=1,
                                    privilege=k.upper()) for k in p.TABLE_PRIVS]
        next(r for r in d["target_acl_counts"] if (r["relation"],r["scope"])==(t,"table"))["count"]=len(p.TABLE_PRIVS)
        for r in d["table_rights"]:
            if (r["relation"],r["role"])==(t,1): r.update({k:True for k in p.TABLE_PRIVS})
        for r in d["column_rights"]:
            if (r["relation"],r["role"])==(t,1): r.update({k:True for k in p.COLUMN_PRIVS})
        p.review_contract(d,PROV)
        self.assertIn("MAINTAIN WITH GRANT OPTION",p.QUERIES["table_rights"].sql)
        self.assertNotIn("MAINTAIN",p.QUERIES["column_rights"].sql)
        self.assertFalse(next(r for r in fixture()["table_rights"] if r["role"]==6337)["maintain_grant"])
        self.rejected_both(self.maintenance_acl(2,True),"privilege_exposed")
        self.rejected_both(self.maintenance_acl(0,public=True),"privilege_exposed")
        d=self.maintenance_acl(7,True)
        d["memberships"]=[record("memberships",role=7,member=2,grantor=1,set_role=True)]
        self.rejected_both(recount(d),"privilege_exposed")

    def test_124_maintain_predefined_role_flags_and_paths(self):
        for key,value in (("oid",6338),("inherit",False),("login",True),("super",True),("bypass_rls",True)):
            d=fixture(); next(r for r in d["roles"] if r["name"]=="pg_maintain")[key]=value
            self.rejected_both(recount(d),"privilege_incomplete")
        for mode in ("inherit","set","set_then_inherit","admin"):
            d=fixture()
            d["memberships"]=[record("memberships",role=6337,member=7 if mode=="set_then_inherit" else 2,
                grantor=1,inherit=mode in ("inherit","set_then_inherit"),set_role=mode=="set",admin=mode=="admin")]
            if mode=="set_then_inherit":
                d["memberships"].append(record("memberships",role=7,member=2,grantor=1,set_role=True))
            self.rejected_both(recount(d),"privilege_exposed")
        d=fixture(); d["memberships"]=[record("memberships",role=6337,member=7,grantor=1,inherit=True)]
        for r in d["table_rights"]:
            if r["role"]==7: r["maintain"]=True
        p.review_contract(recount(d),PROV)

    def test_124_login_trigger_and_startup_drift_before_routine_source(self):
        for field,value in (("enabled","O"),("enabled","A"),("enabled","R"),("enabled","?"),
                            ("owner",9999),("tags","{}"),("function",0),("event","unknown")):
            d=fixture()
            e=record("event_triggers",oid=18000,name="synthetic",event="login",enabled="D",owner=1,function=13)
            e[field]=value; d["event_triggers"]=[e]
            conn=Fake(data=recount(d))
            self.code("startup_unproven",self.structural,conn,stage="definition",
                      approved_digest=p.inventory_digest(d),approved=True)
            self.no_definition(conn)
            self.assertNotIn(p.QUERIES["routines"].sql,[q for q,_ in conn.calls])
        for mut,code in ((lambda d:d["database"][0].update(has_login_event=True),"startup_unproven"),
                         (lambda d:d["graph_counts"][0].update(event_triggers=1),"startup_unproven"),
                         (lambda d:d["preload"][0].update(shared="unreviewed"),"server_baseline_mismatch")):
            d=fixture(); mut(d); self.rejected_both(d,code)
        d=fixture(); d["event_triggers"]=[record("event_triggers",oid=18000,name="disabled_login",
             owner=1,function=13,event="login",enabled="D")]
        p.review_startup_inventory(recount(d),PROV)

    def test_124_effective_session_transaction_timeout_and_event_triggers(self):
        for tag in (TAG,TAG+"-verify"):
            for field,value in (("transaction_timeout","0"),("transaction_timeout","1s"),("event_triggers","off")):
                c=Fake(tag=tag); setattr(c,field,value)
                self.code("settings_mismatch",p.check_connection,c,tag)
                self.assertEqual(c.calls,[(p.SETTINGS,None)])
            c=Fake(tag=tag); c.tx_timeout="0"
            self.code("state_mismatch",p.start_readonly,c,verify=tag.endswith("-verify"))
            p.rollback(c)
        c=Fake(); p.start_readonly(c); c.tx_timeout="1s"
        self.code("state_mismatch",p.query_metadata,c,"rpc")
        self.assertNotIn(p.QUERIES["rpc"].sql,[q for q,_ in c.calls])
        p.rollback(c)
        c=Fake(tag=TAG+"-verify"); c.data["database"][0]["has_login_event"]=True
        self.code("startup_unproven",p.verify_absence,c,TAG,(117,STAMP,TAG),prov=PROV)
        self.assertEqual(c.calls[-1][0],p.ROLLBACK)
        self.assertNotIn(p.ABSENT,[q for q,_ in c.calls])

    def test_124_timeout_disappearance_is_not_rollback_ack(self):
        c=Fake(); c.fail_sql=p.QUERIES["rpc"].sql; c.rollback_ack=False
        r=p.session_work("collect",TAG,PW,"/ca",FP,-1,None,Mock(),"structural",PROV,connector=lambda *a:c)
        self.assertEqual(r["failure"],"query_failed")
        self.assertEqual(r["cleanup_failures"],["cleanup_uncertain"])
        self.assertFalse(r["rollback_ack_idle"])
        self.assertIsNone(r["value"])
        self.assertNotIn(PW,json.dumps(r))

    def test_124_dependency_unknown_kind_and_definition_fingerprint(self):
        d=fixture(); next(e for e in d["dependencies"] if e["object"]==300)["kind"]="?"
        self.rejected_both(d,"dependency_unresolved")
        d=fixture()
        c=Fake(data=d)
        r=self.structural(c,stage="definition",approved_digest=p.inventory_digest(d),approved=True)
        self.assertEqual(r["definition"]["fingerprint"],DEFINITION_FP)
        self.assertNotIn("fingerprint_input",r["definition"])
        for payload,fp in ((DEFINITION_PAYLOAD,FP),
                           (json.dumps(["different",1,['search_path=""'],["postgres=X*/postgres"]]),None),
                           (json.dumps([DEFINITION_TEXT,7,['search_path=""'],["postgres=X*/postgres"]]),None),
                           (json.dumps([DEFINITION_TEXT,1,['search_path=other'],["postgres=X*/postgres"]]),None),
                           (json.dumps([DEFINITION_TEXT,1,['search_path=""'],["anon=X/postgres"]]),None),
                           ("invalid private payload "+PW,None)):
            c=Fake(data=d); c.definition_payload=payload
            c.definition_fp=fp or hashlib.sha256(payload.encode()).hexdigest()
            self.code("rpc_mismatch",self.structural,c,stage="definition",
                      approved_digest=p.inventory_digest(d),approved=True)
            self.assertEqual(c.calls[-1][0],p.ROLLBACK)

    def test_124_locale_collation_replication_scope_and_baseline(self):
        for edit,code in ((lambda d:d["database"][0].update(locale_provider="?"),"collation_unresolved"),
            (lambda d:d["database"][0].update(default_collation_oid=999),"collation_unresolved"),
            (lambda d:d["database"][0].update(collate="different"),"server_baseline_mismatch"),
            (lambda d:d["columns"][0].update(collation=100),"dependency_unresolved"),
            (lambda d:d["indexes"][0].update(collations="999"),"collation_unresolved"),
            (lambda d:d["graph_counts"][0].update(subscriptions=1),"replication_unresolved")):
            d=fixture(); edit(d); self.rejected_both(d,code)
        for k in ("enabled","failover"):
            d=fixture(); d["subscriptions"]=[record("subscriptions",oid=19000,name="synthetic",**{k:True})]
            self.rejected_both(recount(d),"replication_unresolved")
        d=fixture(); d["subscriptions"]=[record("subscriptions",oid=19000,name="synthetic")]
        p.review_contract(recount(d),PROV)
        d["publications"]=[record("publications",oid=19001,name="synthetic")]
        d["publication_schemas"]=[record("publication_schemas",publication=19001,schema="missing")]
        self.rejected_both(recount(d),"dependency_unresolved")


class Step126Tests(unittest.TestCase):
    """Synthetic, offline startup receipt and event-trigger gate regressions."""
    code=Tests.code
    structural=Step118Tests.structural
    no_definition=Step118Tests.no_definition

    def changed(self,**changes):
        prov=deepcopy(PROV)
        prov["startup_receipt"].update(changes)
        prov["startup_receipt_sha256"]=p.sha(prov["startup_receipt"])
        return prov

    def blocked_connections(self,prov,code):
        for phase in ("collect","verify"):
            connector=Mock(side_effect=AssertionError("no connection"))
            report=p.session_work(phase,TAG,PW,"/ca",FP,-1,(117,STAMP,TAG),Mock(),
                                  "structural",prov,connector=connector)
            connector.assert_not_called()
            self.assertEqual(report["failure"],code)
            self.assertFalse(report["connected"] or report["transaction_attempted"])
            self.assertNotIn(PW,json.dumps(report))
            with patch.object(p,"check_runtime") as runtime:
                self.code(code,p.connect,TAG if phase=="collect" else TAG+"-verify",PW,"/ca",FP,prov)
                runtime.assert_not_called()

    def test_126_explicit_independent_flag_and_receipt_binding(self):
        p.validate_startup_receipt(PROV)
        for changes in ({"has_login_event":True},{"has_login_event":"false"},{"has_login_event":0},
                {"has_login_event":None},{"database_oid":0},{"database_oid":True},
                {"database_oid":2**32},{"direct_host":"synthetic.invalid"},{"project":"wrong"},
                {"database":"other"},{"server_version":170011},{"provider_version":"other"},
                {"query_inventory_sha256":FP},{"reviewed_commit":"f"*40},
                {"source_sha256":FP},{"runtime_image":"sha256:"+"f"*64},
                {"ca_sha256":"f"*64},{"server_baseline_sha256":"f"*64},
                {"locale_sha256":FP},{"preload_sha256":FP},{"unexpected":"unreviewed"},
                {"login_flag_evidence_sha256":""},{"quiet_window_evidence_sha256":"bad"},
                {"quiet_window_evidence_sha256":STARTUP["login_flag_evidence_sha256"]}):
            with self.subTest(keys=list(changes)):
                self.blocked_connections(self.changed(**changes),"provenance_mismatch")
        for key in ("startup_receipt","startup_receipt_sha256"):
            d=deepcopy(PROV); del d[key]
            self.blocked_connections(d,"provenance_mismatch")
        d=deepcopy(PROV); d["startup_receipt_sha256"]="f"*64
        self.blocked_connections(d,"provenance_mismatch")

    def test_126_time_bounds_and_connection_reserve(self):
        for changes in ({"observed_at_utc":(NOW+timedelta(seconds=10)).isoformat()},
                {"observed_at_utc":(NOW-timedelta(minutes=2)).isoformat()},
                {"quiet_start_utc":(NOW-timedelta(hours=2)).isoformat()},
                {"quiet_end_utc":(NOW-timedelta(seconds=1)).isoformat()},
                {"quiet_end_utc":(NOW+timedelta(hours=2)).isoformat()}):
            with self.subTest(keys=list(changes)):
                with patch.object(p,"utc_now",return_value=NOW):
                    self.blocked_connections(self.changed(**changes),"evidence_expired")
        for malformed in ("yesterday","2026-01-01T00:00:00","2026-01-01T00:00:00Z",True):
            self.blocked_connections(self.changed(observed_at_utc=malformed),"provenance_mismatch")
        end=p.utc_timestamp(STARTUP["quiet_end_utc"],"provenance_mismatch")
        with patch.object(p,"utc_now",return_value=end-timedelta(seconds=30)):
            for phase in ("collect","verify"):
                connector=Mock()
                report=p.session_work(phase,TAG,PW,"/ca",FP,-1,(117,STAMP,TAG),Mock(),
                                      "structural",PROV,connector=connector)
                connector.assert_not_called()
                self.assertEqual(report["failure"],"evidence_expired")

    def test_126_clock_expiry_after_runtime_checks_before_libpq(self):
        driver=Mock()
        end=p.utc_timestamp(STARTUP["quiet_end_utc"],"provenance_mismatch")
        for tag in (TAG,TAG+"-verify"):
            with patch.object(p,"utc_now",side_effect=[NOW,end]),patch.object(p,"check_environment"), \
                 patch.object(p,"check_runtime",return_value=driver),patch.object(p,"check_ca",return_value="/synthetic"):
                self.code("evidence_expired",p.connect,tag,PW,"/ca",FP,PROV)
        driver.connect.assert_not_called()

    def test_126_expiry_prevents_worker_launch_or_independent_connection(self):
        end=p.utc_timestamp(STARTUP["quiet_end_utc"],"provenance_mismatch")
        with patch.object(p,"utc_now",return_value=end),patch.object(p.multiprocessing,"get_context") as context:
            result=p.supervise("collect",TAG,PW,"/ca",FP,-1,None,"structural",PROV)
            context.assert_not_called()
            self.assertFalse(result["start_sent"])
            self.assertEqual(result["supervisor_failure"],"evidence_expired")
        with private_folder() as (fd,path,_):
            clock=Mock(return_value=NOW)
            def supervisor(phase,*args):
                self.assertEqual(phase,"collect")
                result=make_phase("collect",TAG,fd)
                clock.return_value=end
                return result
            supervise=Mock(side_effect=supervisor)
            receipt=Mock()
            with patch.object(p,"utc_now",clock):
                self.assertFalse(p.execute_collection(PW,"/ca",FP,fd,TAG,"structural",PROV,
                    supervisor=supervise,evidence=fake_evidence,receipt_sink=receipt))
            self.assertEqual(supervise.call_count,1)
            receipt.assert_not_called()
            status=json.loads((path/"status.json").read_text())
            self.assertEqual(status["status"],"HOLD")
            self.assertIn("evidence_expired",status["failure_categories"])
            self.assertFalse(status["exact_backend_absence_verified"])

    def test_126_cli_blocks_missing_or_expired_receipt_before_password_and_start(self):
        base=["--stage","structural","--project-id",p.PROJECT,"--separate-readonly-approval",
            "--confirmed-trusted-runtime-and-egress","--confirmed-quiet-window",
            "--confirmed-local-private-storage","--confirmed-structural-server-catalog-safety",
            *PROFILE_ARGS,"--reviewed-commit",PROV["reviewed_commit"],
            "--reviewed-source-sha256",PROV["source_sha256"],
            "--reviewed-runtime-image",PROV["operator_reviewed_runtime_image"],
            "--reviewed-server-version","170012","--reported-provider-version","17.12.0.002",
            "--reviewed-server-baseline-sha256",FP,"--reviewed-locale-sha256",PROFILE_KW["locale_sha"],
            "--reviewed-preload-sha256",PROFILE_KW["preload_sha"],
            "--ca-file","/synthetic","--ca-sha256",FP,"--evidence-root","/synthetic"]
        inputs=["--reviewed-startup-database-oid","500","--reviewed-login-event-flag","false",
            "--reviewed-login-event-evidence-sha256",STARTUP["login_flag_evidence_sha256"],
            "--reviewed-quiet-window-evidence-sha256",STARTUP["quiet_window_evidence_sha256"],
            "--reviewed-baseline-observed-at-utc",STARTUP["observed_at_utc"],
            "--reviewed-quiet-start-utc",STARTUP["quiet_start_utc"],
            "--reviewed-quiet-end-utc",STARTUP["quiet_end_utc"],
            "--reviewed-startup-receipt-sha256",p.sha(STARTUP)]
        end=p.utc_timestamp(STARTUP["quiet_end_utc"],"provenance_mismatch")
        for mode,extra in (("missing",[]),("expired",inputs),("password_expiry",inputs),
                           ("late_expiry",inputs),("missing_flag",inputs[:2]+inputs[4:]),("missing_records",inputs),("altered_records",inputs)):
            with self.subTest(mode=mode):
                out,err=io.StringIO(),io.StringIO()
                clock=Mock(return_value=end if mode=="expired" else NOW)
                handlers={sig:signal.getsignal(sig) for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGALRM)}
                def password():
                    if mode=="password_expiry": clock.return_value=end
                    return PW
                def execute(*a,receipt_sink,**kw):
                    receipt_sink(FP); return True
                def close(fd):
                    if mode=="late_expiry": clock.return_value=end
                try:
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(contextlib.redirect_stdout(out))
                        stack.enter_context(contextlib.redirect_stderr(err))
                        for obj,key,opts in (
                            (p.sys.stdin,"isatty",{"return_value":True}),(err,"isatty",{"return_value":True}),
                            (p,"check_environment",{}),(p,"check_runtime",{}),
                            (p,"check_ca",{"return_value":"/synthetic"}),
                            (p,"source_digest",{"return_value":PROV["source_sha256"]}),
                            (p,"utc_now",{"side_effect":clock}),(p,"read_startup_evidence",{"return_value":STARTUP_RECORDS}),(p,"bounded_open",{"side_effect":[123,124]}),
                            (p.os,"close",{"side_effect":close}),
                            (p,"connect",{"side_effect":AssertionError})):
                            stack.enter_context(patch.object(obj,key,**opts))
                        if mode=="missing_records":
                            stack.enter_context(patch.object(p,"read_startup_evidence",side_effect=p.Blocked("evidence_failed")))
                        if mode=="altered_records":
                            records=deepcopy(STARTUP_RECORDS); records["quiet"]["quiet_window_confirmed"]=False
                            stack.enter_context(patch.object(p,"read_startup_evidence",return_value=records))
                        cred=stack.enter_context(patch.object(p.getpass,"getpass",side_effect=lambda *_:password()))
                        run=stack.enter_context(patch.object(p,"execute_collection",side_effect=execute))
                        self.assertEqual(p.main(base+extra),1)
                        if mode not in ("password_expiry","late_expiry"): cred.assert_not_called()
                        if mode!="late_expiry": run.assert_not_called()
                        p.connect.assert_not_called()
                    self.assertIn("evidence_failed" if mode=="missing_records" else "provenance_mismatch" if mode.startswith("missing") or mode=="altered_records" else "evidence_expired",
                                  err.getvalue())
                    self.assertNotIn("Private status receipt SHA-256",out.getvalue())
                    self.assertNotIn(PW,out.getvalue()+err.getvalue())
                finally:
                    for sig,handler in handlers.items(): signal.signal(sig,handler)
                    p.STOP_REQUESTED=False

    def test_126_live_catalog_flag_and_oid_reconciled_before_source(self):
        for field,value,code in (("has_login_event",True,"startup_unproven"),
                                  ("oid",501,"server_baseline_mismatch")):
            data=fixture(); data["database"][0][field]=value
            for stage in ("structural","definition"):
                conn=Fake(data=data)
                self.code(code,self.structural,conn,stage=stage,
                          approved_digest=p.inventory_digest(data),approved=True)
                self.assertNotIn(p.QUERIES["routines"].sql,[q for q,_ in conn.calls])
                self.no_definition(conn)
                self.assertEqual(conn.calls[-1][0],p.ROLLBACK)
            conn=Fake(data=data,tag=TAG+"-verify",pid=118)
            self.code(code,p.verify_absence,conn,TAG,(117,STAMP,TAG),prov=PROV)
            self.assertNotIn(p.ABSENT,[q for q,_ in conn.calls])
            self.assertEqual(conn.calls[-1][0],p.ROLLBACK)

    def event_fixture(self):
        d=fixture()
        d["types"].append(record("types",oid=3838,schema="pg_catalog",name="event_trigger",kind="p",category="P",
            namespace=11,owner=10,defined=True,length="4",byval=True,input=3594,output=3595))
        for oid,name,ret,args,strict in ((3594,"event_trigger_in",3838,"2275",False),
                                         (3595,"event_trigger_out",2275,"3838",True)):
            d["routine_catalog"].append(record("routine_catalog",oid=oid,schema="pg_catalog",name=name,
                namespace=11,owner=10,language="internal",language_oid=12,kind="f",return_oid=ret,args=args,
                nargs=1,strict=strict,internal_source=name,parallel="s",volatility="i",cost="1",rows="0"))
        r=record("routines",oid=18001,schema="public",name="synthetic_event",owner=1,kind="f",language="plpgsql",
            language_oid=16390,namespace=2200,args="",return_oid=3838,raw_source="synthetic-only",
            volatility="v",parallel="u",cost="100",rows="0")
        d["routines"].append(r)
        d["routine_catalog"].append(record("routine_catalog",**r))
        d["event_triggers"].append(record("event_triggers",oid=18000,name="disabled_synthetic",
            event="login",enabled="D",owner=1,function=18001))
        add_dep(d,"pg_proc",18001,"pg_namespace",2200,"n")
        add_dep(d,"pg_proc",18001,"pg_language",16390,"n")
        add_dep(d,"pg_event_trigger",18000,"pg_proc",18001,"n")
        return recount(d)

    def test_126_event_declaration_and_dependencies_before_source(self):
        d=self.event_fixture()
        p.review_event_trigger_functions(d)
        # Verify the positive early inventory gate without invoking any function.
        conn=Fake(data=d,tag=TAG+"-verify",pid=118)
        p.verify_absence(conn,TAG,(117,STAMP,TAG),prov=PROV)
        self.assertNotIn(p.QUERIES["routines"].sql,[q for q,_ in conn.calls])
        self.no_definition(conn)
        conn=Fake(data=d)
        p.start_readonly(conn)
        # Sentinel stops before routine text; positive gate must reach it.
        original=p.query_metadata
        def query(c,key,**kw):
            if key=="routines": raise p.Blocked("evidence_failed")
            return original(c,key,**kw)
        with patch.object(p,"query_metadata",side_effect=query):
            self.code("evidence_failed",p.collect_catalogs,conn,prov=PROV)
        p.rollback(conn)
        def find(d,key,oid): return next(x for x in d[key] if x["oid"]==oid)
        changes=[
            lambda d:d["event_triggers"][0].update(function=99999),
            lambda d:d["routine_catalog"].remove(find(d,"routine_catalog",18001)),
            lambda d:find(d,"routine_catalog",18001).update(return_oid=2279),
            lambda d:find(d,"routine_catalog",18001).update(nargs=1,args="20"),
            lambda d:find(d,"routine_catalog",18001).update(owner=99999),
            lambda d:find(d,"routine_catalog",18001).update(namespace=99999),
            lambda d:find(d,"routine_catalog",18001).update(language_oid=99999),
            lambda d:find(d,"routine_catalog",18001).update(set_return=True),
            lambda d:find(d,"types",3838).update(output=2293),
            lambda d:find(d,"routine_catalog",3594).update(strict=True),
            lambda d:d["dependencies"].pop(),
            lambda d:d["dependencies"][-1].update(kind="a"),
            lambda d:d["dependencies"].append(dict(d["dependencies"][-1])),
            lambda d:add_dep(d,"pg_event_trigger",18002,"pg_proc",18001,"n"),
            lambda d:add_dep(d,"pg_event_trigger",18000,"pg_extension",99999,"e"),
            lambda d:d["event_triggers"][0].update(owner=16020)]
        for i,mut in enumerate(changes):
            with self.subTest(case=i):
                d=self.event_fixture(); mut(d); recount(d)
                for stage in ("structural","definition"):
                    c=Fake(data=d)
                    self.code("startup_unproven",self.structural,c,stage=stage,
                              approved_digest=p.inventory_digest(d),approved=True)
                    self.assertNotIn(p.QUERIES["routines"].sql,[q for q,_ in c.calls])
                    self.no_definition(c)
                    self.assertEqual(c.calls[-1][0],p.ROLLBACK)
                c=Fake(data=d,tag=TAG+"-verify",pid=118)
                self.code("startup_unproven",p.verify_absence,c,TAG,(117,STAMP,TAG),prov=PROV)
                self.assertNotIn(p.ABSENT,[q for q,_ in c.calls])
                self.assertEqual(c.calls[-1][0],p.ROLLBACK)

    def test_126_prior_evidence_requires_current_bounded_receipt(self):
        with private_folder() as (fd,path,_):
            c=Fake(); report=p.session_work("collect",TAG,PW,"/ca",FP,fd,None,Mock(),"structural",PROV,
                                           connector=lambda *a:c)
            meta=json.loads((path/"metadata.private.json").read_text())
            inv=report["inventory_sha256"]
            collect=make_phase("collect",TAG,fd,write=False); collect["report"]=report
            status={"run_id":TAG,"stage":"structural","project":p.PROJECT,"provenance":PROV,
                    "time_utc":p.utc_now().isoformat(),"approved_prior_inventory_sha256":None,
                    "collection":collect,"verification":make_phase("verify",TAG,fd),
                    "cleanup_disposition":"EXACT_IDENTITY_ABSENT","requires_human_review":True,
                    "status":"STRUCTURAL_PENDING_REVIEW","metadata_sha256":report["value"],
                    "inventory_sha256":inv,"failure_categories":[],"cleanup_failure_categories":[],
                    "exact_backend_absence_verified":True,"live_authorization_test_approved":False}
            for target,value in ((None,None),("meta",(NOW-timedelta(minutes=2)).isoformat()),
                                 ("status",(NOW+timedelta(hours=2)).isoformat()),
                                 ("status",STARTUP["quiet_start_utc"])):
                m,s=deepcopy(meta),deepcopy(status)
                if target=="meta": m["time_utc"]=value
                if target=="status": s["time_utc"]=value
                raw=p.canon(m); md=hashlib.sha256(raw).hexdigest()
                s["metadata_sha256"]=md; s["collection"]["report"]["value"]=md
                statusraw=p.canon(s); sd=hashlib.sha256(statusraw).hexdigest()
                with patch.object(p,"private_read",side_effect=[raw,statusraw]):
                    if target is None: self.assertTrue(p.validate_prior(fd,TAG,inv,md,sd,PROV))
                    else: self.code("inventory_drift",p.validate_prior,fd,TAG,inv,md,sd,PROV)


class Step128Tests(unittest.TestCase):
    """All records, clocks, credentials and connections here are synthetic."""
    code=Tests.code
    structural=Step118Tests.structural
    no_definition=Step118Tests.no_definition
    event_fixture=Step126Tests.event_fixture

    def test_128_protected_canonical_record_intake(self):
        with private_folder() as (_,path,rootfd):
            files=[path.parent/n for n in p.STARTUP_EVIDENCE_NAMES]
            for file,kind in zip(files,("login","quiet")):
                file.write_bytes(p.canon(STARTUP_RECORDS[kind])); file.chmod(0o600)
            self.assertEqual(p.read_startup_evidence(rootfd),STARTUP_RECORDS)
            original=files[0].read_bytes()
            for raw,code in ((original+b"\n","provenance_mismatch"),
                             (b'{"kind":"one","kind":"two"}',"provenance_mismatch"),
                             (b'[]',"provenance_mismatch"),
                             (b"x"*(p.MAX_STARTUP_EVIDENCE_BYTES+1),"evidence_failed")):
                files[0].write_bytes(raw)
                self.code(code,p.read_startup_evidence,rootfd)
            files[0].write_bytes(original); files[0].chmod(0o644)
            self.code("evidence_failed",p.read_startup_evidence,rootfd)
            files[0].chmod(0o600)
            link=path.parent/"other"
            os.link(files[0],link)
            self.code("evidence_failed",p.read_startup_evidence,rootfd)
            files[0].unlink(); files[0].symlink_to(link)
            self.code("evidence_failed",p.read_startup_evidence,rootfd)
            files[0].unlink()
            self.code("evidence_failed",p.read_startup_evidence,rootfd)
            # Intake names must not become valid output destinations.
            self.code("evidence_failed",p.private_write,rootfd,p.STARTUP_EVIDENCE_NAMES[0],{})

    def test_128_receipt_cannot_renew_original_records(self):
        renewed=deepcopy(PROV)
        for key in ("observed_at_utc","quiet_start_utc","quiet_end_utc"):
            renewed["startup_receipt"][key]=(p.utc_timestamp(STARTUP[key],"provenance_mismatch")+timedelta(days=1)).isoformat()
        renewed["startup_receipt_sha256"]=p.sha(renewed["startup_receipt"])
        with patch.object(p,"utc_now",return_value=NOW+timedelta(days=1)):
            Step126Tests.blocked_connections(self,renewed,"provenance_mismatch")
        for mutation in (
            lambda d:d.pop("startup_evidence_records"),
            lambda d:d["startup_evidence_records"].pop("quiet"),
            lambda d:d["startup_evidence_records"]["login"].update(has_login_event=0),
            lambda d:d["startup_evidence_records"]["quiet"].update(quiet_window_confirmed=False),
            lambda d:d["startup_evidence_records"]["login"].update(observed_at_utc=STARTUP["quiet_start_utc"]),
            lambda d:d["startup_evidence_records"]["quiet"].update(unreviewed=PW),
            lambda d:d["startup_evidence_records"].update(login=d["startup_evidence_records"]["quiet"]),
            lambda d:d["startup_evidence_records"]["login"].update(database_oid=501)):
            bad=deepcopy(PROV); mutation(bad)
            Step126Tests.blocked_connections(self,bad,"provenance_mismatch")
        # Even a newly hashed altered record cannot contradict the receipt.
        bad=deepcopy(PROV); bad["startup_evidence_records"]["quiet"]["quiet_end_utc"]=STARTUP["observed_at_utc"]
        bad["startup_receipt"]["quiet_window_evidence_sha256"]=p.sha(bad["startup_evidence_records"]["quiet"])
        bad["startup_receipt_sha256"]=p.sha(bad["startup_receipt"])
        Step126Tests.blocked_connections(self,bad,"provenance_mismatch")

    def test_128_expiry_withholds_both_source_dispatches(self):
        end=p.utc_timestamp(STARTUP["quiet_end_utc"],"provenance_mismatch")
        original=p.query_metadata
        for stage in ("structural","definition"):
            for expiry in ("wall","monotonic"):
                wall=Mock(return_value=NOW); mono=Mock(return_value=100.)
                c=Fake()
                def query(conn,key,**kw):
                    self.assertNotEqual(key,"routines")
                    result=original(conn,key,**kw)
                    if key=="catalog_ids":
                        if expiry=="wall": wall.return_value=end
                        else: mono.return_value=100.+p.EVIDENCE_MAX_AGE_SECONDS
                    return result
                with patch.object(p,"utc_now",wall),patch.object(p.time,"monotonic",mono),patch.object(p,"query_metadata",side_effect=query):
                    r=p.session_work("collect",TAG,PW,"/ca",FP,-1,None,Mock(),stage,PROV,
                        approved_digest=p.inventory_digest(c.data),approved=True,connector=lambda *a:c)
                self.assertEqual(r["failure"],"evidence_expired")
                self.assertTrue(r["rollback_ack_idle"] and r["closed"])
                self.assertNotIn(p.QUERIES["routines"].sql,[q for q,_ in c.calls])
                self.no_definition(c)
        # A valid definition gate is not a license to dispatch after expiry.
        for expiry in ("wall","monotonic"):
            wall=Mock(return_value=NOW); mono=Mock(return_value=200.); c=Fake()
            approve=p.approve_definition
            def gate(*args):
                value=approve(*args)
                if expiry=="wall": wall.return_value=end
                else: mono.return_value=200.+p.EVIDENCE_MAX_AGE_SECONDS
                return value
            with patch.object(p,"utc_now",wall),patch.object(p.time,"monotonic",mono),patch.object(p,"approve_definition",side_effect=gate):
                r=p.session_work("collect",TAG,PW,"/ca",FP,-1,None,Mock(),"definition",PROV,
                    approved_digest=p.inventory_digest(c.data),approved=True,connector=lambda *a:c)
            self.assertEqual(r["failure"],"evidence_expired")
            self.assertTrue(r["rollback_ack_idle"] and r["closed"]); self.no_definition(c)

    def test_128_original_monotonic_deadline_survives_worker_handoff(self):
        wall=Mock(return_value=NOW); mono=Mock(return_value=100.)
        @p.freshness_context
        def anchor():
            p.require_profile(PROV)
            return p._FRESHNESS.get()[0]
        with patch.object(p,"utc_now",wall),patch.object(p.time,"monotonic",mono):
            guard=anchor()
            mono.return_value=guard.deadline+1
            with patch.object(p,"receive_folder",return_value=123),patch.object(p,"check_dir"), \
                 patch.object(p,"receive",return_value={"kind":"start"}),patch.object(p,"session_work") as session, \
                 patch.object(p,"send") as send,patch.object(p.os,"close") as close:
                p.worker(Mock(),"collect",TAG,PW,"/ca",FP,None,"structural",PROV,None,False,guard)
            session.assert_not_called(); self.assertEqual(close.call_args_list.count(unittest.mock.call(123)),1)
            self.assertEqual(send.call_args.args[1]["value"]["failure"],"evidence_expired")
            self.assertNotIn(PW,str(send.call_args.args[1]))
        # Parent phase boundaries cannot silently take a fresh clock anchor.
        with private_folder() as (fd,path,_):
            mono.return_value=100.
            def supervisor(phase,*args):
                self.assertEqual(phase,"collect")
                value=make_phase("collect",TAG,fd)
                mono.return_value=100.+p.EVIDENCE_MAX_AGE_SECONDS
                return value
            sup=Mock(side_effect=supervisor); receipt=Mock()
            with patch.object(p,"utc_now",wall),patch.object(p.time,"monotonic",mono):
                self.assertFalse(p.execute_collection(PW,"/ca",FP,fd,TAG,"structural",PROV,
                    supervisor=sup,evidence=fake_evidence,receipt_sink=receipt))
            self.assertEqual(sup.call_count,1); receipt.assert_not_called()
            self.assertIn("evidence_expired",json.loads((path/"status.json").read_text())["failure_categories"])

    def test_128_event_catalog_anchors_and_scoped_edges(self):
        def item(d,key,oid): return next(x for x in d[key] if x["oid"]==oid)
        def owner(d):
            item(d,"routine_catalog",18001)["owner"]=16020
        def duplicate_extension(d):
            add_dep(d,"pg_event_trigger",18000,"pg_extension",16389,"e")
            d["dependencies"].append(dict(d["dependencies"][-1]))
        def duplicate_handler(d):
            d["dependencies"].append(dict(next(x for x in d["dependencies"] if
                x["class"]==p.CATALOG_OIDS["pg_language"] and x["kind"]=="n")))
        changes=(
            lambda d:item(d,"types",3838).update(typmodin=2292),
            lambda d:item(d,"types",3838).update(typmodout=2293),
            lambda d:item(d,"types",2275).update(receive=0),
            lambda d:item(d,"routine_catalog",2501).update(volatility="i"),
            lambda d:item(d,"routine_catalog",2246).update(args="20"),
            lambda d:item(d,"languages",12).update(handler=13),
            lambda d:item(d,"languages",12).update(validator=0),
            lambda d:item(d,"namespaces",11).update(owner=1),
            lambda d:item(d,"languages",16390).update(trusted=False),
            lambda d:item(d,"routine_catalog",18001).update(support=13),
            lambda d:item(d,"routine_catalog",18001).update(has_sql_body=True),
            lambda d:item(d,"routine_catalog",16391).update(standard_plpgsql_symbol=False),
            owner,duplicate_extension,duplicate_handler,
            lambda d:add_dep(d,"pg_proc",18001,"pg_namespace",2200,"n"),
            lambda d:d["dependencies"].remove(next(x for x in d["dependencies"] if x["object"]==18001 and x["refclass"]==p.CATALOG_OIDS["pg_language"])),
            lambda d:item(d,"routine_catalog",18001).update(language="sql",language_oid=14),
        )
        for case,change in enumerate(changes):
            with self.subTest(case=case):
                d=self.event_fixture(); change(d); recount(d)
                for stage in ("structural","definition"):
                    c=Fake(data=d)
                    r=p.session_work("collect",TAG,PW,"/ca",FP,-1,None,Mock(),stage,PROV,
                        approved_digest=p.inventory_digest(d),approved=True,connector=lambda *a:c)
                    self.assertEqual(r["failure"],"startup_unproven")
                    self.assertTrue(r["rollback_ack_idle"] and r["closed"])
                    self.assertNotIn(p.QUERIES["routines"].sql,[q for q,_ in c.calls]); self.no_definition(c)
                c=Fake(data=d,tag=TAG+"-verify",pid=118)
                self.code("startup_unproven",p.verify_absence,c,TAG,(117,STAMP,TAG),prov=PROV)
                self.assertNotIn(p.ABSENT,[q for q,_ in c.calls]); self.assertEqual(c.calls[-1][0],p.ROLLBACK)
        # An unpinned event-function owner has exactly the expected edge;
        # an independently resolved single extension membership is allowed.
        d=self.event_fixture(); owner(d)
        d["shared_dependencies"].append(record("shared_dependencies",database=500,
            **{"class":p.CATALOG_OIDS["pg_proc"],"object":18001,"refclass":p.CATALOG_OIDS["pg_authid"],
               "refobject":16020,"kind":"o"}))
        add_dep(d,"pg_event_trigger",18000,"pg_extension",16389,"e")
        p.review_event_trigger_functions(recount(d))
        c=Fake(data=d,tag=TAG+"-verify",pid=118)
        p.verify_absence(c,TAG,(117,STAMP,TAG),prov=PROV)
        self.assertNotIn(p.QUERIES["routines"].sql,[q for q,_ in c.calls]); self.no_definition(c)

    def test_128_empty_event_inventory_requires_independent_edge_checks(self):
        c=Fake(tag=TAG+"-verify",pid=118)
        p.verify_absence(c,TAG,(117,STAMP,TAG),prov=PROV)
        sqls=[q for q,_ in c.calls]
        for key in p.EVENT_EDGE_KEYS: self.assertIn(p.QUERIES[key].sql,sqls)
        for key in p.EVENT_DECLARATION_KEYS: self.assertNotIn(p.QUERIES[key].sql,sqls)
        self.assertIn(p.ABSENT,sqls)
        for case in ("dependency","reverse_dependency","shared_dependency","count","shared_count","catalog"):
            d=fixture()
            if case=="dependency":
                add_dep(d,"pg_event_trigger",18000,"pg_proc",18001,"n"); recount(d)
            elif case=="reverse_dependency":
                add_dep(d,"pg_proc",18001,"pg_event_trigger",18000,"n"); recount(d)
            elif case=="shared_dependency":
                d["shared_dependencies"].append(record("shared_dependencies",database=500,
                    **{"class":p.CATALOG_OIDS["pg_event_trigger"],"object":18000,
                       "refclass":p.CATALOG_OIDS["pg_authid"],"refobject":16020,"kind":"o"})); recount(d)
            elif case=="count": d["graph_counts"][0]["dependencies"]+=1
            elif case=="shared_count": d["graph_counts"][0]["shared_dependencies"]+=1
            else: next(x for x in d["catalog_ids"] if x["name"]=="pg_event_trigger")["oid"]=99999
            code="startup_unproven" if case in ("dependency","reverse_dependency","shared_dependency") else "dependency_unresolved"
            c=Fake(data=d,tag=TAG+"-verify",pid=118)
            self.code(code,p.verify_absence,c,TAG,(117,STAMP,TAG),prov=PROV)
            self.assertNotIn(p.ABSENT,[q for q,_ in c.calls])
            self.assertEqual(c.calls[-1][0],p.ROLLBACK)
            self.no_definition(c)

if __name__=="__main__": unittest.main()
