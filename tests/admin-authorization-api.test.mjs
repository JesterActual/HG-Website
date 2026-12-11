import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { onRequest } from "../functions/api/member.js";

const origin="https://dev.hostilegroundevents.com";
const uid="11111111-1111-4111-8111-111111111111";
const target="22222222-2222-4222-8222-222222222222";
const user={id:uid,email:"admin@example.invalid",email_confirmed_at:"2026-12-01T00:00:00Z"};
const token=aal=>["head",Buffer.from(JSON.stringify({aal})).toString("base64url"),"sig"].join(".");
const body={kind:"permission",targetUserId:target,permissionKey:"academy.catalog.view",
  effect:"deny",expectedRevision:0,reason:"Test-only authorization change"};
function context({enabled=false,aal="aal2",payload=body,originHeader=origin}={}){
  return {
    env:{
      HG_ALLOWED_ORIGIN:origin,HG_SUPABASE_URL:"https://msyfebqblforuvohwxpr.supabase.co",
      HG_SUPABASE_PUBLISHABLE_KEY:"sb_publishable_test_key",
      HG_AUTHZ_ADMIN_WRITES_ENABLED:enabled?"true":"false"
    },
    request:new Request(origin+"/api/member?action=admin_change",{
      method:"POST",
      headers:{"Content-Type":"application/json","Origin":originHeader,
        "Sec-Fetch-Site":"same-origin","X-HG-Request":"1","Cookie":"__Host-hg_at="+token(aal)},
      body:JSON.stringify(payload)
    })
  };
}
const response=(data,status=200)=>new Response(JSON.stringify(data),
  {status,headers:{"Content-Type":"application/json"}});
async function runWithBackend(options,fn){
  const saved=globalThis.fetch;
  let writes=0,payload=null;
  globalThis.fetch=async(url,request)=>{
    const path=new URL(url).pathname;
    if(path==="/auth/v1/user")return response(user);
    if(path==="/rest/v1/rpc/hg_admin_change_authorization"){
      writes++;payload=JSON.parse(request.body);
      return response(options?.rpcResponse || {ok:true,changed:true,revision:1});
    }
    throw Error("Unexpected upstream path: "+path);
  };
  try{return await fn(()=>({writes,payload}));}
  finally{globalThis.fetch=saved;}
}
test("administration API disabled by default, even with authenticated AAL2",async()=>{
  await runWithBackend({},async state=>{
    const r=await onRequest(context());
    assert.equal(r.status,503);
    assert.equal(state().writes,0);
  });
});
test("password-only session cannot write even if gate is deliberately enabled",async()=>{
  await runWithBackend({},async state=>{
    const r=await onRequest(context({enabled:true,aal:"aal1"}));
    assert.equal(r.status,403);
    assert.equal(state().writes,0);
  });
});
test("cross-site POST blocked before RPC",async()=>{
  await runWithBackend({},async state=>{
    const r=await onRequest(context({enabled:true,originHeader:"https://external.invalid"}));
    assert.equal(r.status,403);
    assert.equal(state().writes,0);
  });
});
test("invalid requested role and permission input is never sent upstream",async()=>{
  for (const payload of [
    {...body,targetUserId:"someone-else"},
    {...body,expectedRevision:-1},
    {...body,expectedRevision:1.5},
    {...body,kind:"role",nextRole:"site_admin"},
    {...body,permissionKey:"site.settings.manage;drop table"},
    {...body,effect:"escalate"},
    {...body,reason:"x".repeat(301)}
  ]){
    await runWithBackend({},async state=>{
      const r=await onRequest(context({enabled:true,payload}));
      assert.equal(r.status,400);
      assert.equal(state().writes,0);
    });
  }
});
test("server passes only target/change fields to RPC, never actor role or user ID",async()=>{
  await runWithBackend({},async state=>{
    const r=await onRequest(context({enabled:true}));
    assert.equal(r.status,200);
    assert.equal(state().writes,1);
    assert.deepEqual(Object.keys(state().payload).sort(),[
      "p_change_kind","p_effect","p_expected_revision","p_next_role",
      "p_permission_key","p_reason","p_target"].sort());
    assert.equal(state().payload.p_target,target);
  });
});
test("RPC denials are returned as forbidden, conflicts as 409",async()=>{
  for (const [code,status] of [["equal_or_higher_role",403],["revision_conflict",409]]){
    await runWithBackend({rpcResponse:{ok:false,code}},async()=>{
      const r=await onRequest(context({enabled:true}));
      assert.equal(r.status,status);
    });
  }
});
test("database proposal keeps direct function EXECUTE revoked for everyone",()=>{
  const sql=readFileSync(new URL("../docs/sql/step-50d55-admin-authorization-dev-review.sql",import.meta.url),"utf8");
  assert.match(sql,/security definer/i);
  assert.match(sql,/set search_path = ''/);
  assert.match(sql,/pg_advisory_xact_lock\(508055\)/);
  assert.match(sql,/auth\.uid\(\)/);
  assert.match(sql,/auth\.jwt\(\)->>'aal'/);
  assert.match(sql,/auth\.sessions/);
  assert.match(sql,/permission_audit_events/);
  assert.match(sql,/member_permission_revisions/);
  assert.match(sql,/revoke all on function public\.hg_admin_change_authorization\([\s\S]*?from public,anon,authenticated;/i);
  assert.doesNotMatch(sql,/grant execute on function public\.hg_admin_change_authorization/i);
});
test("SQL proposal rejects Site Admin override and unauthorized site-admin promotion",()=>{
  const sql=readFileSync(new URL("../docs/sql/step-50d55-admin-authorization-dev-review.sql",import.meta.url),"utf8");
  assert.match(sql,/v_target_rank = 3/);
  assert.match(sql,/p_target = v_actor/);
  assert.match(sql,/p_next_role not in \('member','instructor','academy_admin'\)/);
  assert.match(sql,/v_actor_rank = 2 and v_target_rank >= 2/);
  assert.match(sql,/role_transition_controls_unheld_permission/);
  assert.match(sql,/revision_conflict/);
});
