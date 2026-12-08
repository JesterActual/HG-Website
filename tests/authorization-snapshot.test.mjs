import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { onRequest } from "../functions/api/member.js";

const devOrigin = "https://dev.hostilegroundevents.com";
const supabase = "https://msyfebqblforuvohwxpr.supabase.co";
const userId = "11111111-1111-4111-8111-111111111111";
const verifiedUser = {id:userId,email:"operator@example.invalid",email_confirmed_at:"2026-01-01T00:00:00Z"};
const token = aal => ["test", Buffer.from(JSON.stringify({aal})).toString("base64url"), "signature"].join(".");
const requestContext = ({aal="aal2", enabled=true}={}) => ({
  env:{
    HG_ALLOWED_ORIGIN:devOrigin,
    HG_SUPABASE_URL:supabase,
    HG_SUPABASE_PUBLISHABLE_KEY:"sb_publishable_test_only",
    HG_AUTHZ_READ_ENABLED:enabled?"true":"false"
  },
  request:new Request(devOrigin+"/api/member?action=authorization",{
    method:"GET",
    headers:{"Cookie":"__Host-hg_at="+token(aal)}
  })
});
const catalog=[
  {permission_key:"profile.self.view",category:"account",display_label:"View own profile",
   help_text:"See your own member profile.",assignable:true,academy_scoped:false,feature_available:true},
  {permission_key:"site.settings.manage",category:"site_admin",display_label:"Manage site",
   help_text:"Change protected site settings.",assignable:true,academy_scoped:false,feature_available:false}
];
const defaults=[{role:"member",permission_key:"profile.self.view"}];
const response=(data,status=200)=>new Response(JSON.stringify(data),
  {status,headers:{"Content-Type":"application/json"}});
async function withFetch(stub,fn){
  const previous=globalThis.fetch;
  globalThis.fetch=stub;
  try{return await fn();}finally{globalThis.fetch=previous;}
}
function backend({snapshot,verified=true,rpcStatus=200}={}){
  let rpcCalls=0;
  return {
    fetch:async url=>{
      const path=new URL(url).pathname;
      if(path==="/auth/v1/user")return response(verified?verifiedUser:
        {...verifiedUser,email_confirmed_at:null});
      if(path==="/rest/v1/rpc/hg_my_authorization_snapshot"){
        rpcCalls++;
        return response(snapshot||{},rpcStatus);
      }
      throw Error("Unexpected Supabase endpoint: "+path);
    },
    rpcCalls:()=>rpcCalls
  };
}

test("authorization feature is disabled until separately approved",async()=>{
  const b=backend({snapshot:{roles:[],catalog,roleDefaults:defaults,overrides:[]}});
  await withFetch(b.fetch,async()=>{
    const res=await onRequest(requestContext({enabled:false}));
    assert.equal(res.status,503);
    assert.equal(b.rpcCalls(),0);
  });
});
test("AAL1 session never reaches protected authorization RPC",async()=>{
  const b=backend({snapshot:{roles:[],catalog,roleDefaults:defaults,overrides:[]}});
  await withFetch(b.fetch,async()=>{
    const res=await onRequest(requestContext({aal:"aal1"}));
    assert.equal(res.status,403);
    assert.equal(b.rpcCalls(),0);
  });
});
test("email-unverified session never reaches protected authorization RPC",async()=>{
  const b=backend({verified:false});
  await withFetch(b.fetch,async()=>{
    const res=await onRequest(requestContext());
    assert.equal(res.status,401);
    assert.equal(b.rpcCalls(),0);
  });
});
test("AAL2 Site Admin always inherits every key, including unpublished features",async()=>{
  const b=backend({snapshot:{
    roles:[{role:"site_admin"}],catalog,roleDefaults:defaults,
    overrides:[{permission_key:"site.settings.manage",effect:"deny"}]
  }});
  await withFetch(b.fetch,async()=>{
    const res=await onRequest(requestContext());
    assert.equal(res.status,200);
    const out=await res.json();
    assert.equal(out.role,"site_admin");
    assert.equal(out.permissions.length,2);
    assert.equal(out.permissions.every(p=>p.enabled===true),true);
    assert.equal(out.permissions.find(p=>p.key==="site.settings.manage").available,false);
    assert.equal(out.permissions.every(p=>p.source==="site_admin_inherited"),true);
    assert.equal(b.rpcCalls(),1);
  });
});
test("member override denies inherited permission",async()=>{
  const b=backend({snapshot:{
    roles:[],catalog,roleDefaults:defaults,
    overrides:[{permission_key:"profile.self.view",effect:"deny"}]
  }});
  await withFetch(b.fetch,async()=>{
    const res=await onRequest(requestContext());
    assert.equal(res.status,200);
    const out=await res.json();
    assert.equal(out.role,"member");
    assert.equal(out.permissions.find(p=>p.key==="profile.self.view").enabled,false);
    assert.equal(out.permissions.find(p=>p.key==="site.settings.manage").enabled,false);
  });
});
test("an invalid or inaccessible trusted snapshot fails closed",async()=>{
  const b=backend({snapshot:{}});
  await withFetch(b.fetch,async()=>{
    const res=await onRequest(requestContext());
    assert.equal(res.status,503);
  });
});
test("upstream RPC error does not return privileged information",async()=>{
  const b=backend({snapshot:{error:"private database details"},rpcStatus:403});
  await withFetch(b.fetch,async()=>{
    const res=await onRequest(requestContext());
    assert.equal(res.status,503);
    assert.doesNotMatch(await res.text(),/private database details/);
  });
});
test("review SQL derives identity from auth.uid and grants no anonymous execute",()=>{
  const sql=readFileSync(new URL("../docs/sql/step-50d31-my-authorization-snapshot-dev-review.sql",import.meta.url),"utf8");
  assert.match(sql,/auth\.uid\(\)/);
  assert.match(sql,/auth\.jwt\(\)->>'aal'/);
  assert.match(sql,/security definer/i);
  assert.match(sql,/set search_path = ''/);
  assert.match(sql,/revoke all on function public\.hg_my_authorization_snapshot\(\) from public, anon, authenticated/i);
  assert.match(sql,/grant execute on function public\.hg_my_authorization_snapshot\(\) to authenticated/i);
  assert.doesNotMatch(sql,/hg_my_authorization_snapshot\([^)]*(user_id|p_uid)/i);
});
