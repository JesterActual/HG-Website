import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { onRequest } from "../functions/api/member.js";

const origin="https://dev.hostilegroundevents.com";
const hash56="a".repeat(56),hash64="b".repeat(64);
function renderConfirmation(token,type="recovery"){
  const source=readFileSync(new URL("../auth-confirm.js",import.meta.url),"utf8");
  const elements={
    status:{textContent:""},
    confirm:{hidden:true,disabled:false,addEventListener(name,fn){this.click=fn;}}
  };
  let currentUrl=origin+"/auth/confirm.html?token_hash="+encodeURIComponent(token)+"&type="+type;
  const context={
    document:{getElementById:id=>elements[id]},
    location:{get search(){return new URL(currentUrl).search;}},
    history:{replaceState(_a,_b,next){currentUrl=origin+next;}},
    URLSearchParams,fetch:async()=>{throw Error("Not part of render check")}
  };
  vm.runInNewContext(source,context);
  return {buttonVisible:!elements.confirm.hidden,url:currentUrl,status:elements.status.textContent};
}
function contextForBackend(tokenHash,type="recovery"){
  return {
    env:{HG_ALLOWED_ORIGIN:origin,HG_SUPABASE_URL:"https://msyfebqblforuvohwxpr.supabase.co",HG_SUPABASE_PUBLISHABLE_KEY:"sb_publishable_test"},
    request:new Request(origin+"/api/member?action=confirm",{
      method:"POST",
      headers:{"Origin":origin,"Sec-Fetch-Site":"same-origin","X-HG-Request":"1","Content-Type":"application/json"},
      body:JSON.stringify({tokenHash,type})
    })
  };
}
async function exerciseBackend(token,type="recovery"){
  let verifyCalls=0, forwardedToken=null;
  const original=globalThis.fetch;
  globalThis.fetch=async(url,options)=>{
    if(!String(url).endsWith("/auth/v1/verify"))throw Error("unexpected upstream request");
    verifyCalls++;
    forwardedToken=JSON.parse(options.body).token_hash;
    return new Response(JSON.stringify({error:"invalid verification token"}),{status:400,headers:{"Content-Type":"application/json"}});
  };
  try{
    const response=await onRequest(contextForBackend(token,type));
    return {status:response.status,verifyCalls,forwardedToken,body:await response.json()};
  }finally{globalThis.fetch=original;}
}
test("56-character SHA-224 token is accepted by confirmation UI and scrubbed from URL",()=>{
  const r=renderConfirmation(hash56);
  assert.equal(r.buttonVisible,true);
  assert.equal(r.url,origin+"/auth/confirm.html");
  assert.doesNotMatch(r.status,/incomplete or invalid/);
});
test("legacy 64-character hexadecimal hash remains accepted",()=>{
  assert.equal(renderConfirmation(hash64).buttonVisible,true);
});
test("PKCE-prefixed SHA-224 token is accepted",()=>{
  assert.equal(renderConfirmation("pkce_"+hash56).buttonVisible,true);
});
test("malformed, absent, and wrong-type tokens fail closed and are scrubbed",()=>{
  for(const token of ["","not-a-token","c".repeat(55),"c".repeat(57),"c".repeat(128),"a".repeat(55)+"Z"]){
    const r=renderConfirmation(token);
    assert.equal(r.buttonVisible,false,token.length);
    assert.equal(r.url,origin+"/auth/confirm.html");
  }
  assert.equal(renderConfirmation(hash56,"invite").buttonVisible,false);
});
test("backend forwards 56-char hash for Supabase verification, no automatic session",async()=>{
  const r=await exerciseBackend(hash56);
  assert.equal(r.verifyCalls,1);
  assert.equal(r.forwardedToken,hash56);
  assert.equal(r.status,400);
  assert.ok(r.body.error);
});
test("backend recognizes PKCE-prefixed hashes but still requires upstream verification",async()=>{
  const r=await exerciseBackend("pkce_"+hash56);
  assert.equal(r.verifyCalls,1);
  assert.equal(r.status,400);
});
test("backend rejects malformed token without contacting Supabase",async()=>{
  const r=await exerciseBackend("1234");
  assert.equal(r.verifyCalls,0);
  assert.equal(r.status,400);
});