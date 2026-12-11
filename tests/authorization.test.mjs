import test from "node:test";
import assert from "node:assert/strict";
import {highestRole, resolvePermissions, authorizePermissionChange,
  authorizeRoleChange, authorizeAdminDirectory} from "../functions/_lib/authorization.mjs";

const catalog = [
  ["profile.self.view",false,true],
  ["profile.self.edit",false,true],
  ["academy.catalog.view",true,true],
  ["academy.sessions.assigned.view",true,true],
  ["academy.courses.manage",true,true],
  ["academy.permissions.manage_lower",true,false],
  ["site.settings.manage",false,true],
  ["site.permissions.manage_all",false,false]
].map(([permission_key, academy_scoped, assignable]) =>
  ({permission_key, academy_scoped, assignable}));
const defaults=[
  ["member","profile.self.view"],["member","profile.self.edit"],
  ["member","academy.catalog.view"],["instructor","academy.sessions.assigned.view"],
  ["academy_admin","academy.courses.manage"],
  ["academy_admin","academy.permissions.manage_lower"]
].map(([role,permission_key])=>({role,permission_key}));
const user=(id,roles=[],overrides=[],aal="aal2")=>({
  id,roles,overrides,session:{emailVerified:true,aal}
});
const site=user("site",["site_admin"]);
const academy=user("academy",["academy_admin"]);
const instructor=user("instructor",["instructor"]);
const member=user("member");
const data={catalog,roleDefaults:defaults};
const permission=(actor,target,permissionKey,effect="allow")=>
  authorizePermissionChange({actor,target,permissionKey,effect,...data});
const role=(actor,target,nextRole)=>
  authorizeRoleChange({actor,target,nextRole,...data});
const resolution=u=>resolvePermissions({roles:u.roles,catalog,roleDefaults:defaults,overrides:u.overrides});

test("default member and cumulative instructor/academy role baselines",()=>{
  assert.equal(highestRole(["instructor","member"]),"instructor");
  assert.equal(resolution(member).permissions.has("profile.self.view"),true);
  assert.equal(resolution(member).permissions.has("academy.courses.manage"),false);
  assert.equal(resolution(instructor).permissions.has("academy.catalog.view"),true);
  assert.equal(resolution(academy).permissions.has("academy.sessions.assigned.view"),true);
});
test("Site Admin always inherits all catalog keys regardless of malicious denies",()=>{
  const poisoned=user("site",["site_admin"],[{permission_key:"site.settings.manage",effect:"deny"}]);
  const out=resolution(poisoned);
  assert.equal(out.permissions.size,catalog.length);
  assert.equal(out.permissions.has("site.settings.manage"),true);
  assert.equal(out.sources.get("site.settings.manage"),"site_admin_inherited");
  const newCatalog=[...catalog,{permission_key:"academy.new.feature",academy_scoped:true,assignable:true}];
  assert.equal(resolvePermissions({roles:["site_admin"],catalog:newCatalog,roleDefaults:defaults}).permissions.has("academy.new.feature"),true);
  assert.equal(permission(site,poisoned,"site.settings.manage","deny").allowed,false);
});
test("explicit lower-role deny overrides inherited role permission",()=>{
  const modified=user("member",[],[{permission_key:"profile.self.view",effect:"deny"}]);
  assert.equal(resolution(modified).permissions.has("profile.self.view"),false);
});
test("unassignable management permissions cannot be granted individually",()=>{
  assert.throws(()=>resolution(user("member",[],[{permission_key:"academy.permissions.manage_lower",effect:"allow"}])));
  assert.equal(permission(site,member,"academy.permissions.manage_lower","allow").allowed,false);
});
test("role-only permission can be denied or restored but never individually allowed",()=>{
  assert.equal(permission(site,academy,"academy.permissions.manage_lower","deny").allowed,true);
  assert.equal(permission(site,academy,"academy.permissions.manage_lower","inherit").allowed,true);
  assert.equal(permission(site,academy,"academy.permissions.manage_lower","allow").allowed,false);
  assert.equal(permission(academy,member,"academy.permissions.manage_lower","deny").allowed,true);
  assert.equal(permission(academy,member,"academy.permissions.manage_lower","inherit").allowed,true);
  assert.equal(permission(academy,member,"academy.permissions.manage_lower","allow").allowed,false);
});
test("no authorization without verified email and AAL2",()=>{
  assert.equal(permission(user("site",["site_admin"],[],"aal1"),member,"academy.courses.manage").allowed,false);
  const noEmail=user("site",["site_admin"]);noEmail.session.emailVerified=false;
  assert.equal(role(noEmail,member,"instructor").allowed,false);
  assert.equal(authorizeAdminDirectory({actor:user("site",["site_admin"],[],"aal1"),...data}).allowed,false);
});
test("ordinary Member and Instructor cannot administer others",()=>{
  assert.equal(permission(member,instructor,"academy.catalog.view").allowed,false);
  assert.equal(permission(instructor,member,"academy.catalog.view").allowed,false);
  assert.equal(role(instructor,member,"instructor").allowed,false);
});
test("Academy Admin may manage only lower-ranked users and possessed Academy permissions",()=>{
  assert.equal(permission(academy,member,"academy.courses.manage").allowed,true);
  assert.equal(permission(academy,instructor,"academy.catalog.view").allowed,true);
  assert.equal(permission(academy,user("peer",["academy_admin"]),"academy.courses.manage").allowed,false);
  assert.equal(permission(academy,site,"academy.courses.manage").allowed,false);
  assert.equal(permission(academy,member,"site.settings.manage").allowed,false);
  const restricted=user("academy",["academy_admin"],[{permission_key:"academy.courses.manage",effect:"deny"}]);
  assert.equal(permission(restricted,member,"academy.courses.manage").allowed,false);
  assert.equal(permission(restricted,member,"academy.catalog.view").allowed,true);
  assert.equal(permission(academy,academy,"academy.courses.manage").allowed,false);
});
test("Site Admin can edit lower roles but never overrides another Site Admin",()=>{
  assert.equal(permission(site,member,"academy.courses.manage").allowed,true);
  assert.equal(permission(site,instructor,"site.settings.manage").allowed,true);
  assert.equal(permission(site,site,"site.settings.manage").allowed,false);
});
test("role management resists promotion and role-bundle delegation bypass",()=>{
  assert.equal(role(site,member,"instructor").allowed,true);
  assert.equal(role(site,member,"academy_admin").allowed,true);
  assert.equal(role(site,member,"site_admin").allowed,false);
  assert.equal(role(site,site,"academy_admin").allowed,false);
  assert.equal(role(academy,member,"instructor").allowed,true);
  assert.equal(role(academy,member,"academy_admin").allowed,false);
  assert.equal(role(academy,user("peer",["academy_admin"]),"instructor").allowed,false);
  const deniedCourse=user("academy",["academy_admin"],[{permission_key:"academy.sessions.assigned.view",effect:"deny"}]);
  assert.equal(role(deniedCourse,member,"instructor").allowed,false);
});
test("directory is limited to eligible AAL2 administrators",()=>{
  assert.equal(authorizeAdminDirectory({actor:site,...data}).allowed,true);
  assert.equal(authorizeAdminDirectory({actor:academy,...data}).allowed,true);
  assert.equal(authorizeAdminDirectory({actor:member,...data}).allowed,false);
  const deniedManagement=user("academy",["academy_admin"],[{permission_key:"academy.permissions.manage_lower",effect:"deny"}]);
  assert.equal(authorizeAdminDirectory({actor:deniedManagement,...data}).allowed,false);
});
test("unknown catalog keys or invalid inherited rows fail closed",()=>{
  assert.equal(permission(site,member,"invented.permission").allowed,false);
  assert.throws(()=>resolvePermissions({roles:["unknown"],catalog,roleDefaults:defaults}));
  assert.throws(()=>resolvePermissions({roles:["member"],catalog:[...catalog,catalog[0]],roleDefaults:defaults}));
});
