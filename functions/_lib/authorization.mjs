// Pure policy evaluation for Hostile Ground DEV; NO live DB connections or role mutations.
// Input MUST be a fresh, server-authoritative snapshot from trusted private tables.
// Import this only from server-side code. Do not trust client-submitted roles or grants.
export const ROLE_RANK = Object.freeze({member: 0, instructor: 1, academy_admin: 2, site_admin: 3});
const ROLES = Object.keys(ROLE_RANK);
const EFFECTS = new Set(["allow", "deny", "inherit"]);
const PRIMARY_MANAGE = "academy.permissions.manage_lower";

export function highestRole(grants = []) {
  if (!Array.isArray(grants)) throw new TypeError("Role grants must be an array");
  let highest = "member";
  for (const entry of grants) {
    const role = typeof entry === "string" ? entry : entry?.role;
    if (!ROLES.includes(role)) throw new TypeError("Unknown role in trusted grants");
    if (ROLE_RANK[role] > ROLE_RANK[highest]) highest = role;
  }
  return highest;
}

function catalogMap(catalog) {
  if (!Array.isArray(catalog)) throw new TypeError("Missing trusted permission catalog");
  const entries = new Map();
  for (const record of catalog) {
    if (!record || typeof record.permission_key !== "string" ||
        !/^[a-z][a-z0-9_.]{2,95}$/.test(record.permission_key) ||
        entries.has(record.permission_key)) throw new TypeError("Invalid permission catalog");
    entries.set(record.permission_key, record);
  }
  return entries;
}

export function resolvePermissions({roles, catalog, roleDefaults, overrides = []}) {
  const role = highestRole(roles);
  const entries = catalogMap(catalog);
  if (!Array.isArray(roleDefaults) || !Array.isArray(overrides))
    throw new TypeError("Invalid trusted authorization snapshot");

  // Unconditional: every current/future catalog key belongs to Site Admin.
  // Malformed, stale, or malicious per-user denies never apply.
  if (role === "site_admin") return {
    role, permissions: new Set(entries.keys()), sources: new Map(
      [...entries.keys()].map(key => [key, "site_admin_inherited"]))
  };

  const permissions = new Set();
  const sources = new Map();
  for (const row of roleDefaults) {
    if (!row || !ROLES.includes(row.role) || !entries.has(row.permission_key))
      throw new TypeError("Invalid role default");
    if (row.role !== "site_admin" && ROLE_RANK[row.role] <= ROLE_RANK[role]) {
      permissions.add(row.permission_key);
      sources.set(row.permission_key, "role_inherited");
    }
  }
  for (const row of overrides) {
    if (!row || !entries.has(row.permission_key) || !["allow", "deny"].includes(row.effect))
      throw new TypeError("Invalid user override");
    if (row.effect === "deny") {
      permissions.delete(row.permission_key);
      sources.set(row.permission_key, "individually_denied");
    } else if (entries.get(row.permission_key).assignable === true) {
      permissions.add(row.permission_key);
      sources.set(row.permission_key, "individually_allowed");
    } else {
      // Elevated management capabilities may only be inherited via authorized roles.
      throw new TypeError("Unassignable permission cannot be individually granted");
    }
  }
  return {role, permissions, sources};
}

function evaluated(user, catalog, roleDefaults) {
  if (!user || typeof user.id !== "string" || !user.id) throw new TypeError("Missing verified user ID");
  return resolvePermissions({roles: user.roles || [], catalog, roleDefaults, overrides: user.overrides || []});
}
function denied(reason) { return {allowed: false, reason}; }
const allowed = {allowed: true, reason: "allowed"};

function actorReady(actor) {
  return !!(actor?.session?.emailVerified === true && actor?.session?.aal === "aal2");
}

// Decide whether an administrator may assign/deny/restore ONE permission for ONE target.
// A backend must still perform this check within an atomic, locked database transaction,
// append the audit event, and guard concurrent revisions before changing any data.
export function authorizePermissionChange({actor, target, permissionKey, effect, catalog, roleDefaults}) {
  if (!actorReady(actor)) return denied("verified_email_and_aal2_required");
  const entries = catalogMap(catalog);
  if (!EFFECTS.has(effect) || !entries.has(permissionKey)) return denied("unknown_change");
  const permission = entries.get(permissionKey);
  const a = evaluated(actor, catalog, roleDefaults);
  const t = evaluated(target, catalog, roleDefaults);
  if (a.role !== "site_admin" && a.role !== "academy_admin")
    return denied("administrator_role_required");
  if (t.role === "site_admin") return denied("site_admin_permissions_are_immutable");
  if (actor.id === target.id) return denied("cannot_edit_own_permission_grants");
  // Role-only keys may be individually DENIED or restored to inheritance,
  // but must never be individually ALLOWED. A Site Admin may need to revoke
  // an Academy Admin's management capability without changing their role.
  if (permission.assignable !== true && effect === "allow")
    return denied("permission_is_role_only");
  if (a.role === "site_admin") return allowed;
  if (ROLE_RANK[t.role] >= ROLE_RANK[a.role])
    return denied("cannot_manage_equal_or_higher_role");
  if (!a.permissions.has(PRIMARY_MANAGE)) return denied("academy_management_permission_required");
  if (permission.academy_scoped !== true || !a.permissions.has(permissionKey))
    return denied("cannot_grant_permission_not_possessed");
  return allowed;
}

// Standard role changes never grant/revoke Site Admin. These require a separate,
// safeguarded, auditable role transition with last-admin protection.
export function authorizeRoleChange({actor, target, nextRole, catalog, roleDefaults}) {
  if (!actorReady(actor)) return denied("verified_email_and_aal2_required");
  if (!ROLES.includes(nextRole)) return denied("unknown_role");
  const a = evaluated(actor, catalog, roleDefaults);
  const t = evaluated(target, catalog, roleDefaults);
  if (a.role !== "site_admin" && a.role !== "academy_admin")
    return denied("administrator_role_required");
  if (actor.id === target.id) return denied("cannot_change_own_role");
  if (t.role === "site_admin" || nextRole === "site_admin")
    return denied("site_admin_requires_separate_transition");
  if (t.role === nextRole) return denied("role_unchanged");
  if (a.role === "site_admin") return allowed;
  if (ROLE_RANK[t.role] >= ROLE_RANK[a.role] || ROLE_RANK[nextRole] >= ROLE_RANK[a.role])
    return denied("cannot_manage_equal_or_higher_role");
  if (!a.permissions.has(PRIMARY_MANAGE)) return denied("academy_management_permission_required");

  // A role preset is a permission bundle. It must not be a route for an
  // Academy Admin to control permissions they do not themselves possess.
  const next = resolvePermissions({roles: [nextRole], catalog, roleDefaults, overrides: []});
  const old = resolvePermissions({roles: [t.role], catalog, roleDefaults, overrides: []});
  const entries = catalogMap(catalog);
  const changed = new Set([...next.permissions, ...old.permissions]);
  for (const key of changed) {
    if (next.permissions.has(key) === old.permissions.has(key)) continue;
    if (!entries.get(key)?.academy_scoped || !a.permissions.has(key))
      return denied("role_transition_controls_unheld_permission");
  }
  return allowed;
}

// Directory visibility isn't permission to read sensitive fields. A future API
// must scope returned rows and fields after this gate.
export function authorizeAdminDirectory({actor, catalog, roleDefaults}) {
  if (!actorReady(actor)) return denied("verified_email_and_aal2_required");
  const resolved = evaluated(actor, catalog, roleDefaults);
  if (resolved.role === "site_admin") return allowed;
  if (resolved.role === "academy_admin" && resolved.permissions.has(PRIMARY_MANAGE))
    return allowed;
  return denied("directory_access_denied");
}
