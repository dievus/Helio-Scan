import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { config } from "./config.js";
import { databaseEnabled, initDatabase, readStateSync, writeStateSync } from "./db/index.js";
import { brokerBootstrap, brokerEnabled } from "./broker-client.js";

const FILE = path.join(config.dataDir, "accounts.json");
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const PASSWORD_MIN = 12;

if (databaseEnabled()) initDatabase();

const ORG_ROLES = new Set(["owner", "admin", "member", "auditor"]);

function workspaceSlug(value) {
  let slug = "";
  for (const character of String(value || "").toLowerCase()) {
    if ((character >= "a" && character <= "z") || (character >= "0" && character <= "9")) {
      slug += character;
    } else if (slug && !slug.endsWith("-")) {
      slug += "-";
    }
  }
  slug = slug.slice(0, 80);
  while (slug.startsWith("-")) slug = slug.slice(1);
  while (slug.endsWith("-")) slug = slug.slice(0, -1);
  return slug || "workspace";
}

export const ROLE_PERMISSIONS = [
  { id: "users", label: "Users and password reset", group: "Administration", description: "Create, edit, disable, delete, and reset passwords for workspace accounts." },
  { id: "roles", label: "Create and edit roles", group: "Administration", description: "Create and edit custom roles and assign permissions to workspace members." },
  { id: "sessions", label: "Sessions", group: "Operations", description: "View active browser sessions and revoke access for signed-in users." },
  { id: "log", label: "Application log", group: "Operations", description: "View the workspace audit trail, AI usage, and session activity." },
  { id: "settings", label: "Providers, review defaults, and install", group: "Platform", description: "Manage AI providers, models, review defaults, branding, device quotas, and installation settings." },
  { id: "infrastructure", label: "Infrastructure, health, schedules, and playground", group: "Platform", description: "Access system health, scheduled jobs, device pool, and Playground controls." },
  { id: "library", label: "Library visibility", group: "Platform", description: "View findings library classes across all workspaces." },
];

const ALL_PERMISSIONS = ROLE_PERMISSIONS.map((item) => item.id);

function cleanPermissions(value) {
  const allowed = new Set(ALL_PERMISSIONS);
  const list = Array.isArray(value) ? value : [];
  return [...new Set(list.map((item) => String(item || "").trim()).filter((id) => allowed.has(id)))];
}

function sanitizeStoredRole(role) {
  const id = String(role?.id || "").trim().toLowerCase();
  const name = String(role?.name || "").trim().slice(0, 40);
  if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(id) || !name) return null;
  return {
    id,
    name,
    description: String(role?.description || "").trim().slice(0, 240),
    builtin: id === "admin" || id === "member",
    permissions: cleanPermissions(role?.permissions),
  };
}

function withRoles(roles) {
  const cleaned = (Array.isArray(roles) ? roles : []).map(sanitizeStoredRole).filter(Boolean);
  const admin = cleaned.find((role) => role.id === "admin") || {
    id: "admin",
    name: "Administrator",
    description: "Full administrative access to this workspace.",
    builtin: true,
    permissions: [...ALL_PERMISSIONS],
  };
  const member = cleaned.find((role) => role.id === "member") || {
    id: "member",
    name: "Member",
    description: "Standard workspace access for running and viewing reviews.",
    builtin: true,
    permissions: [],
  };
  admin.builtin = true;
  member.builtin = true;
  if (!Array.isArray(roles) || !roles.length) admin.permissions = [...ALL_PERMISSIONS];
  return [admin, member, ...cleaned.filter((role) => role.id !== "admin" && role.id !== "member")];
}

function emptyData() {
  return {
    users: [],
    sessions: [],
    projects: [],
    organizations: [],
    memberships: [],
    audit_events: [],
    roles: withRoles([]),
  };
}

function normalizeData(parsed) {
  return {
    users: Array.isArray(parsed?.users) ? parsed.users : [],
    sessions: Array.isArray(parsed?.sessions) ? parsed.sessions : [],
    projects: Array.isArray(parsed?.projects) ? parsed.projects : [],
    organizations: Array.isArray(parsed?.organizations) ? parsed.organizations : [],
    memberships: Array.isArray(parsed?.memberships) ? parsed.memberships : [],
    audit_events: Array.isArray(parsed?.audit_events) ? parsed.audit_events : [],
    roles: withRoles(parsed?.roles),
  };
}

function load() {
  if (databaseEnabled()) {
    try {
      return normalizeData(readStateSync("accounts"));
    } catch {
      return emptyData();
    }
  }
  try {
    return normalizeData(JSON.parse(fs.readFileSync(FILE, "utf8")));
  } catch {
    return emptyData();
  }
}

const data = load();

export function persistAccounts() {
  if (databaseEnabled()) {
    writeStateSync("accounts", data);
    return;
  }
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  const temp = `${FILE}.tmp`;
  fs.writeFileSync(temp, `${JSON.stringify(data, null, 2)}\n`, "utf8");
  fs.renameSync(temp, FILE);
}

function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

// Explicit scrypt parameters. These match Node's defaults, so existing
// hashes remain verifiable, but the cost is now pinned in code.
const SCRYPT_OPTIONS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(password), salt, 64, SCRYPT_OPTIONS).toString("hex");
  return { salt, hash };
}

function verifyPassword(user, password) {
  if (!user?.password_salt || !user?.password_hash) return false;
  const actual = crypto.scryptSync(String(password), user.password_salt, 64, SCRYPT_OPTIONS);
  const expected = Buffer.from(user.password_hash, "hex");
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

export function validatePassword(password) {
  if (typeof password !== "string" || password.length < PASSWORD_MIN) {
    return `Password must be at least ${PASSWORD_MIN} characters.`;
  }
  if (!/[a-z]/.test(password)) return "Password must contain a lowercase letter.";
  if (!/[A-Z]/.test(password)) return "Password must contain an uppercase letter.";
  if (!/[0-9]/.test(password)) return "Password must contain a digit.";
  if (!/[^A-Za-z0-9]/.test(password)) return "Password must contain a symbol.";
  return null;
}

function roleById(id) {
  return data.roles.find((role) => role.id === id) || null;
}

export function userCan(user, permission) {
  const role = roleById(user?.role);
  return Boolean(role?.permissions?.includes(permission));
}

function publicRole(role) {
  return {
    id: role.id,
    name: role.name,
    description: role.description || "",
    builtin: Boolean(role.builtin),
    permissions: [...role.permissions],
  };
}

export function listRoles() {
  return data.roles.map((role) => ({
    ...publicRole(role),
    user_count: data.users.filter((user) => user.role === role.id).length,
  }));
}

function roleSlug(name) {
  let id = "";
  for (const character of String(name || "").toLowerCase()) {
    if ((character >= "a" && character <= "z") || (character >= "0" && character <= "9")) id += character;
    else if (id && !id.endsWith("-")) id += "-";
  }
  return id.slice(0, 32).replace(/-+$/, "");
}

function assertAccessManagers(roles) {
  const covered = data.users.some((user) => {
    if (user.disabled) return false;
    const role = roles.find((item) => item.id === user.role);
    return role?.permissions?.includes("users") && role?.permissions?.includes("roles");
  });
  if (!covered) {
    throw Object.assign(new Error("Keep at least one active user who can manage users and roles."), { status: 409 });
  }
}

export function createRole({ name, description = "", permissions = [] }) {
  const label = String(name || "").trim().slice(0, 40);
  if (!label) throw Object.assign(new Error("Role name is required."), { status: 400 });
  let id = roleSlug(label);
  if (!id || id === "admin" || id === "member") id = `${id || "role"}-2`;
  while (roleById(id)) id = `${id.slice(0, 28)}-${crypto.randomBytes(2).toString("hex")}`;
  const role = {
    id,
    name: label,
    description: String(description || "").trim().slice(0, 240),
    builtin: false,
    permissions: cleanPermissions(permissions),
  };
  data.roles.push(role);
  persistAccounts();
  return publicRole(role);
}

export function updateRole(id, patch = {}) {
  const role = roleById(id);
  if (!role) return null;
  const next = data.roles.map((item) => ({ ...item, permissions: [...item.permissions] }));
  const target = next.find((item) => item.id === id);
  if (Object.prototype.hasOwnProperty.call(patch, "name")) {
    const label = String(patch.name || "").trim().slice(0, 40);
    if (!label) throw Object.assign(new Error("Role name is required."), { status: 400 });
    target.name = label;
  }
  if (Object.prototype.hasOwnProperty.call(patch, "description")) {
    target.description = String(patch.description || "").trim().slice(0, 240);
  }
  if (Object.prototype.hasOwnProperty.call(patch, "permissions")) {
    target.permissions = cleanPermissions(patch.permissions);
  }
  assertAccessManagers(next);
  role.name = target.name;
  role.description = target.description || "";
  role.permissions = target.permissions;
  persistAccounts();
  return publicRole(role);
}

export function deleteRole(id) {
  const role = roleById(id);
  if (!role) return false;
  if (role.builtin) throw Object.assign(new Error("Built-in roles cannot be deleted."), { status: 409 });
  if (data.users.some((user) => user.role === id)) {
    throw Object.assign(new Error("Reassign users before deleting this role."), { status: 409 });
  }
  data.roles = data.roles.filter((item) => item.id !== id);
  persistAccounts();
  return true;
}

export function publicUser(user) {
  if (!user) return null;
  const role = roleById(user.role);
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    role_name: role?.name || user.role,
    permissions: role ? [...role.permissions] : [],
    disabled: Boolean(user.disabled),
    has_password: Boolean(user.password_hash),
    created_at: user.created_at,
  };
}

export function hasUsers() {
  return data.users.length > 0;
}

export function listUsers() {
  return data.users.map(publicUser);
}

export function findUserByEmail(email) {
  const normalized = normalizeEmail(email);
  return data.users.find((user) => user.email === normalized) || null;
}

export function findUserById(id) {
  return data.users.find((user) => user.id === id) || null;
}

export function findOrganizationById(id) {
  return data.organizations.find((organization) => organization.id === id) || null;
}

export function getMembership(orgId, userId) {
  return data.memberships.find((membership) => membership.org_id === orgId && membership.user_id === userId) || null;
}

export function listMembers(orgId) {
  return data.memberships
    .filter((membership) => membership.org_id === orgId)
    .map((membership) => {
      const user = findUserById(membership.user_id);
      return {
        id: membership.user_id,
        name: user?.name || "Unknown user",
        email: user?.email || null,
        role: membership.role,
        disabled: Boolean(user?.disabled),
        created_at: membership.created_at,
      };
    })
    .sort((a, b) => {
      const order = { owner: 0, admin: 1, member: 2, auditor: 3 };
      return (order[a.role] ?? 9) - (order[b.role] ?? 9) || String(a.name).localeCompare(String(b.name));
    });
}

export function countOrgMembers(orgId) {
  return data.memberships.filter((membership) => membership.org_id === orgId).length;
}

export function listOrganizationsForUser(user) {
  if (!user) return [];
  const organizations = user.role === "admin"
    ? data.organizations
    : data.organizations.filter((organization) => getMembership(organization.id, user.id));
  return organizations.map((organization) => {
    const membership = getMembership(organization.id, user.id);
    return {
      id: organization.id,
      name: organization.name,
      owner_id: organization.owner_id,
      role: membership?.role || (user.role === "admin" ? "admin" : null),
      member_count: countOrgMembers(organization.id),
      created_at: organization.created_at,
    };
  });
}

export function listAllOrganizations() {
  return data.organizations.map((organization) => {
    const owner = findUserById(organization.owner_id);
    return {
      id: organization.id,
      name: organization.name,
      slug: organization.slug,
      owner_id: organization.owner_id,
      owner_name: owner?.name || null,
      owner_email: owner?.email || null,
      member_count: countOrgMembers(organization.id),
      created_at: organization.created_at,
      updated_at: organization.updated_at || null,
    };
  }).sort((a, b) => String(a.name).localeCompare(String(b.name)));
}

export function updateOrganization(id, patch = {}) {
  const organization = findOrganizationById(id);
  if (!organization) return null;
  if (patch.name != null) {
    const name = String(patch.name || "").trim();
    if (!name) throw Object.assign(new Error("Organization name is required."), { status: 400 });
    organization.name = name.slice(0, 120);
  }
  organization.updated_at = new Date().toISOString();
  persistAccounts();
  return listAllOrganizations().find((item) => item.id === id) || null;
}

export function createOrganization({ name, ownerId }) {
  const owner = findUserById(ownerId);
  if (!owner) throw Object.assign(new Error("Owner not found."), { status: 404 });
  const trimmed = String(name || "").trim();
  if (!trimmed) throw Object.assign(new Error("Workspace name is required."), { status: 400 });
  const organization = {
    id: crypto.randomUUID(),
    name: trimmed,
    slug: workspaceSlug(trimmed),
    owner_id: ownerId,
    created_at: new Date().toISOString(),
  };
  data.organizations.push(organization);
  data.memberships.push({
    org_id: organization.id,
    user_id: ownerId,
    role: "owner",
    created_at: new Date().toISOString(),
  });
  persistAccounts();
  return organization;
}

export function ensurePersonalOrganization(user, name = "") {
  const existing = listOrganizationsForUser(user);
  if (existing.length) return findOrganizationById(existing[0].id);
  return createOrganization({
    name: String(name || "").trim() || `${user.name}'s Workspace`,
    ownerId: user.id,
  });
}

export function addMembership(orgId, userId, role = "member") {
  const organization = findOrganizationById(orgId);
  if (!organization) throw Object.assign(new Error("Organization not found."), { status: 404 });
  if (!findUserById(userId)) throw Object.assign(new Error("User not found."), { status: 404 });
  if (!ORG_ROLES.has(role)) throw Object.assign(new Error("Invalid organization role."), { status: 400 });
  if (getMembership(orgId, userId)) return getMembership(orgId, userId);
  const membership = {
    org_id: orgId,
    user_id: userId,
    role,
    created_at: new Date().toISOString(),
  };
  data.memberships.push(membership);
  persistAccounts();
  return membership;
}

export function updateMembershipRole(orgId, userId, role) {
  const membership = getMembership(orgId, userId);
  if (!membership) return null;
  if (!ORG_ROLES.has(role)) throw Object.assign(new Error("Invalid organization role."), { status: 400 });
  if (membership.role === "owner" && role !== "owner") {
    const owners = data.memberships.filter((item) => item.org_id === orgId && item.role === "owner");
    if (owners.length <= 1) throw Object.assign(new Error("An organization must keep at least one owner."), { status: 409 });
  }
  membership.role = role;
  persistAccounts();
  return membership;
}

export function removeMembership(orgId, userId) {
  const membership = getMembership(orgId, userId);
  if (!membership) return false;
  if (membership.role === "owner") {
    const owners = data.memberships.filter((item) => item.org_id === orgId && item.role === "owner");
    if (owners.length <= 1) throw Object.assign(new Error("An organization must keep at least one owner."), { status: 409 });
  }
  data.memberships = data.memberships.filter((item) => !(item.org_id === orgId && item.user_id === userId));
  persistAccounts();
  return true;
}

export function recordAudit({ orgId = null, actorId = null, action, targetType = null, targetId = null, metadata = null, ip = null }) {
  if (!action) return null;
  const event = {
    id: crypto.randomUUID(),
    org_id: orgId,
    actor_id: actorId,
    action,
    target_type: targetType,
    target_id: targetId,
    metadata: metadata && typeof metadata === "object" ? metadata : null,
    ip,
    created_at: new Date().toISOString(),
  };
  data.audit_events.push(event);
  if (data.audit_events.length > 5000) {
    data.audit_events = data.audit_events.slice(-5000);
  }
  persistAccounts();
  return event;
}

export function listAudit(orgId, limit = 50) {
  return data.audit_events
    .filter((event) => event.org_id === orgId)
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
    .slice(0, Math.min(Math.max(1, Number(limit) || 50), 200))
    .map((event) => ({
      ...event,
      actor_name: event.actor_id ? findUserById(event.actor_id)?.name || null : null,
    }));
}

const AUDIT_SECRET = /password|secret|token|api[_-]?key|authorization|cookie|credential/i;

function publicAuditMetadata(metadata) {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) return null;
  const out = {};
  for (const [key, value] of Object.entries(metadata)) {
    if (AUDIT_SECRET.test(key)) continue;
    if (value == null || typeof value === "number" || typeof value === "boolean") out[key] = value;
    else if (typeof value === "string") out[key] = value.length > 180 ? `${value.slice(0, 180)}…` : value;
    else if (Array.isArray(value)) {
      out[key] = value.slice(0, 12).map((item) => (typeof item === "string" ? item.slice(0, 80) : item));
    }
  }
  return Object.keys(out).length ? out : null;
}

export function listWorkspaceAudit(limit = 200) {
  const cap = Math.min(Math.max(1, Number(limit) || 200), 500);
  return data.audit_events
    .slice()
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
    .slice(0, cap)
    .map((event) => {
      const actor = event.actor_id ? findUserById(event.actor_id) : null;
      return {
        id: event.id,
        action: event.action,
        target_type: event.target_type,
        target_id: event.target_id,
        metadata: publicAuditMetadata(event.metadata),
        ip: event.ip || null,
        created_at: event.created_at,
        actor_name: actor?.name || null,
        actor_email: actor?.email || null,
      };
    });
}

export function listOpenSessions(currentToken = "") {
  const now = Date.now();
  const currentHash = currentToken
    ? crypto.createHash("sha256").update(String(currentToken)).digest("hex")
    : "";
  return data.sessions
    .filter((session) => new Date(session.expires_at).getTime() > now)
    .map((session) => {
      const user = findUserById(session.user_id);
      return {
        id: session.token_hash,
        user_id: session.user_id,
        user_name: user?.name || null,
        user_email: user?.email || null,
        created_at: session.created_at,
        expires_at: session.expires_at,
        current: session.token_hash === currentHash,
      };
    })
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
}

export function revokeSessionByHash(hash) {
  if (!hash) return false;
  const before = data.sessions.length;
  data.sessions = data.sessions.filter((session) => session.token_hash !== hash);
  if (data.sessions.length === before) return false;
  persistAccounts();
  return true;
}

export function ensureTenancyMigration() {
  if (!data.users.length) return null;
  let organization = data.organizations[0];
  if (!organization) {
    const owner = data.users.find((user) => user.role === "admin") || data.users[0];
    organization = {
      id: crypto.randomUUID(),
      name: "HelioScan Workspace",
      slug: "default",
      owner_id: owner.id,
      created_at: new Date().toISOString(),
    };
    data.organizations.push(organization);
  }
  const owner = findUserById(organization.owner_id) || data.users[0];
  for (const user of data.users) {
    if (!getMembership(organization.id, user.id)) {
      data.memberships.push({
        org_id: organization.id,
        user_id: user.id,
        role: user.id === owner.id ? "owner" : (user.role === "admin" ? "admin" : "member"),
        created_at: new Date().toISOString(),
      });
    }
  }
  for (const project of data.projects) {
    if (!project.org_id) project.org_id = organization.id;
  }
  persistAccounts();
  return { orgId: organization.id, ownerId: owner.id };
}

export function createUser({ name, email, password, role = "member", passwordless = false }) {
  const normalized = normalizeEmail(email);
  if (!name || !normalized) throw Object.assign(new Error("Name and email are required."), { status: 400 });
  if (findUserByEmail(normalized)) throw Object.assign(new Error("A user with that email already exists."), { status: 409 });
  if (!roleById(role)) throw Object.assign(new Error("Invalid role."), { status: 400 });
  let passwordFields = {};
  if (!passwordless) {
    const passwordError = validatePassword(password);
    if (passwordError) throw Object.assign(new Error(passwordError), { status: 400 });
    const { salt, hash } = hashPassword(password);
    passwordFields = { password_salt: salt, password_hash: hash };
  }
  const user = {
    id: crypto.randomUUID(),
    name: String(name).trim(),
    email: normalized,
    role,
    ...passwordFields,
    disabled: false,
    created_at: new Date().toISOString(),
  };
  data.users.push(user);
  persistAccounts();
  return publicUser(user);
}

export function updateUser(id, patch) {
  const user = findUserById(id);
  if (!user) return null;
  if (patch.role != null) {
    if (!roleById(patch.role)) throw Object.assign(new Error("Invalid role."), { status: 400 });
    user.role = patch.role;
  }
  if (patch.disabled != null) {
    user.disabled = Boolean(patch.disabled);
    if (user.disabled) revokeUserSessions(user.id);
  }
  if (patch.password) {
    const passwordError = validatePassword(patch.password);
    if (passwordError) throw Object.assign(new Error(passwordError), { status: 400 });
    const { salt, hash } = hashPassword(patch.password);
    user.password_salt = salt;
    user.password_hash = hash;
    revokeUserSessions(user.id);
  }
  persistAccounts();
  return publicUser(user);
}

export function deleteUser(id) {
  const index = data.users.findIndex((user) => user.id === id);
  if (index === -1) return false;
  if (data.projects.some((project) => project.owner_id === id)) {
    throw Object.assign(new Error("This user owns projects. Delete or reassign those projects first."), { status: 409 });
  }
  data.users.splice(index, 1);
  data.sessions = data.sessions.filter((session) => session.user_id !== id);
  data.memberships = data.memberships.filter((membership) => membership.user_id !== id);
  for (const project of data.projects) {
    if (Array.isArray(project.members)) project.members = project.members.filter((memberId) => memberId !== id);
  }
  persistAccounts();
  return true;
}

export function authenticate(email, password) {
  const user = findUserByEmail(email);
  if (!user || user.disabled || !verifyPassword(user, password)) return null;
  return publicUser(user);
}

export function createSession(userId, orgId = null) {
  const user = findUserById(userId);
  if (!user) return null;
  let selectedOrgId = null;
  if (orgId && (getMembership(orgId, userId) || user.role === "admin")) {
    selectedOrgId = orgId;
  } else {
    const organizations = listOrganizationsForUser(publicUser(user));
    selectedOrgId = organizations[0]?.id || null;
  }
  const token = crypto.randomBytes(32).toString("base64url");
  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
  data.sessions = data.sessions.filter((session) => new Date(session.expires_at).getTime() > Date.now());
  data.sessions.push({
    token_hash: tokenHash,
    user_id: userId,
    org_id: selectedOrgId,
    created_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + SESSION_TTL_MS).toISOString(),
  });
  persistAccounts();
  return token;
}

export function getSessionUser(token) {
  if (!token) return null;
  const tokenHash = crypto.createHash("sha256").update(String(token)).digest("hex");
  const session = data.sessions.find((item) => item.token_hash === tokenHash);
  if (!session || new Date(session.expires_at).getTime() <= Date.now()) return null;
  const user = findUserById(session.user_id);
  if (!user || user.disabled) return null;

  let orgId = session.org_id || null;
  let membership = orgId ? getMembership(orgId, user.id) : null;
  if (orgId && user.role === "admin" && !membership) {
    // Platform administrators may inspect any organization.
  } else if (!membership) {
    const organizations = listOrganizationsForUser(publicUser(user));
    orgId = organizations[0]?.id || null;
    membership = orgId ? getMembership(orgId, user.id) : null;
    if (orgId) {
      session.org_id = orgId;
      persistAccounts();
    }
  }
  const organization = orgId ? findOrganizationById(orgId) : null;
  return {
    ...publicUser(user),
    org_id: orgId,
    org_role: membership?.role || (user.role === "admin" ? "admin" : null),
    org_name: organization?.name || null,
  };
}

export function switchSessionOrg(token, orgId) {
  if (!token || !orgId) return null;
  const tokenHash = crypto.createHash("sha256").update(String(token)).digest("hex");
  const session = data.sessions.find((item) => item.token_hash === tokenHash);
  if (!session || new Date(session.expires_at).getTime() <= Date.now()) return null;
  const user = findUserById(session.user_id);
  if (!user || user.disabled) return null;
  if (!getMembership(orgId, user.id) && user.role !== "admin") return null;
  if (!findOrganizationById(orgId)) return null;
  session.org_id = orgId;
  persistAccounts();
  return getSessionUser(token);
}

export function revokeSession(token) {
  if (!token) return;
  const tokenHash = crypto.createHash("sha256").update(String(token)).digest("hex");
  data.sessions = data.sessions.filter((session) => session.token_hash !== tokenHash);
  persistAccounts();
}

export function revokeUserSessions(userId) {
  data.sessions = data.sessions.filter((session) => session.user_id !== userId);
  persistAccounts();
}

export function listProjectsForUser(user) {
  if (!user) return [];
  const orgId = user.org_id || null;
  let visible;
  if (user.role === "admin" && !orgId) {
    visible = data.projects;
  } else {
    visible = data.projects.filter((project) => !orgId || project.org_id === orgId);
    const canSeeOrgProjects = user.role === "admin" || ["owner", "admin", "auditor"].includes(user.org_role);
    if (!canSeeOrgProjects) {
      visible = visible.filter((project) => project.owner_id === user.id || (project.members || []).includes(user.id));
    }
  }
  return visible.map((project) => ({
    ...project,
    owner_name: findUserById(project.owner_id)?.name || null,
    org_name: findOrganizationById(project.org_id)?.name || null,
    members: (project.members || []).map((id) => publicUser(findUserById(id))).filter(Boolean),
  }));
}

export function findProjectById(id) {
  if (brokerEnabled()) {
    const project = brokerBootstrap()?.project;
    return project && String(project.id) === String(id) ? { ...project } : null;
  }
  return data.projects.find((project) => project.id === id) || null;
}

export function listAllProjects() {
  return data.projects.map((project) => ({
    ...project,
    owner_name: findUserById(project.owner_id)?.name || null,
    org_name: findOrganizationById(project.org_id)?.name || null,
    members: (project.members || []).map((id) => publicUser(findUserById(id))).filter(Boolean),
  }));
}

export function deleteProject(id) {
  const index = data.projects.findIndex((project) => project.id === id);
  if (index === -1) return false;
  data.projects.splice(index, 1);
  persistAccounts();
  return true;
}

export function updateProjectScanSpeed(id, speed) {
  return updateProjectSettings(id, { scanSpeed: speed });
}

export function updateProjectSettings(id, { scanSpeed, aiOnly, allowDataMutations, allowAiCredentialsAndSecrets, name, aiProvider, aiModel, engagementNotes } = {}) {
  const project = data.projects.find((item) => item.id === id);
  if (!project) return null;
  if (scanSpeed) project.scan_speed = scanSpeed;
  if (typeof aiOnly === "boolean") project.ai_only = aiOnly;
  if (typeof allowDataMutations === "boolean") project.allow_data_mutations = allowDataMutations;
  if (typeof allowAiCredentialsAndSecrets === "boolean") project.allow_ai_credentials_and_secrets = allowAiCredentialsAndSecrets;
  if (engagementNotes !== undefined) {
    project.engagement_notes = String(engagementNotes || "").trim().slice(0, 4000) || null;
  }
  if (name !== undefined) {
    const trimmed = String(name || "").trim().slice(0, 120);
    if (trimmed) project.name = trimmed;
  }
  if (aiProvider !== undefined) project.ai_provider = aiProvider || null;
  if (aiModel !== undefined) project.ai_model = aiModel || null;
  persistAccounts();
  return project;
}

export function createProject({ name, ownerId, orgId = null, scanSpeed = "fast", aiOnly = false, allowDataMutations = false, allowAiCredentialsAndSecrets = false, engagementNotes = null }) {
  const owner = findUserById(ownerId);
  if (!owner) throw Object.assign(new Error("Project owner not found."), { status: 404 });
  let selectedOrgId = orgId || null;
  if (selectedOrgId) {
    if (!findOrganizationById(selectedOrgId)) throw Object.assign(new Error("Organization not found."), { status: 404 });
    if (!getMembership(selectedOrgId, ownerId) && owner.role !== "admin") {
      throw Object.assign(new Error("Project owner is not a member of the organization."), { status: 400 });
    }
  } else {
    const organizations = listOrganizationsForUser(publicUser(owner));
    selectedOrgId = organizations[0]?.id || null;
    if (!selectedOrgId) {
      selectedOrgId = ensurePersonalOrganization(publicUser(owner)).id;
    }
  }
  const project = {
    id: crypto.randomUUID(),
    name: String(name || "project").trim() || "project",
    owner_id: ownerId,
    org_id: selectedOrgId,
    scan_speed: scanSpeed,
    ai_only: Boolean(aiOnly),
    allow_data_mutations: Boolean(allowDataMutations),
    allow_ai_credentials_and_secrets: Boolean(allowAiCredentialsAndSecrets),
    engagement_notes: String(engagementNotes || "").trim().slice(0, 4000) || null,
    members: [],
    created_at: new Date().toISOString(),
  };
  data.projects.push(project);
  persistAccounts();
  return project;
}

export function findAccessibleProjectByName(name, user) {
  const projects = listProjectsForUser(user);
  return projects.find((project) => project.name.toLowerCase() === String(name || "").toLowerCase()) || null;
}

export function canAccessProject(user, projectId) {
  if (!user) return false;
  if (user.role === "admin") return true;
  const project = findProjectById(projectId);
  if (!project) return false;
  if (user.org_id && project.org_id && project.org_id !== user.org_id) return false;
  if (["owner", "admin", "auditor"].includes(user.org_role)) return true;
  return project.owner_id === user.id || (project.members || []).includes(user.id);
}

export function canManageProject(user, projectId) {
  if (!user) return false;
  if (user.role === "admin") return true;
  const project = findProjectById(projectId);
  if (!project) return false;
  if (user.org_id && project.org_id && project.org_id !== user.org_id) return false;
  if (["owner", "admin"].includes(user.org_role)) return true;
  return project.owner_id === user.id;
}

export function addProjectMember(projectId, email) {
  const project = findProjectById(projectId);
  if (!project) throw Object.assign(new Error("Project not found."), { status: 404 });
  const user = findUserByEmail(email);
  if (!user) throw Object.assign(new Error("No user with that email."), { status: 404 });
  if (project.org_id && !getMembership(project.org_id, user.id) && user.role !== "admin") {
    throw Object.assign(new Error("User is not a member of this organization."), { status: 400 });
  }
  if (user.role === "admin") return project;
  if (!project.members) project.members = [];
  if (project.owner_id !== user.id && !project.members.includes(user.id)) {
    project.members.push(user.id);
    persistAccounts();
  }
  return project;
}

export function removeProjectMember(projectId, userId) {
  const project = findProjectById(projectId);
  if (!project) return null;
  project.members = (project.members || []).filter((id) => id !== userId);
  persistAccounts();
  return project;
}

export function migrateLegacyReviews(store, ownerId, orgId = null) {
  const existing = listProjectsForUser({
    id: ownerId,
    role: "admin",
    org_id: orgId,
    org_role: "owner",
  });
  for (const review of store.list()) {
    if (review.project_id) {
      const project = findProjectById(review.project_id);
      if (project?.org_id && review.org_id !== project.org_id) {
        store.update(review.id, { org_id: project.org_id });
      }
      continue;
    }
    const name = review.project || String(review.filename || "repository").replace(/\.(zip|tar|tar\.gz|tgz)$/i, "");
    let project = existing.find((item) => item.name.toLowerCase() === name.toLowerCase());
    if (!project) {
      project = createProject({ name, ownerId, orgId });
      existing.push(project);
    }
    store.update(review.id, {
      project_id: project.id,
      created_by: ownerId,
      project: project.name,
      org_id: project.org_id || orgId || null,
    });
  }
}
