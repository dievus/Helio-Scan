import { config } from "./config.js";
import {
  authenticate,
  createSession,
  createUser,
  updateUser,
  ensurePersonalOrganization,
  findUserByEmail,
  getSessionUser,
  hasUsers,
  listOrganizationsForUser,
  migrateLegacyReviews,
  recordAudit,
  revokeSession,
} from "./accounts.js";
import { store } from "./store.js";
import { accountLoginBlocked, clearAccountLoginFailures, clearLoginFailures, loginBlocked, noteAccountLoginFailure, noteLoginFailure } from "./login-limits.js";
import { clearSetupToken, verifySetupToken } from "./setup-token.js";

const COOKIE_NAME = "helioscan_session";
const COOKIE_MAX_AGE = 12 * 60 * 60;

function loginKey(req, email) {
  return `${req.ip || req.socket?.remoteAddress || "unknown"}|${String(email || "").trim().toLowerCase()}`;
}

function parseCookies(req) {
  return String(req.headers.cookie || "")
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .reduce((acc, part) => {
      const index = part.indexOf("=");
      if (index > 0) acc[part.slice(0, index)] = decodeURIComponent(part.slice(index + 1));
      return acc;
    }, {});
}

function currentToken(req) {
  return parseCookies(req)[COOKIE_NAME] || null;
}

export function currentSessionToken(req) {
  return currentToken(req);
}

export function currentUser(req) {
  return getSessionUser(currentToken(req));
}

export function requireAuth(req, res, next) {
  const user = currentUser(req);
  if (!user) return res.status(401).json({ error: "Authentication required.", code: "auth_required" });
  req.user = user;
  return next();
}

export function requireAdmin(req, res, next) {
  const user = currentUser(req);
  if (!user) return res.status(401).json({ error: "Authentication required.", code: "auth_required" });
  if (user.role !== "admin") return res.status(403).json({ error: "Administrator access required." });
  req.user = user;
  return next();
}

function setSessionCookie(res, token) {
  const secure = config.cookieSecure ? "; Secure" : "";
  res.setHeader(
    "Set-Cookie",
    `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${COOKIE_MAX_AGE}${secure}`,
  );
}

function clearSessionCookie(res) {
  const secure = config.cookieSecure ? "; Secure" : "";
  res.setHeader("Set-Cookie", `${COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure}`);
}

function authPayload(req) {
  const user = currentUser(req);
  const organizations = user ? listOrganizationsForUser(user) : [];
  const currentOrg = user?.org_id ? organizations.find((org) => org.id === user.org_id) || null : null;
  return {
    needs_setup: !hasUsers(),
    authenticated: Boolean(user),
    user: user || null,
    orgs: organizations,
    current_org: currentOrg,
    public_base_url: config.publicBaseUrl,
  };
}

export function authStatus(req, res) {
  res.setHeader("Cache-Control", "no-store");
  res.json(authPayload(req));
}

export function setupAdmin(req, res) {
  if (hasUsers()) {
    return res.status(409).json({ error: "Setup has already been completed.", code: "setup_complete" });
  }
  if (!verifySetupToken(req.body?.setup_token)) {
    return res.status(403).json({ error: "A valid setup token is required. Check the API logs for the first-run token.", code: "setup_token_required" });
  }
  try {
    const user = createUser({
      name: req.body?.name,
      email: req.body?.email,
      password: req.body?.password,
      role: "admin",
    });
    clearSetupToken();
    const workspaceName = String(req.body?.workspace_name || "").trim();
    const organization = ensurePersonalOrganization(user, workspaceName);
    migrateLegacyReviews(store, user.id, organization.id);
    const token = createSession(user.id, organization.id);
    recordAudit({
      orgId: organization.id,
      actorId: user.id,
      action: "auth.setup_admin",
      targetType: "user",
      targetId: user.id,
      metadata: { workspace_name: organization.name },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    setSessionCookie(res, token);
    return res.status(201).json({ ok: true, user: getSessionUser(token) || user, workspace: organization });
  } catch (error) {
    return res.status(error.status || 400).json({ error: error.message || "Setup failed." });
  }
}

export function login(req, res) {
  if (!hasUsers()) {
    return res.status(409).json({ error: "Setup is required.", code: "setup_required" });
  }
  const key = loginKey(req, req.body?.email);
  const accountKey = String(req.body?.email || "").trim().toLowerCase();
  const attemptedUser = findUserByEmail(accountKey);
  if (loginBlocked(key) || accountLoginBlocked(accountKey)) {
    recordAudit({
      orgId: attemptedUser?.org_id || null,
      action: "auth.login_blocked",
      targetType: "user",
      metadata: { email: String(req.body?.email || "").slice(0, 200), retry_after_seconds: 900 },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    res.setHeader("Retry-After", "900");
    return res.status(429).json({ error: "Too many login attempts. Try again later." });
  }
  const user = authenticate(req.body?.email, req.body?.password);
  if (!user) {
    noteLoginFailure(key);
    noteAccountLoginFailure(accountKey);
    recordAudit({
      orgId: attemptedUser?.org_id || null,
      action: "auth.login_failed",
      targetType: "user",
      metadata: { email: String(req.body?.email || "").slice(0, 200), reason: "invalid_credentials" },
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.status(401).json({ error: "Invalid email or password." });
  }
  clearLoginFailures(key);
  clearAccountLoginFailures(accountKey);
  const token = createSession(user.id);
  const sessionUser = getSessionUser(token) || user;
  recordAudit({
    orgId: sessionUser.org_id || null,
    actorId: user.id,
    action: "auth.login",
    targetType: "user",
    targetId: user.id,
    ip: req.ip || req.socket?.remoteAddress || null,
  });
  setSessionCookie(res, token);
  return res.json({ ok: true, user: sessionUser });
}

export function changePassword(req, res) {
  const user = currentUser(req);
  if (!user) return res.status(401).json({ error: "Authentication required.", code: "auth_required" });
  const currentPassword = String(req.body?.current_password || "");
  const nextPassword = String(req.body?.new_password || "");
  if (!authenticate(user.email, currentPassword)) {
    return res.status(401).json({ error: "Current password is incorrect." });
  }
  if (currentPassword === nextPassword) {
    return res.status(400).json({ error: "Choose a different password." });
  }
  try {
    updateUser(user.id, { password: nextPassword });
  } catch (error) {
    return res.status(error.status || 400).json({ error: error.message || "Could not change password." });
  }
  revokeSession(currentToken(req));
  clearSessionCookie(res);
  recordAudit({
    orgId: user.org_id || null,
    actorId: user.id,
    action: "auth.password_change",
    targetType: "user",
    targetId: user.id,
    ip: req.ip || req.socket?.remoteAddress || null,
  });
  return res.json({ ok: true, signed_out: true });
}

export function logout(req, res) {
  const user = currentUser(req);
  revokeSession(currentToken(req));
  if (user) {
    recordAudit({
      orgId: user.org_id || null,
      actorId: user.id,
      action: "auth.logout",
      targetType: "user",
      targetId: user.id,
      ip: req.ip || req.socket?.remoteAddress || null,
    });
  }
  clearSessionCookie(res);
  res.json({ ok: true });
}
