import { Fragment, useEffect, useMemo, useState } from "react";
import {
  changePassword,
  createAdminRole,
  createAdminUser,
  deleteAdminRole,
  deleteAdminUser,
  getAdminRoles,
  getAdminAudit,
  getAdminSessions,
  getAdminUsage,
  getAdminUsers,
  getSettings,
  refreshModelCatalog,
  revokeAdminSession,
  testLlmConnection,
  updateAdminRole,
  updateAdminUser,
  updateSettings,
} from "./api.js";
import {
  applyResourcePreset,
  resourceFieldSource,
  resourceInitialValues,
  resourceSavePayload,
  validateResourceForm,
} from "./resource-settings-form.js";
import { modelsForProvider } from "./ai-models.js";

const PROVIDERS = [
  { id: "opencode", label: "OpenCode", key: true, url: false, urlPlaceholder: "", modelPlaceholder: "opencode/deepseek-v4.1-flash" },
  { id: "xai", label: "xAI Grok", key: true, url: true, urlPlaceholder: "https://api.x.ai/v1", modelPlaceholder: "grok-4.7" },
  { id: "openai", label: "OpenAI", key: true, url: true, urlPlaceholder: "https://api.openai.com/v1", modelPlaceholder: "gpt-5.5" },
  { id: "ollama", label: "Ollama", key: false, url: true, urlPlaceholder: "http://host.docker.internal:11434", modelPlaceholder: "qwen3.5-9b-abliterated:latest" },
];

const AI_BENCHMARK_KEY = "helioscan.ai.lastCheck";

const ACTION_LABELS = {
  "auth.login": "Signed in",
  "auth.logout": "Signed out",
  "auth.login_failed": "Failed sign-in",
  "auth.login_blocked": "Sign-in blocked",
  "auth.password_change": "Changed own password",
  "auth.setup_admin": "Created administrator",
  "user.create": "Created user",
  "user.update": "Updated user",
  "user.delete": "Deleted user",
  "user.password_reset": "Reset password",
  "session.revoke": "Ended session",
  "settings.update": "Updated settings",
  "settings.models.refresh": "Refreshed model catalog",
  "project.delete": "Deleted project",
  "project.settings": "Updated project settings",
  "project.member.add": "Added project member",
  "project.member.remove": "Removed project member",
  "role.create": "Created role",
  "role.update": "Updated role",
  "role.delete": "Deleted role",
  "organization.update": "Updated organization",
  "review.create": "Created review",
  "review.start": "Started review",
  "review.rerun": "Reran review",
  "review.restart": "Restarted review",
  "review.cancel": "Cancelled review",
  "review.pause": "Paused review",
  "review.resume": "Resumed review",
  "review.delete": "Deleted review",
  "review.metadata.update": "Updated review metadata",
  "review.context.update": "Updated review context",
  "finding.false_positive": "Marked finding false positive",
  "finding.feedback": "Updated finding feedback",
  "run_history.delete": "Removed run history entry",
  "run_history.clear": "Cleared run history",
  "vault.create": "Created Vault entry",
  "vault.reveal": "Revealed Vault secret",
  "vault.download": "Downloaded Vault secret",
  "vault.delete": "Deleted Vault entry",
  "vault.clear": "Cleared Vault entries",
  "vault.cleanup_test_fixtures": "Cleaned Vault test fixtures",
  "dynamic.start": "Started dynamic verification",
  "dynamic.cancel": "Cancelled dynamic verification",
  "dynamic.clear": "Cleared dynamic verification",
  "android_scan.start": "Started Android scan",
  "android_scan.resume": "Resumed Android scan",
  "android_scan.pause": "Paused Android scan",
  "android_scan.cancel": "Cancelled Android scan",
  "android_scan.restart": "Restarted Android scan",
  "android_device.adb": "Ran adb command",
  "android_device.input": "Sent device input",
  "android_device.install": "Installed app on device",
  "android_device.uninstall": "Uninstalled app from device",
  "android_device.clean": "Cleaned device data",
  "android_device.frida": "Started Frida session",
  "android_device.frida_stop": "Stopped Frida session",
  "android_device.proxy": "Changed device proxy",
  "android_device.pull": "Pulled file from device",
  "android_device.root": "Enabled root on device",
  "attack_paths.generate": "Generated attack paths",
  "attack_paths.run": "Ran attack path",
  "web_scan.allowed_hosts": "Updated web scan allowed hosts",
  "web_scan.clear": "Cleared web scan results",
  "web_proxy.start": "Started web proxy",
  "web_proxy.stop": "Stopped web proxy",
  "schedule.create": "Created schedule",
  "schedule.delete": "Deleted schedule",
};

const AUDIT_CATEGORIES = [
  { id: "all", label: "All", match: () => true },
  { id: "accounts", label: "Accounts", match: (action) => /^(auth\.|user\.|session\.)/.test(action) },
  { id: "roles", label: "Roles", match: (action) => action.startsWith("role.") },
  { id: "settings", label: "AI & settings", match: (action) => /^(settings\.|organization\.|project\.settings)/.test(action) },
  { id: "reviews", label: "Reviews", match: (action) => /^(review\.|project\.|finding\.|run_history\.|schedule\.|attack_paths\.)/.test(action) },
  { id: "vault", label: "Vault & secrets", match: (action) => action.startsWith("vault.") },
  { id: "devices", label: "Devices & scans", match: (action) => /^(android_|android_helper\.|dynamic\.|web_scan\.|web_proxy\.)/.test(action) },
];

const PERMISSION_GROUP_ORDER = ["Administration", "Operations", "Platform"];
const ROLE_RECIPES = [
  { id: "support", label: "Support", permissions: ["sessions", "log"] },
  { id: "operations", label: "Review operations", permissions: ["log", "infrastructure", "library"] },
  { id: "users", label: "User administrator", permissions: ["users", "roles", "sessions"] },
  { id: "ai", label: "AI & install", permissions: ["settings", "library"] },
  { id: "full", label: "Full administrator", permissions: ["users", "roles", "sessions", "log", "settings", "infrastructure", "library"] },
  { id: "clear", label: "Clear all", permissions: [] },
];



function callsModel(settings) {
  const mode = settings.default_review_mode || settings.effective_review_mode || settings.env_review_mode || "";
  return mode !== "deterministic";
}

function when(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString();
}

function shortId(value) {
  const text = String(value || "");
  return text.length > 12 ? `${text.slice(0, 8)}…` : text;
}

function humanizeToken(value) {
  return String(value || "")
    .replace(/[._]+/g, " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function formatLogTime(iso) {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatUsd(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return "—";
  if (number === 0) return "$0.00";
  if (Math.abs(number) < 0.01) return `$${number.toFixed(6)}`;
  return `$${number.toFixed(4)}`;
}

function formatTokens(value) {
  const number = Number(value);
  return Number.isFinite(number) ? number.toLocaleString() : "—";
}

function logMetaText(metadata, skip = []) {
  if (!metadata || typeof metadata !== "object") return "";
  const ignored = new Set(skip);
  return Object.entries(metadata)
    .filter(([key, value]) => !ignored.has(key) && value != null && value !== "" && !(Array.isArray(value) && !value.length))
    .map(([key, value]) => {
      const label = humanizeToken(key).replace(/\bId\b/g, "ID").replace(/\bIp\b/g, "IP").replace(/\bUrl\b/g, "URL").replace(/\bApi\b/g, "API").replace(/\bAdb\b/g, "ADB").replace(/\bUtc\b/g, "UTC");
      const text = Array.isArray(value)
        ? value.map((item) => String(item)).join(", ")
        : typeof value === "boolean" ? (value ? "yes" : "no") : String(value);
      return `${label}: ${text}`;
    })
    .join(" · ");
}

function auditCategory(action) {
  return AUDIT_CATEGORIES.find((category) => category.id !== "all" && category.match(action))?.id || "reviews";
}

function auditCategoryLabel(categoryId) {
  return AUDIT_CATEGORIES.find((category) => category.id === categoryId)?.label || categoryId;
}

function auditActionTitle(event) {
  const action = String(event?.action || "");
  const base = ACTION_LABELS[action] || humanizeToken(action);
  const meta = event?.metadata || {};
  if (action === "android_device.input") {
    const kind = meta.action || "input";
    if (kind === "tap" && meta.x != null && meta.y != null) return `Tapped screen at (${meta.x}, ${meta.y})`;
    if (kind === "swipe") return `Swiped from (${meta.x1 ?? "?"}, ${meta.y1 ?? "?"}) to (${meta.x2 ?? "?"}, ${meta.y2 ?? "?"})`;
    if (kind === "key") return `Pressed key ${meta.keycode || "—"}`;
    if (kind === "text") return `Typed text (${meta.text_length ?? 0} chars)`;
    return `Sent device input (${kind})`;
  }
  if (action === "settings.update") {
    const changes = [];
    if (meta.default_model) changes.push(`model ${meta.default_model}`);
    if (meta.default_review_mode) changes.push(`review mode ${meta.default_review_mode}`);
    if (meta.effective_model && meta.effective_model !== meta.default_model) changes.push(`effective model ${meta.effective_model}`);
    return changes.length ? `Updated settings — ${changes.join(", ")}` : base;
  }
  if (action === "role.create" || action === "role.update") {
    return meta.name ? `${base} “${meta.name}”` : base;
  }
  if (action === "user.create" || action === "user.update" || action === "user.delete" || action === "user.password_reset") {
    return meta.email ? `${base} · ${meta.email}` : base;
  }
  if (action === "review.create") {
    return meta.filename ? `Created review · ${meta.filename}` : base;
  }
  if (action === "vault.reveal" && meta.kind) {
    return `${base} · ${meta.kind}${meta.label ? ` · ${meta.label}` : ""}`;
  }
  return base;
}

function auditEventDetail(event) {
  const action = String(event?.action || "");
  const meta = event?.metadata || {};
  if (action === "android_device.input") {
    return [meta.keycode ? `keycode ${meta.keycode}` : "", meta.text_length != null ? `${meta.text_length} chars` : ""].filter(Boolean).join(" · ");
  }
  if (action === "android_device.adb") {
    return [`adb ${meta.argv0 || "command"}`, meta.exit_code != null ? `exit ${meta.exit_code}` : "", meta.command_length != null ? `${meta.command_length} chars` : ""].filter(Boolean).join(" · ");
  }
  if (action === "vault.reveal" || action === "vault.create" || action === "vault.delete" || action === "vault.download") {
    return [
      meta.source ? `source ${meta.source}` : "",
      meta.review_id ? `review ${shortId(meta.review_id)}` : "",
      logMetaText(meta, ["kind", "label", "source", "review_id"]),
    ].filter(Boolean).join(" · ");
  }
  if (action === "android_scan.start" || action === "android_scan.resume") {
    return [
      Array.isArray(meta.modules) ? `${meta.modules.length} modules` : "",
      meta.auth_coverage ? `auth ${meta.auth_coverage}` : "",
      meta.allow_state_changing != null ? `state-changing ${meta.allow_state_changing ? "allowed" : "blocked"}` : "",
    ].filter(Boolean).join(" · ");
  }
  if (action === "attack_paths.run") {
    return [meta.status, meta.steps != null ? `${meta.steps} steps` : "", meta.review_id ? `review ${shortId(meta.review_id)}` : ""].filter(Boolean).join(" · ");
  }
  if (action === "attack_paths.generate") {
    return [meta.paths != null ? `${meta.paths} paths` : "", meta.warning || "", meta.model || ""].filter(Boolean).join(" · ");
  }
  if (action === "finding.false_positive") {
    return [meta.review_id ? `review ${shortId(meta.review_id)}` : "", meta.false_positive != null ? `false positive ${meta.false_positive ? "yes" : "no"}` : ""].filter(Boolean).join(" · ");
  }
  const generic = logMetaText(meta, ["review_id", "false_positive"]);
  const target = event?.target_type && event?.target_id
    ? `${event.target_type} ${shortId(event.target_id)}`
    : (meta.review_id ? `review ${shortId(meta.review_id)}` : "");
  return [target, generic].filter(Boolean).join(" · ");
}

export function SettingsPage({
  user,
  prefs,
  branding,
  defaultBranding,
  onChange,
  onClose,
  onGlobalSaved,
  onSignedOut,
  onBrandingPreview,
  onBrandingPreviewEnd,
}) {
  const granted = new Set(user?.permissions || (user?.role === "admin" ? ["users", "roles", "sessions", "log", "settings", "infrastructure", "library"] : []));
  const tabs = [
    { id: "general", label: "General" },
    { id: "account", label: "Account" },
    granted.has("settings") && { id: "ai", label: "AI model" },
    granted.has("settings") && { id: "resources", label: "Resources" },
    granted.has("users") && { id: "users", label: "Users" },
    granted.has("roles") && { id: "roles", label: "Roles" },
    granted.has("sessions") && { id: "sessions", label: "Sessions" },
    granted.has("log") && { id: "log", label: "Logs" },
  ].filter(Boolean);
  const [section, setSection] = useState("general");
  const [settings, setSettings] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const active = tabs.some((tab) => tab.id === section) ? section : tabs[0].id;
  const admin = granted.has("settings");

  useEffect(() => {
    let mounted = true;
    getSettings()
      .then((next) => { if (mounted) setSettings(next); })
      .catch((loadError) => { if (mounted) setError(loadError.message || "Could not load settings."); })
      .finally(() => { if (mounted) setLoading(false); });
    return () => { mounted = false; };
  }, []);

  async function savePatch(patch, success) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const next = await updateSettings(patch);
      setSettings(next);
      setNotice(success);
      onGlobalSaved?.();
      return next;
    } catch (saveError) {
      setError(saveError.message || "Could not save settings.");
      return null;
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="settings-admin">
      <header className="settings-admin-head">
        <div>
          <h1>Administration</h1>
          <p className="settings-admin-lede">Workspace branding, AI model defaults, user access, and audit history.</p>
        </div>
        <button type="button" className="secondary compact" onClick={onClose}>Close</button>
      </header>

      <div className="settings-master-card">
        <div className="settings-tabbar" role="tablist" aria-label="Settings sections">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active === tab.id}
              className={active === tab.id ? "active" : ""}
              onClick={() => { setSection(tab.id); setError(""); setNotice(""); }}
            >
              {tab.label}
            </button>
          ))}
        </div>
        <div className="settings-tab-content">
          {error && <div className="alert error">{error}</div>}
          {notice && <div className="alert info">{notice}</div>}
          {loading && <p className="note">Loading settings…</p>}
          {!loading && active === "general" && (
            <div className="settings-tab-stack">
              <BrandingSection admin={admin} busy={busy} branding={branding} defaultBranding={defaultBranding} settings={settings} onSave={savePatch} onPreview={onBrandingPreview} onPreviewEnd={onBrandingPreviewEnd} />
              <DisplayBlock prefs={prefs} onChange={onChange} />
              <WorkspaceSection admin={admin} busy={busy} settings={settings} onSave={savePatch} />
            </div>
          )}
          {!loading && active === "account" && (
            <AccountSection user={user} onSignedOut={onSignedOut} onError={setError} />
          )}
          {!loading && active === "ai" && settings && (
            <AiSection settings={settings} busy={busy} onSave={savePatch} onSaved={setSettings} onNotice={setNotice} onError={setError} />
          )}
          {!loading && active === "resources" && settings && (
            <ResourcesSection admin={admin} busy={busy} settings={settings} onSave={savePatch} />
          )}
          {!loading && active === "users" && <UsersSection onError={setError} onNotice={setNotice} />}
          {!loading && active === "roles" && <RolesSection onError={setError} onNotice={setNotice} />}
          {!loading && active === "sessions" && <SessionsSection onError={setError} onSignedOut={onSignedOut} />}
          {!loading && active === "log" && <LogsSection onError={setError} />}
        </div>
      </div>
    </div>
  );
}

function AccountSection({ user, onSignedOut, onError }) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [nextPassword, setNextPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const mismatch = Boolean(confirmPassword) && nextPassword !== confirmPassword;

  async function submit(event) {
    event.preventDefault();
    if (mismatch) return;
    setBusy(true);
    onError("");
    try {
      await changePassword(currentPassword, nextPassword);
      onSignedOut?.();
    } catch (changeError) {
      onError(changeError.message || "Could not change password.");
      setBusy(false);
    }
  }

  return (
    <div className="settings-tab-stack">
      <section className="settings-block">
        <div className="settings-block-head">
          <div>
            <h2>Your account</h2>
            <p>Signed-in profile and password.</p>
          </div>
        </div>
        <dl className="settings-facts">
          <div><dt>Name</dt><dd>{user?.name || "—"}</dd></div>
          <div><dt>Email</dt><dd>{user?.email || "—"}</dd></div>
          <div><dt>Role</dt><dd>{user?.role_name || user?.role || "Member"}</dd></div>
        </dl>
      </section>
      <section className="settings-block">
        <div className="settings-block-head">
          <div>
            <h2>Change password</h2>
            <p>At least 12 characters, with uppercase, lowercase, a digit, and a symbol. This signs you out.</p>
          </div>
        </div>
        <form className="settings-form settings-form-narrow" onSubmit={submit}>
          <label className="settings-field">
            <span>Current password</span>
            <input type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} />
          </label>
          <label className="settings-field">
            <span>New password</span>
            <input type="password" autoComplete="new-password" value={nextPassword} onChange={(event) => setNextPassword(event.target.value)} />
          </label>
          <label className="settings-field">
            <span>Confirm new password</span>
            <input type="password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} />
          </label>
          {mismatch && <p className="settings-error-note">Passwords do not match.</p>}
          <div className="settings-block-actions">
            <button type="submit" className="primary" disabled={busy || !currentPassword || !nextPassword || !confirmPassword || mismatch}>
              {busy ? "Saving…" : "Change password"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}

function DisplayBlock({ prefs, onChange }) {
  return (
    <section className="settings-block">
      <div className="settings-block-head">
        <div>
          <h2>Appearance</h2>
          <p>Theme and log viewer preferences for this browser.</p>
        </div>
      </div>
      <div className="settings-form-grid">
        <div className="settings-field">
          <span>Theme</span>
          <div className="settings-theme-cards">
            {[["light", "Light", "Bright surfaces for daytime use"], ["dark", "Dark", "Lower glare for dim environments"]].map(([value, label, description]) => (
              <button key={value} type="button" className={prefs.theme === value ? "active" : ""} aria-pressed={prefs.theme === value} onClick={() => onChange({ theme: value })}>
                <strong>{label}</strong>
                <small>{description}</small>
              </button>
            ))}
          </div>
        </div>
        <label className="settings-field" htmlFor="settings-filter">
          <span>Log filter</span>
          <select id="settings-filter" value={prefs.terminal_filter} onChange={(event) => onChange({ terminal_filter: event.target.value })}>
            <option value="all">All lines</option>
            <option value="stages">Stages only</option>
            <option value="findings">Findings only</option>
            <option value="warnings">Warnings and errors</option>
            <option value="commands">Commands and passes</option>
          </select>
        </label>
      </div>
      <div className="settings-toggle-grid">
        <label className="settings-check">
          <input type="checkbox" checked={prefs.default_enrich !== false} onChange={(event) => onChange({ default_enrich: event.target.checked })} />
          <span><strong>Enrichment by default</strong><small>Pre-select remediation on new reviews</small></span>
        </label>
        <label className="settings-check">
          <input type="checkbox" checked={prefs.terminal_timestamps !== false} onChange={(event) => onChange({ terminal_timestamps: event.target.checked })} />
          <span><strong>Log timestamps</strong><small>Show the time on each log line</small></span>
        </label>
        <label className="settings-check">
          <input type="checkbox" checked={prefs.terminal_autoscroll !== false} onChange={(event) => onChange({ terminal_autoscroll: event.target.checked })} />
          <span><strong>Auto-scroll logs</strong><small>Follow new log lines</small></span>
        </label>
      </div>
    </section>
  );
}

function UsersSection({ onError, onNotice }) {
  const [users, setUsers] = useState([]);
  const [roles, setRoles] = useState([]);
  const [create, setCreate] = useState({ name: "", email: "", password: "", role: "member" });
  const [resetFor, setResetFor] = useState("");
  const [resetPassword, setResetPassword] = useState("");
  const [confirmDelete, setConfirmDelete] = useState("");
  const [busy, setBusy] = useState(false);

  async function reload() {
    const [people, roleBody] = await Promise.all([getAdminUsers(), getAdminRoles()]);
    setUsers(people);
    setRoles(roleBody.roles || []);
  }

  useEffect(() => {
    reload().catch((loadError) => onError(loadError.message || "Could not load users."));
  }, []);

  async function run(action, success) {
    setBusy(true);
    onError("");
    onNotice("");
    try {
      await action();
      await reload();
      if (success) onNotice(success);
    } catch (actionError) {
      onError(actionError.message || "Could not update users.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="settings-section">
      <div className="settings-card">
        <div className="settings-card-head">
          <div>
            <h3>Add user</h3>
            <p>Create an account and assign its initial role.</p>
          </div>
        </div>
        <form className="settings-fields" onSubmit={(event) => {
          event.preventDefault();
          run(async () => {
            await createAdminUser(create);
            setCreate({ name: "", email: "", password: "", role: "member" });
          }, "User created.");
        }}>
          <label htmlFor="settings-user-name">Name</label>
          <input id="settings-user-name" value={create.name} onChange={(event) => setCreate({ ...create, name: event.target.value })} />
          <label htmlFor="settings-user-email">Email</label>
          <input id="settings-user-email" type="email" value={create.email} onChange={(event) => setCreate({ ...create, email: event.target.value })} />
          <label htmlFor="settings-user-password">Password</label>
          <input id="settings-user-password" type="password" autoComplete="new-password" value={create.password} onChange={(event) => setCreate({ ...create, password: event.target.value })} />
          <label htmlFor="settings-user-role">Role</label>
          <select id="settings-user-role" value={create.role} onChange={(event) => setCreate({ ...create, role: event.target.value })}>
            {(roles.length ? roles : [{ id: "member", name: "Member" }, { id: "admin", name: "Administrator" }]).map((role) => (
              <option key={role.id} value={role.id}>{role.name}</option>
            ))}
          </select>
          <span />
          <button type="submit" className="primary" disabled={busy || !create.name || !create.email || !create.password}>Add user</button>
        </form>
        <p className="note">Temporary password: 12+ characters, with uppercase, lowercase, a digit, and a symbol.</p>
      </div>
      <div className="settings-card settings-table-card">
        <div className="settings-card-head">
          <div>
            <h3>Team accounts</h3>
            <p>{users.length} account{users.length === 1 ? "" : "s"} configured</p>
          </div>
        </div>
        <div className="settings-table-wrap">
      <table className="settings-table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Email</th>
            <th>Role</th>
            <th>Status</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {users.map((person) => (
            <Fragment key={person.id}>
              <tr>
                <td>{person.name}</td>
                <td>{person.email}</td>
                <td>
                  <select aria-label={`Role for ${person.name}`} value={person.role} disabled={busy} onChange={(event) => run(() => updateAdminUser(person.id, { role: event.target.value }), "Role updated.")}>
                    {(roles.some((role) => role.id === person.role) ? roles : [...roles, { id: person.role, name: person.role_name || person.role }]).map((role) => (
                      <option key={role.id} value={role.id}>{role.name}</option>
                    ))}
                  </select>
                </td>
                <td>{person.disabled ? "Disabled" : "Active"}</td>
                <td>
                  <span className="settings-actions">
                    <button type="button" className="secondary" disabled={busy} onClick={() => { setResetFor(resetFor === person.id ? "" : person.id); setResetPassword(""); }}>Reset password</button>
                    <button type="button" className="ghost" disabled={busy} onClick={() => run(() => updateAdminUser(person.id, { disabled: !person.disabled }), person.disabled ? "User enabled." : "User disabled.")}>{person.disabled ? "Enable" : "Disable"}</button>
                    {confirmDelete === person.id ? (
                      <button type="button" className="ghost danger" disabled={busy} onClick={() => run(async () => { await deleteAdminUser(person.id); setConfirmDelete(""); }, "User deleted.")}>Confirm delete</button>
                    ) : (
                      <button type="button" className="ghost" disabled={busy} onClick={() => setConfirmDelete(person.id)}>Delete</button>
                    )}
                  </span>
                </td>
              </tr>
              {resetFor === person.id && (
                <tr>
                  <td colSpan={5}>
                    <form className="settings-inline" onSubmit={(event) => {
                      event.preventDefault();
                      run(async () => {
                        await updateAdminUser(person.id, { password: resetPassword });
                        setResetFor("");
                        setResetPassword("");
                      }, `Password reset for ${person.email}. They are signed out.`);
                    }}>
                      <input type="password" aria-label={`New password for ${person.name}`} autoComplete="new-password" placeholder="New password" value={resetPassword} onChange={(event) => setResetPassword(event.target.value)} />
                      <button type="submit" className="primary" disabled={busy || resetPassword.length < 12}>Set password</button>
                      <button type="button" className="ghost" onClick={() => setResetFor("")}>Cancel</button>
                    </form>
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
        </div>
      </div>
    </section>
  );
}

function roleDraft(role) {
  return {
    id: role?.id || null,
    name: role?.name || "",
    description: role?.description || "",
    permissions: [...(role?.permissions || [])],
    builtin: Boolean(role?.builtin),
    user_count: Number(role?.user_count) || 0,
    isNew: !role?.id,
  };
}

function RolesSection({ onError, onNotice }) {
  const [roles, setRoles] = useState([]);
  const [catalog, setCatalog] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [draft, setDraft] = useState(null);
  const [busy, setBusy] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  async function reload(preferId) {
    const body = await getAdminRoles();
    const list = body.roles || [];
    const permissions = body.permissions || [];
    setRoles(list);
    setCatalog(permissions);
    if (preferId === null) {
      setSelectedId(null);
      setDraft(null);
      return list;
    }
    const wanted = preferId === undefined ? selectedId : preferId;
    const target = list.find((role) => role.id === wanted) || list[0] || null;
    setSelectedId(target?.id || null);
    setDraft(target ? roleDraft(target) : null);
    return list;
  }

  useEffect(() => {
    reload().catch((loadError) => onError(loadError.message || "Could not load roles."));
  }, []);

  function selectRole(role) {
    setSelectedId(role.id);
    setDraft(roleDraft(role));
    setConfirmDelete(false);
    onError("");
    onNotice("");
  }

  function startNew() {
    setSelectedId(null);
    setDraft({ id: null, name: "", description: "", permissions: [], builtin: false, user_count: 0, isNew: true });
    setConfirmDelete(false);
    onError("");
    onNotice("");
  }

  function cloneSelected() {
    if (!draft) return;
    setSelectedId(null);
    setDraft({
      ...roleDraft(draft),
      id: null,
      name: `${draft.name || "Role"} copy`.slice(0, 40),
      builtin: false,
      user_count: 0,
      isNew: true,
    });
    setConfirmDelete(false);
    onError("");
    onNotice("");
  }

  async function saveRole() {
    if (!draft || busy || !draft.name.trim()) return;
    setBusy(true);
    onError("");
    onNotice("");
    try {
      if (draft.isNew) {
        const created = await createAdminRole({
          name: draft.name.trim(),
          description: draft.description,
          permissions: draft.permissions,
        });
        await reload(created.id);
        onNotice("Role created.");
      } else {
        const updated = await updateAdminRole(draft.id, {
          name: draft.name.trim(),
          description: draft.description,
          permissions: draft.permissions,
        });
        await reload(updated.id);
        onNotice("Role saved.");
      }
    } catch (saveError) {
      onError(saveError.message || "Could not save role.");
    } finally {
      setBusy(false);
    }
  }

  async function deleteRole() {
    if (!draft?.id || draft.builtin || busy) return;
    setBusy(true);
    onError("");
    onNotice("");
    try {
      await deleteAdminRole(draft.id);
      setConfirmDelete(false);
      await reload();
      onNotice("Role deleted.");
    } catch (deleteError) {
      onError(deleteError.message || "Could not delete role.");
    } finally {
      setBusy(false);
    }
  }

  function togglePermission(id) {
    if (!draft || busy) return;
    setDraft((current) => ({
      ...current,
      permissions: current.permissions.includes(id)
        ? current.permissions.filter((item) => item !== id)
        : [...current.permissions, id],
    }));
  }

  function applyRecipe(recipe) {
    if (!draft || busy) return;
    setDraft((current) => ({ ...current, permissions: [...recipe.permissions] }));
  }

  const groups = useMemo(() => {
    const order = [...PERMISSION_GROUP_ORDER];
    const byGroup = new Map();
    for (const item of catalog) {
      const group = item.group || "Permissions";
      if (!byGroup.has(group)) byGroup.set(group, []);
      byGroup.get(group).push(item);
      if (!order.includes(group)) order.push(group);
    }
    return order
      .map((id) => ({ id, label: id, items: byGroup.get(id) || [] }))
      .filter((group) => group.items.length);
  }, [catalog]);

  const selectedPermissions = draft?.permissions || [];
  const previewTabs = [
    "General",
    "Account",
    selectedPermissions.includes("settings") && "AI model",
    selectedPermissions.includes("users") && "Users",
    selectedPermissions.includes("roles") && "Roles",
    selectedPermissions.includes("sessions") && "Sessions",
    selectedPermissions.includes("log") && "Logs",
  ].filter(Boolean);
  const previewWorkspace = [
    selectedPermissions.includes("infrastructure") && "Infrastructure, Health, Schedules, Playground",
    selectedPermissions.includes("library") && "Library visibility",
  ].filter(Boolean);

  return (
    <section className="settings-section settings-roles-section">
      <div className="settings-section-head">
        <div>
          <h3>Roles &amp; permissions</h3>
          <p>Customize what each workspace role can see and manage. Built-in Administrator and Member roles can be edited but not deleted.</p>
        </div>
      </div>
      <div className="settings-roles-layout">
        <aside className="settings-role-sidebar">
          <div className="settings-role-list-actions">
            <button type="button" className="primary compact" disabled={busy} onClick={startNew}>New role</button>
            <button type="button" className="secondary compact" disabled={busy || !draft} onClick={cloneSelected}>Clone selected</button>
          </div>
          <div className="settings-role-list" role="list">
            {roles.map((role) => (
              <button
                key={role.id}
                type="button"
                role="listitem"
                className={`settings-role-item${selectedId === role.id ? " active" : ""}`}
                onClick={() => selectRole(role)}
              >
                <strong>{role.name}</strong>
                <span>
                  {role.builtin ? "System role" : "Custom role"}
                  {` · ${role.user_count ? `${role.user_count} user${role.user_count === 1 ? "" : "s"}` : "No users"}`}
                </span>
              </button>
            ))}
            {!roles.length && <p className="note">No roles yet.</p>}
          </div>
        </aside>

        <div className="settings-role-editor">
          {!draft ? (
            <p className="note">Select a role to edit, or create a new one.</p>
          ) : (
            <>
              <div className="settings-role-editor-head">
                <div>
                  <h3>{draft.isNew ? "New role" : draft.name || "Untitled role"}</h3>
                  <p>
                    {draft.isNew
                      ? "Create a custom role for this workspace."
                      : draft.builtin
                        ? "Built-in role — editable, but cannot be deleted."
                        : `${draft.user_count} user${draft.user_count === 1 ? "" : "s"} currently assigned.`}
                  </p>
                </div>
                <span className="settings-pill">{draft.isNew ? "New" : draft.builtin ? "Built-in" : "Custom"}</span>
              </div>

              <div className="settings-role-form">
                <label className="settings-field" htmlFor="settings-role-name">
                  <span>Role name</span>
                  <input
                    id="settings-role-name"
                    maxLength={40}
                    value={draft.name}
                    disabled={busy}
                    onChange={(event) => setDraft((current) => ({ ...current, name: event.target.value }))}
                    placeholder="e.g. Reviewer, Support, Auditor"
                  />
                </label>
                <label className="settings-field" htmlFor="settings-role-description">
                  <span>Description</span>
                  <textarea
                    id="settings-role-description"
                    rows={2}
                    maxLength={240}
                    value={draft.description}
                    disabled={busy}
                    onChange={(event) => setDraft((current) => ({ ...current, description: event.target.value }))}
                    placeholder="Describe who should receive this role and what they need to do."
                  />
                </label>

                <div>
                  <div className="settings-role-legend">Recipes</div>
                  <div className="settings-recipes">
                    {ROLE_RECIPES.map((recipe) => (
                      <button
                        key={recipe.id}
                        type="button"
                        className="secondary compact"
                        disabled={busy}
                        onClick={() => applyRecipe(recipe)}
                      >
                        {recipe.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="settings-preview-bar">
                  <strong>Preview</strong>
                  <span>Settings tabs: {previewTabs.join(", ")}</span>
                  {previewWorkspace.length > 0 && <span>Workspace: {previewWorkspace.join(", ")}</span>}
                </div>

                {groups.map((group) => (
                  <div key={group.id} className="settings-permission-group">
                    <div className="settings-permission-group-title">{group.label}</div>
                    <div className="settings-permission-list">
                      {group.items.map((item) => {
                        const checked = selectedPermissions.includes(item.id);
                        return (
                          <label key={item.id} className={`settings-permission-row${checked ? " checked" : ""}`}>
                            <input
                              type="checkbox"
                              checked={checked}
                              disabled={busy}
                              onChange={() => togglePermission(item.id)}
                            />
                            <span>
                              <strong>{item.label}</strong>
                              <small>{item.description || "Allow this workspace capability."}</small>
                            </span>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                ))}

                <div className="settings-role-actions">
                  <button type="button" className="primary" disabled={busy || !draft.name.trim()} onClick={saveRole}>
                    {busy ? "Saving…" : draft.isNew ? "Create role" : "Save role"}
                  </button>
                  {!draft.isNew && !draft.builtin && (
                    confirmDelete ? (
                      <>
                        <button type="button" className="ghost danger" disabled={busy} onClick={deleteRole}>Confirm delete</button>
                        <button type="button" className="ghost" disabled={busy} onClick={() => setConfirmDelete(false)}>Cancel</button>
                      </>
                    ) : (
                      <button type="button" className="ghost danger" disabled={busy} onClick={() => setConfirmDelete(true)}>Delete role</button>
                    )
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </section>
  );
}

function SessionsSection({ onError, onSignedOut }) {
  const [sessions, setSessions] = useState([]);
  const [busy, setBusy] = useState(false);

  async function reload() {
    setSessions(await getAdminSessions());
  }

  useEffect(() => {
    reload().catch((loadError) => onError(loadError.message || "Could not load sessions."));
  }, []);

  async function revoke(session) {
    setBusy(true);
    onError("");
    try {
      const result = await revokeAdminSession(session.id);
      if (result.current) onSignedOut?.();
      else await reload();
    } catch (revokeError) {
      onError(revokeError.message || "Could not end the session.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="settings-section">
      <div className="settings-card settings-table-card">
        <div className="settings-card-head">
          <div>
            <h3>Open sessions</h3>
            <p>{sessions.length} active browser session{sessions.length === 1 ? "" : "s"}</p>
          </div>
        </div>
        <div className="settings-table-wrap">
        <table className="settings-table">
          <thead>
            <tr>
              <th>User</th>
              <th>Started</th>
              <th>Expires</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {sessions.map((session) => (
              <tr key={session.id}>
                <td>{session.user_name || session.user_email || "Unknown"}{session.current ? " · this browser" : ""}</td>
                <td>{when(session.created_at)}</td>
                <td>{when(session.expires_at)}</td>
                <td>
                  <button type="button" className="ghost compact" disabled={busy} onClick={() => revoke(session)}>End</button>
                </td>
              </tr>
            ))}
            {!sessions.length && <tr><td colSpan={4}>No open sessions.</td></tr>}
          </tbody>
        </table>
        </div>
      </div>
    </section>
  );
}

function LogsSection({ onError }) {
  const [view, setView] = useState("audit");
  const [events, setEvents] = useState([]);
  const [usage, setUsage] = useState([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("all");
  const [visibleCount, setVisibleCount] = useState(60);

  function loadAudit() {
    setLoading(true);
    onError("");
    getAdminAudit(500)
      .then(setEvents)
      .catch((loadError) => {
        onError(loadError.message || "Could not load the log.");
        setEvents([]);
      })
      .finally(() => setLoading(false));
  }

  function loadUsage() {
    setLoading(true);
    onError("");
    getAdminUsage()
      .then(setUsage)
      .catch((loadError) => {
        onError(loadError.message || "Could not load AI usage.");
        setUsage([]);
      })
      .finally(() => setLoading(false));
  }

  useEffect(() => {
    if (view === "usage") loadUsage();
    else loadAudit();
  }, [view]);

  const filteredAudit = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const matched = events.filter((event) => {
      const cat = auditCategory(event.action);
      if (category !== "all" && cat !== category) return false;
      if (!needle) return true;
      const haystack = [
        event.action,
        ACTION_LABELS[event.action],
        auditActionTitle(event),
        auditEventDetail(event),
        auditCategoryLabel(cat),
        event.actor_name,
        event.actor_email,
        event.target_type,
        event.target_id,
        event.ip,
      ].join(" ").toLowerCase();
      return haystack.includes(needle);
    });
    const collapsed = [];
    for (const event of matched) {
      const prev = collapsed[collapsed.length - 1];
      const sameInputBurst = event.action === "android_device.input"
        && prev?.action === "android_device.input"
        && prev._sourceTarget === event.target_id
        && prev.actor_name === event.actor_name
        && Math.abs(new Date(event.created_at).getTime() - new Date(prev.created_at).getTime()) < 120000;
      if (sameInputBurst) {
        prev._count = (prev._count || 1) + 1;
        prev._lastAt = event.created_at;
        continue;
      }
      collapsed.push({ ...event, _count: 1, _sourceTarget: event.target_id });
    }
    return collapsed;
  }, [events, query, category]);

  const filteredUsage = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return usage;
    return usage.filter((item) => [
      item.filename,
      item.project,
      item.provider,
      item.model,
      item.review_mode,
      item.actor_name,
      item.status,
    ].join(" ").toLowerCase().includes(needle));
  }, [usage, query]);

  const usageTotals = useMemo(() => filteredUsage.reduce((acc, item) => {
    acc.reviews += 1;
    acc.calls += Number(item.calls) || 0;
    acc.tokens += Number(item.total_tokens) || 0;
    acc.cost += Number(item.cost_usd) || 0;
    if (item.calls > 0) acc.ai_reviews += 1;
    return acc;
  }, { reviews: 0, ai_reviews: 0, calls: 0, tokens: 0, cost: 0 }), [filteredUsage]);

  function exportAuditCsv() {
    const header = ["Time", "Category", "Event", "Action", "Actor", "Email", "Target type", "Target", "IP", "Detail"];
    const cell = (value) => `"${String(value ?? "").replace(/"/g, '""')}"`;
    const rows = filteredAudit.map((event) => [
      formatLogTime(event.created_at),
      auditCategoryLabel(auditCategory(event.action)),
      `${auditActionTitle(event)}${event._count > 1 ? ` (${event._count} events)` : ""}`,
      event.action,
      event.actor_name || "System",
      event.actor_email || "",
      event.target_type || "",
      event.target_id || "",
      event.ip || "",
      auditEventDetail(event),
    ].map(cell).join(","));
    const blob = new Blob([[header.map(cell).join(","), ...rows].join("\n")], { type: "text/csv;charset=utf-8" });
    const href = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = href;
    link.download = `helioscan-audit-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(href);
  }

  useEffect(() => {
    setVisibleCount(60);
  }, [query, category, view]);

  const visibleAudit = filteredAudit.slice(0, visibleCount);
  const visibleCategories = AUDIT_CATEGORIES;
  return (
    <section className="settings-section settings-logs-section">
      <div className="settings-section-head">
        <div>
          <h3>Workspace logs</h3>
          <p>Audit trail and AI usage across reviews, devices, Vault access, accounts, and administration.</p>
        </div>
      </div>

      <div className="settings-log-views">
        <button type="button" className={view === "audit" ? "active" : ""} onClick={() => { setView("audit"); setQuery(""); setCategory("all"); }}>Audit</button>
        <button type="button" className={view === "usage" ? "active" : ""} onClick={() => { setView("usage"); setQuery(""); }}>AI usage</button>
      </div>

      {view === "usage" && (
        <div className="settings-usage-summary">
          <div><span>Reviews</span><strong>{formatTokens(usageTotals.reviews)}</strong></div>
          <div><span>AI reviews</span><strong>{formatTokens(usageTotals.ai_reviews)}</strong></div>
          <div><span>Model calls</span><strong>{formatTokens(usageTotals.calls)}</strong></div>
          <div><span>Tokens</span><strong>{formatTokens(usageTotals.tokens)}</strong></div>
          <div><span>Est. cost</span><strong>{formatUsd(usageTotals.cost)}</strong></div>
        </div>
      )}

      <div className="settings-log-toolbar">
        <input
          type="search"
          className="settings-toolbar-search"
          aria-label={view === "usage" ? "Search AI usage" : "Search logs"}
          placeholder={view === "usage" ? "Search review, model, provider, actor…" : "Search event, actor, target, IP, detail…"}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <button
          type="button"
          className="secondary compact"
          disabled={loading}
          onClick={() => (view === "usage" ? loadUsage() : loadAudit())}
        >
          {loading ? "Refreshing…" : "Refresh"}
        </button>
        {view === "audit" && (
          <button type="button" className="secondary compact settings-log-export" disabled={!filteredAudit.length} onClick={exportAuditCsv}>
            Export CSV
          </button>
        )}
      </div>

      {view === "audit" && (
        <div className="settings-filter-pills" role="group" aria-label="Filter audit categories">
          {visibleCategories.map((item) => (
            <button
              key={item.id}
              type="button"
              className={category === item.id ? "active" : ""}
              onClick={() => setCategory(item.id)}
            >
              {item.label}
            </button>
          ))}
        </div>
      )}

      {loading && !(view === "usage" ? usage.length : events.length) && <p className="note">Loading logs…</p>}

      {view === "audit" && (
        <div className="settings-log-list">
          {visibleAudit.map((event) => {
            const cat = auditCategory(event.action);
            const detail = auditEventDetail(event);
            return (
              <div key={event.id} className="settings-log-row">
                <div className="settings-log-when">
                  <span>{formatLogTime(event.created_at)}</span>
                  <em>{auditCategoryLabel(cat)}</em>
                </div>
                <div className="settings-log-body">
                  <div className="settings-log-title">
                    <strong>
                      {auditActionTitle(event)}
                      {event._count > 1 ? ` · ${event._count} events` : ""}
                    </strong>
                    <code>{event.action}</code>
                  </div>
                  {detail && <div className="settings-log-detail">{detail}</div>}
                  <div className="settings-log-actor">
                    {event.actor_name || event.actor_email
                      ? [event.actor_name, event.actor_email].filter(Boolean).join(" · ")
                      : "System"}
                    {event.ip ? ` · ${event.ip}` : ""}
                  </div>
                </div>
              </div>
            );
          })}
          {!loading && !filteredAudit.length && (
            <p className="note">{query.trim() || category !== "all" ? "No audit events match these filters." : "No audit events recorded yet."}</p>
          )}
          {filteredAudit.length > 0 && (
            <div className="settings-log-footer">
              <span>Showing {visibleAudit.length} of {filteredAudit.length} events</span>
              {visibleAudit.length < filteredAudit.length && (
                <button type="button" className="secondary compact" onClick={() => setVisibleCount((count) => count + 60)}>
                  Show 60 more
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {view === "usage" && (
        <div className="settings-log-list">
          {filteredUsage.map((item) => (
            <div key={item.id} className="settings-log-row">
              <div className="settings-log-when">
                <span>{formatLogTime(item.created_at)}</span>
                <em>{formatUsd(item.cost_usd)}{item.cost_estimated ? " est." : ""}</em>
              </div>
              <div className="settings-log-body">
                <div className="settings-log-title">
                  <strong>{item.filename || item.project || `Review ${shortId(item.id)}`}</strong>
                  <code>{item.review_mode || item.status || "review"}</code>
                </div>
                <div className="settings-log-detail">
                  {[item.provider, item.model].filter(Boolean).join(" · ") || "No AI model recorded"}
                </div>
                <div className="settings-log-actor">
                  {formatTokens(item.calls)} call{item.calls === 1 ? "" : "s"} · {formatTokens(item.prompt_tokens)} in / {formatTokens(item.completion_tokens)} out · {formatTokens(item.total_tokens)} tokens
                  {item.actor_name ? ` · ${item.actor_name}` : ""}
                  {item.unpriced_calls ? ` · ${item.unpriced_calls} unpriced` : ""}
                </div>
              </div>
            </div>
          ))}
          {!loading && !filteredUsage.length && (
            <p className="note">{query.trim() ? "No AI usage records match this search." : "No AI usage recorded yet."}</p>
          )}
        </div>
      )}
    </section>
  );
}

function initialProviderDrafts(settings) {
  const drafts = {};
  for (const provider of PROVIDERS) {
    const slot = settings?.provider_config?.[provider.id] || {};
    drafts[provider.id] = {
      model: slot.model || "",
      baseUrl: slot.base_url || "",
    };
  }
  return drafts;
}

function loadStoredAiCheck() {
  try {
    const raw = localStorage.getItem(AI_BENCHMARK_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

function storeAiCheck(result) {
  try {
    if (result) localStorage.setItem(AI_BENCHMARK_KEY, JSON.stringify(result));
  } catch { /* storage optional */ }
}

function AiSection({ settings, busy, onSave, onSaved, onNotice, onError }) {
  const initialProvider = settings.llm_provider === "none"
    ? "none"
    : PROVIDERS.some((item) => item.id === settings.llm_provider)
      ? settings.llm_provider
      : "opencode";
  const [providerId, setProviderId] = useState(initialProvider);
  const [drafts, setDrafts] = useState(() => initialProviderDrafts(settings));
  const [apiKeys, setApiKeys] = useState({});
  const [keyEditor, setKeyEditor] = useState(false);
  const [callModel, setCallModel] = useState(callsModel(settings) && initialProvider !== "none");
  const [steps, setSteps] = useState(settings.effective_agent_max_steps ?? 0);
  const [loop, setLoop] = useState(settings.effective_ollama_agent_loop === true);
  const [timeout, setTimeoutSeconds] = useState(settings.effective_ollama_timeout_seconds ?? 600);
  const [testing, setTesting] = useState(false);
  const [checking, setChecking] = useState(false);
  const [testStatus, setTestStatus] = useState(null);
  const [benchResult, setBenchResult] = useState(() => loadStoredAiCheck());

  const provider = PROVIDERS.find((item) => item.id === providerId) || null;
  const draft = provider ? (drafts[provider.id] || { model: "", baseUrl: "" }) : { model: "", baseUrl: "" };
  const models = provider ? modelsForProvider(settings, provider.id) : [];
  const keyInfo = provider ? settings.llm_keys?.[provider.id] : null;
  const keyConfigured = !provider?.key || Boolean(keyInfo?.stored || keyInfo?.environment);
  const keyLabel = !provider?.key
    ? "No API key required for Ollama."
    : keyInfo?.stored
      ? "API key is saved for this provider."
      : keyInfo?.environment
        ? "API key is configured from the server environment."
        : "No API key configured yet.";
  const locked = busy || testing;
  const currentApiKey = provider ? (apiKeys[provider.id] || "") : "";

  function updateDraft(patch) {
    if (!provider) return;
    setDrafts((current) => ({
      ...current,
      [provider.id]: { ...(current[provider.id] || { model: "", baseUrl: "" }), ...patch },
    }));
  }

  function changeProvider(next) {
    setProviderId(next);
    setKeyEditor(false);
    setTestStatus(null);
    if (next === "none") setCallModel(false);
    else setCallModel(true);
    onError("");
  }

  async function loadModels() {
    if (!provider || locked) return;
    setTesting(true);
    setTestStatus(null);
    onError("");
    try {
      if (provider.id === "opencode") {
        await refreshModelCatalog();
        const before = settings.models_fetched_at || "";
        let next = settings;
        for (let attempt = 0; attempt < 12; attempt += 1) {
          await new Promise((resolve) => setTimeout(resolve, 1500));
          next = await getSettings();
          if (next.models_fetched_at && next.models_fetched_at !== before) break;
        }
        onSaved(next);
        setTestStatus({
          kind: "ok",
          text: next.models_fetched_at !== before
            ? `OpenCode models updated (${modelsForProvider(next, "opencode").length} available).`
            : "Refresh requested. The worker has not updated the catalog yet.",
        });
        onNotice(next.models_fetched_at !== before ? "OpenCode models updated." : "Refresh requested. The worker has not updated the list yet.");
      } else {
        const result = await testLlmConnection({
          provider: provider.id,
          model: draft.model,
          base_url: draft.baseUrl,
          api_key: currentApiKey,
        });
        if (!result.ok) throw new Error(result.error || "Could not load models.");
        const next = await getSettings();
        onSaved(next);
        const count = Array.isArray(result.models) ? result.models.length : 0;
        setTestStatus({ kind: "ok", text: result.message || `${count} model${count === 1 ? "" : "s"} available.` });
        onNotice(result.message || `${provider.label} models loaded.`);
      }
    } catch (loadError) {
      const message = loadError.message || "Could not load models.";
      setTestStatus({ kind: "error", text: message });
      onError(message);
    } finally {
      setTesting(false);
    }
  }

  async function saveModels(event) {
    event?.preventDefault?.();
    if (!provider || busy || testing) {
      if (providerId === "none" && !busy) {
        const next = await onSave({
          llm_provider: "none",
          default_review_mode: "deterministic",
          agent_max_steps: Number(steps) || 0,
        }, "AI settings saved. New reviews will run checks only.");
        if (next) setTestStatus({ kind: "ok", text: "Saved. New reviews run checks only." });
      }
      return;
    }
    const patch = {
      llm_provider: provider.id,
      default_review_mode: callModel ? "opencode" : "deterministic",
      agent_max_steps: Number(steps) || 0,
      provider_config: {
        [provider.id]: provider.url
          ? { model: draft.model.trim(), base_url: draft.baseUrl.trim() }
          : { model: draft.model.trim() },
      },
    };
    if (provider.key && currentApiKey.trim()) {
      patch.llm_api_key_provider = provider.id;
      patch.llm_api_key = currentApiKey.trim();
    }
    if (provider.id === "ollama") {
      patch.ollama_agent_loop = loop;
      patch.ollama_timeout_seconds = Number(timeout) || 600;
    }
    const next = await onSave(patch, `${provider.label} settings saved.`);
    if (next) {
      if (provider.key) {
        setApiKeys((current) => ({ ...current, [provider.id]: "" }));
        setKeyEditor(false);
      }
      setTestStatus({ kind: "ok", text: `${provider.label} saved as the default provider for new reviews.` });
    }
  }

  async function clearKey() {
    if (!provider || !provider.key || testing) return;
    setTesting(true);
    onError("");
    try {
      const next = await updateSettings({ llm_api_key_provider: provider.id, clear_llm_api_key: true });
      onSaved(next);
      setApiKeys((current) => ({ ...current, [provider.id]: "" }));
      setKeyEditor(false);
      setTestStatus({ kind: "ok", text: `${provider.label} API key cleared.` });
      onNotice(`${provider.label} key cleared.`);
    } catch (clearError) {
      onError(clearError.message || "Could not clear the key.");
    } finally {
      setTesting(false);
    }
  }

  async function runBenchmark() {
    if (!provider || checking || testing) return;
    setChecking(true);
    setTestStatus(null);
    onError("");
    const started = performance.now();
    try {
      const result = await testLlmConnection({
        provider: provider.id,
        model: draft.model,
        base_url: draft.baseUrl,
        api_key: currentApiKey,
      });
      const elapsed = Math.round(performance.now() - started);
      const entry = {
        ran_at: new Date().toISOString(),
        provider: provider.id,
        provider_label: provider.label,
        model: draft.model || "provider default",
        ok: Boolean(result.ok),
        error: result.error || "",
        message: result.message || "",
        model_found: Boolean(result.model_found),
        model_count: Array.isArray(result.models) ? result.models.length : 0,
        elapsed_ms: elapsed,
      };
      setBenchResult(entry);
      storeAiCheck(entry);
      if (result.ok) {
        const next = await getSettings();
        onSaved(next);
      }
    } catch (checkError) {
      const entry = {
        ran_at: new Date().toISOString(),
        provider: provider.id,
        provider_label: provider.label,
        model: draft.model || "provider default",
        ok: false,
        error: checkError.message || "Check failed.",
        message: "",
        model_found: false,
        model_count: 0,
        elapsed_ms: Math.round(performance.now() - started),
      };
      setBenchResult(entry);
      storeAiCheck(entry);
    } finally {
      setChecking(false);
    }
  }

  const currentSlot = settings.provider_config?.[initialProvider] || {};
  const savedModel = initialProvider === "opencode"
    ? (currentSlot.model || settings.effective_model || "")
    : (currentSlot.model || settings.llm_model || "");
  const savedProviderLabel = initialProvider === "none"
    ? "Checks only"
    : (PROVIDERS.find((item) => item.id === initialProvider)?.label || initialProvider);

  return (
    <section className="settings-section settings-ai-section">
      <div className="settings-section-head">
        <div>
          <h3>AI models</h3>
          <p>
            Choose the provider and model used for new reviews. Provider credentials stay with the server;
            enter a key below only to store or replace one for this workspace.
          </p>
        </div>
      </div>

      <div className="settings-ai-current">
        <span>Current default</span>
        <strong>{savedProviderLabel}{initialProvider !== "none" && savedModel ? ` · ${savedModel}` : ""}</strong>
      </div>

      <form className="settings-ai-form" onSubmit={saveModels}>
        <label className="settings-field" htmlFor="settings-ai-provider">
          <span>Provider</span>
          <select
            id="settings-ai-provider"
            value={providerId}
            disabled={busy || testing}
            onChange={(event) => changeProvider(event.target.value)}
          >
            {PROVIDERS.map((item) => (
              <option key={item.id} value={item.id}>{item.label}</option>
            ))}
            <option value="none">Checks only (no AI provider)</option>
          </select>
        </label>

        {providerId === "none" ? (
          <div className="settings-ai-note">
            AI calls are disabled. New reviews run deterministic checks only; Vault and review data remain available.
          </div>
        ) : (
          <>
            <div className={`settings-ai-key-state${keyConfigured ? "" : " warn"}`}>
              <span className="settings-ai-state-dot" aria-hidden="true" />
              <span>{keyLabel}</span>
              {provider.key && (keyInfo?.stored || keyInfo?.environment) && (
                <span className="settings-ai-key-actions">
                  {!keyEditor && <button type="button" className="ghost compact" disabled={locked} onClick={() => setKeyEditor(true)}>Replace key</button>}
                  {keyInfo?.stored && <button type="button" className="ghost compact danger" disabled={locked} onClick={clearKey}>Clear saved key</button>}
                </span>
              )}
            </div>

            {provider.key && (!keyConfigured || keyEditor) && (
              <label className="settings-field" htmlFor="settings-ai-key">
                <span>API key</span>
                <span className="settings-inline">
                  <input
                    id="settings-ai-key"
                    type="password"
                    autoComplete="off"
                    value={currentApiKey}
                    disabled={locked}
                    placeholder={keyInfo?.stored ? "Paste a replacement key" : "Paste provider API key"}
                    onChange={(event) => setApiKeys((current) => ({ ...current, [provider.id]: event.target.value }))}
                  />
                  {keyEditor && <button type="button" className="ghost compact" disabled={locked} onClick={() => { setKeyEditor(false); setApiKeys((current) => ({ ...current, [provider.id]: "" })); }}>Cancel</button>}
                </span>
              </label>
            )}

            {provider.url && (
              <label className="settings-field" htmlFor="settings-ai-base-url">
                <span>Base URL</span>
                <input
                  id="settings-ai-base-url"
                  value={draft.baseUrl}
                  disabled={locked}
                  placeholder={provider.urlPlaceholder}
                  onChange={(event) => updateDraft({ baseUrl: event.target.value })}
                />
              </label>
            )}

            <label className="settings-field" htmlFor="settings-ai-model">
              <span>Model</span>
              <span className="settings-inline">
                {models.length > 0 ? (
                  <select
                    id="settings-ai-model"
                    value={draft.model || ""}
                    disabled={locked}
                    onChange={(event) => updateDraft({ model: event.target.value })}
                  >
                    {!draft.model && <option value="">Select a model…</option>}
                    {draft.model && !models.some((item) => item.id === draft.model) && (
                      <option value={draft.model}>{draft.model} (not in catalog)</option>
                    )}
                    {models.map((item) => (
                      <option key={item.id} value={item.id}>{item.id}</option>
                    ))}
                  </select>
                ) : (
                  <input
                    id="settings-ai-model"
                    value={draft.model || ""}
                    disabled={locked}
                    placeholder={provider.modelPlaceholder}
                    onChange={(event) => updateDraft({ model: event.target.value })}
                  />
                )}
                <button type="button" className="secondary compact" disabled={locked} onClick={loadModels}>
                  {testing ? "Loading…" : "Load models"}
                </button>
              </span>
            </label>
            <div className="settings-ai-model-hint">
              {models.length
                ? `${models.length} model${models.length === 1 ? "" : "s"} available from the saved catalog.`
                : "No saved model catalog yet — load models to fetch available model IDs."}
            </div>

            {provider.id === "ollama" && (
              <div className="settings-ai-ollama-grid">
                <label className="settings-field" htmlFor="settings-ai-timeout">
                  <span>Timeout (seconds)</span>
                  <input
                    id="settings-ai-timeout"
                    type="number"
                    min="30"
                    max="3600"
                    value={timeout}
                    disabled={locked}
                    onChange={(event) => setTimeoutSeconds(event.target.value)}
                  />
                </label>
                <label className="provider-switch-row">
                  <span className="provider-switch-copy">
                    <strong>Tool loop</strong>
                    <small>Let the model call review tools iteratively.</small>
                  </span>
                  <input
                    type="checkbox"
                    className="provider-switch-input"
                    checked={loop}
                    disabled={locked}
                    onChange={(event) => setLoop(event.target.checked)}
                  />
                  <span className="provider-switch" aria-hidden="true" />
                </label>
              </div>
            )}

            <div className="settings-ai-defaults">
              <div className="settings-role-legend">Review defaults</div>
              <div className="settings-form-grid">
                <label className="settings-field" htmlFor="settings-ai-calls">
                  <span>Model calls</span>
                  <select
                    id="settings-ai-calls"
                    value={callModel ? "on" : "off"}
                    disabled={locked}
                    onChange={(event) => setCallModel(event.target.value === "on")}
                  >
                    <option value="on">Call {provider.label}</option>
                    <option value="off">Checks only</option>
                  </select>
                </label>
                <label className="settings-field" htmlFor="settings-ai-steps">
                  <span>Tool-call cap</span>
                  <input
                    id="settings-ai-steps"
                    type="number"
                    min="0"
                    max="100"
                    value={steps}
                    disabled={locked || !callModel}
                    onChange={(event) => setSteps(event.target.value)}
                  />
                </label>
              </div>
            </div>
          </>
        )}

        <div className="settings-ai-actions">
          <button type="submit" className="primary" disabled={busy || testing}>
            {busy ? "Saving…" : "Save models"}
          </button>
          {testStatus && (
            <span className={`settings-ai-status${testStatus.kind === "error" ? " error" : ""}`}>{testStatus.text}</span>
          )}
        </div>
      </form>

      <div className="settings-ai-check">
        <div className="settings-ai-check-head">
          <div>
            <h3>Benchmark</h3>
            <p>Checks the selected provider, credentials, base URL, and model catalog. It does not run a review.</p>
          </div>
          <button
            type="button"
            className="primary"
            disabled={checking || testing || busy || providerId === "none" || !provider}
            onClick={runBenchmark}
          >
            {checking ? "Checking…" : "Run benchmark"}
          </button>
        </div>
        {benchResult && (
          <div className="settings-benchmark-card">
            <div className="settings-benchmark-time">
              Ran {benchResult.ran_at ? new Date(benchResult.ran_at).toLocaleString() : "just now"}
            </div>
            <div className="settings-benchmark-title">
              {benchResult.provider_label || benchResult.provider || "Provider"} · {benchResult.model || "provider default"}
            </div>
            <div className="settings-benchmark-lines">
              <div>
                Status: <strong className={benchResult.ok ? "ok" : "fail"}>{benchResult.ok ? "pass" : "fail"}</strong>
                {benchResult.error ? ` · ${benchResult.error}` : benchResult.message ? ` · ${benchResult.message}` : ""}
              </div>
              <div>
                Model catalog: <strong>{benchResult.ok ? `${formatTokens(benchResult.model_count)} model${benchResult.model_count === 1 ? "" : "s"}` : "—"}</strong>
                {benchResult.ok ? (benchResult.model_found ? " · selected model found" : " · selected model not in list") : ""}
              </div>
              <div>
                Latency: <strong>{formatTokens(benchResult.elapsed_ms)} ms</strong>
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

function BrandingSection({ admin, busy, branding, defaultBranding, settings, onSave, onPreview, onPreviewEnd }) {
  const [form, setForm] = useState({
    brand_name: settings.brand_name || "",
    tagline: settings.tagline ?? "",
    logo_url: settings.logo_url || "",
    primary_color: settings.primary_color || "#0b6bcb",
    accent_color: settings.accent_color || "#1f8a4c",
  });
  const disabled = !admin || busy;

  useEffect(() => {
    setForm({
      brand_name: settings.brand_name || "",
      tagline: settings.tagline ?? "",
      logo_url: settings.logo_url || "",
      primary_color: settings.primary_color || "#0b6bcb",
      accent_color: settings.accent_color || "#1f8a4c",
    });
  }, [settings.brand_name, settings.tagline, settings.logo_url, settings.primary_color, settings.accent_color]);

  useEffect(() => {
    onPreview?.({
      brand_name: form.brand_name,
      tagline: form.tagline,
      logo_url: form.logo_url,
      primary_color: form.primary_color,
      accent_color: form.accent_color,
    });
  }, [form.brand_name, form.tagline, form.logo_url, form.primary_color, form.accent_color, onPreview]);

  useEffect(() => () => {
    onPreviewEnd?.();
  }, [onPreviewEnd]);

  function handleLogoFile(event) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || !/^image\/(png|jpeg|webp|gif)$/.test(file.type) || file.size > 250 * 1024) return;
    const reader = new FileReader();
    reader.onload = () => setForm((current) => ({ ...current, logo_url: String(reader.result || "") }));
    reader.readAsDataURL(file);
  }

  const preview = { ...branding, ...form };
  const logoPreview = form.logo_url || preview.logo_url;

  return (
    <section className="settings-section">
      <div className="settings-brand-layout">
        <div className="settings-card">
          <div className="settings-card-head">
            <div>
              <h3>Brand identity</h3>
              <p>Name, tagline, logo, and accent colors for this workspace.</p>
            </div>
          </div>
          <div className="settings-fields settings-brand-fields">
            <label htmlFor="settings-brand">Brand name</label>
            <input id="settings-brand" maxLength={60} value={form.brand_name} disabled={disabled} onChange={(event) => setForm({ ...form, brand_name: event.target.value })} />
            <label htmlFor="settings-tag">Tagline</label>
            <input id="settings-tag" maxLength={120} value={form.tagline} disabled={disabled} onChange={(event) => setForm({ ...form, tagline: event.target.value })} />
            <label htmlFor="settings-logo">Logo</label>
            <span className="settings-inline">
              <input
                id="settings-logo"
                value={form.logo_url.startsWith("data:") ? "" : form.logo_url}
                placeholder={form.logo_url.startsWith("data:") ? "Uploaded image" : "https://… or /logo.png"}
                disabled={disabled}
                onChange={(event) => setForm({ ...form, logo_url: event.target.value })}
              />
              <label className={`secondary settings-upload${disabled ? " disabled" : ""}`}>
                Upload
                <input type="file" accept="image/png,image/jpeg,image/webp,image/gif" disabled={disabled} onChange={handleLogoFile} />
              </label>
            </span>
            <label htmlFor="settings-primary">Colors</label>
            <span className="settings-inline settings-color-row">
              <input id="settings-primary" type="color" value={form.primary_color} disabled={disabled} onChange={(event) => setForm({ ...form, primary_color: event.target.value })} />
              <input aria-label="Accent color" type="color" value={form.accent_color} disabled={disabled} onChange={(event) => setForm({ ...form, accent_color: event.target.value })} />
              <code>{form.primary_color}</code>
              <code>{form.accent_color}</code>
            </span>
          </div>
          <div className="settings-card-actions">
            <button type="button" className="secondary" disabled={disabled} onClick={() => setForm((current) => ({ ...current, ...defaultBranding }))}>Reset</button>
            <button type="button" className="primary" disabled={disabled} onClick={() => onSave({
              brand_name: form.brand_name,
              tagline: form.tagline,
              logo_url: form.logo_url,
              primary_color: form.primary_color,
              accent_color: form.accent_color,
            }, "Branding saved.")}>Save branding</button>
          </div>
        </div>
        <div className="settings-card settings-preview-card">
          <div className="settings-card-head">
            <div>
              <h3>Live preview</h3>
              <p>Updates the real application header and colors as you edit. Save branding to keep the change.</p>
            </div>
          </div>
          <div className="settings-preview-stage" style={{ "--blue": form.primary_color, "--green": form.accent_color }}>
            <div className="settings-brand-preview">
              <span className={`brand-mark${logoPreview ? " has-logo" : ""}`} aria-hidden="true">
                {logoPreview ? <img src={logoPreview} alt="" /> : String(form.brand_name || "HS").slice(0, 2).toUpperCase()}
              </span>
              <div>
                <strong>{form.brand_name || "Brand name"}</strong>
                <span>{form.tagline || "Tagline appears below the brand name"}</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

function ResourcesSection({ admin, busy, settings, onSave }) {
  const fields = Array.isArray(settings.resource_fields) ? settings.resource_fields : [];
  const groups = Array.isArray(settings.resource_groups) ? settings.resource_groups : [];
  const presets = Array.isArray(settings.resource_presets) ? settings.resource_presets : [];
  const [presetId, setPresetId] = useState(() => settings.resource_preset || "");
  const [values, setValues] = useState(() => resourceInitialValues(settings));
  const [errors, setErrors] = useState({});
  const disabled = !admin || busy;
  const selectedPreset = presets.find((preset) => preset.id === presetId) || null;

  useEffect(() => {
    setPresetId(settings.resource_preset || "");
    setValues(resourceInitialValues(settings));
    setErrors({});
  }, [settings.updated_at, settings.resource_preset, settings.resource_overrides]);

  function selectPreset(nextId) {
    setPresetId(nextId);
    setErrors({});
    if (!nextId) {
      setValues(resourceInitialValues({ ...settings, resources: {} }));
    } else {
      setValues((current) => applyResourcePreset(settings, nextId, current));
    }
  }

  function changeField(field, raw) {
    setValues((current) => ({ ...current, [field.key]: raw }));
    setErrors((current) => {
      if (!current[field.key]) return current;
      const next = { ...current };
      delete next[field.key];
      return next;
    });
    if (presetId && presetId !== "custom") setPresetId("custom");
    else if (!presetId) setPresetId("custom");
  }

  async function saveResources() {
    const validation = validateResourceForm(fields, values);
    setErrors(validation);
    if (Object.keys(validation).length) return;
    const payload = resourceSavePayload(fields, values, presetId);
    await onSave(payload, payload.resource_preset ? `Resource settings saved (${payload.resource_preset}). New runs use these limits.` : "Resource settings reset to environment defaults.");
  }

  async function resetDefaults() {
    setErrors({});
    await onSave({ resources: null, resource_preset: null }, "Resource settings reset to environment defaults.");
  }

  const host = settings.resource_host || null;
  return (
    <div className="settings-tab-stack">
      <section className="settings-section">
        <div className="settings-card">
          <div className="settings-card-head">
            <div>
              <h3>System resources</h3>
              <p>Choose a preset or set container, worker, Android runner, and Playground limits. Changes apply to new runs; active jobs keep their current limits.</p>
            </div>
          </div>
          <div className="settings-form-grid">
            <label className="settings-field" htmlFor="resource-preset">
              <span>Preset</span>
              <select id="resource-preset" value={presetId} disabled={disabled} onChange={(event) => selectPreset(event.target.value)}>
                <option value="">Environment defaults</option>
                {presets.map((preset) => <option key={preset.id} value={preset.id}>{preset.label}</option>)}
                <option value="custom">Custom</option>
              </select>
            </label>
            <div className="settings-field">
              <span>Profile</span>
              <p className="settings-hint">
                {selectedPreset?.description || (presetId === "custom" ? "Custom overrides. Saving applies only the values shown below." : "Using .env defaults from the deployment configuration.")}
              </p>
            </div>
          </div>
          <div className="settings-card-actions">
            <button type="button" className="secondary" disabled={disabled} onClick={resetDefaults}>Reset to .env defaults</button>
            <button type="button" className="primary" disabled={disabled} onClick={saveResources}>{busy ? "Saving…" : "Save resources"}</button>
          </div>
        </div>
      </section>

      {groups.map((group) => (
        <section className="settings-section" key={group.id}>
          <div className="settings-card">
            <div className="settings-card-head">
              <div>
                <h3>{group.label}</h3>
                <p>{group.description}</p>
              </div>
            </div>
            <div className="settings-form-grid resource-grid">
              {fields.filter((field) => field.group === group.id).map((field) => {
                const source = resourceFieldSource(field, values, settings);
                return (
                  <label className="settings-field resource-field" key={field.key} htmlFor={`resource-${field.key}`}>
                    <span>
                      {field.label}
                      <em className={`settings-pill${source === "override" ? " warn" : ""}`}>{source === "override" ? "Override" : ".env default"}</em>
                    </span>
                    <div className="resource-input-row">
                      <input
                        id={`resource-${field.key}`}
                        type={field.type === "number" ? "number" : "text"}
                        value={values[field.key] ?? ""}
                        min={field.min}
                        max={field.max}
                        step={field.step}
                        disabled={disabled}
                        onChange={(event) => changeField(field, event.target.value)}
                      />
                      {field.unit ? <small>{field.unit}</small> : null}
                    </div>
                    <small className="settings-hint">
                      {field.hint} Default: {field.env_default}{field.unit ? ` ${field.unit}` : ""}{field.type === "number" ? ` · range ${field.min}–${field.max}` : ""}.
                    </small>
                    {errors[field.key] ? <small className="settings-error">{errors[field.key]}</small> : null}
                  </label>
                );
              })}
            </div>
          </div>
        </section>
      ))}

      <section className="settings-section">
        <div className="settings-card">
          <div className="settings-card-head">
            <div>
              <h3>Host &amp; platform limits</h3>
              <p>Container-level limits for HelioScan services remain managed by Docker Compose. Per-job limits above are applied when new containers or runners are created.</p>
            </div>
          </div>
          <dl className="settings-facts">
            <div><dt>Host capacity</dt><dd>{host ? `${host.cpus || "unknown"} CPUs · ${host.memory_mb ? `${Math.round(host.memory_mb / 1024)} GB RAM` : "memory unknown"}` : "Unavailable from Docker daemon"}</dd></div>
            <div><dt>Worker limits</dt><dd>{settings.resources?.review_concurrency ?? "—"} AI · {settings.resources?.review_light_concurrency ?? "—"} light</dd></div>
            <div><dt>Android runners</dt><dd>{settings.resources?.android_runner_pool_size ?? "—"} pool · {settings.resources?.android_warm_pool_size ?? "—"} warm</dd></div>
            <div><dt>Playground quota</dt><dd>{settings.resources?.playground_max_devices ?? "—"} devices · {settings.resources?.playground_per_user_quota ?? 0} per user</dd></div>
          </dl>
        </div>
      </section>
    </div>
  );
}

function WorkspaceSection({ admin, busy, settings, onSave }) {
  const [quota, setQuota] = useState(String(settings.playground_max_devices ?? 6));
  const disabled = !admin || busy;

  useEffect(() => {
    setQuota(String(settings.playground_max_devices ?? 6));
  }, [settings.playground_max_devices]);

  return (
    <section className="settings-section">
      <div className="settings-card settings-narrow-card">
        <div className="settings-card-head">
          <div>
            <h3>Device quota</h3>
            <p>Maximum number of playground devices that can remain active.</p>
          </div>
        </div>
        <div className="settings-fields">
          <label htmlFor="settings-quota">Playground devices</label>
          <input id="settings-quota" type="number" min="1" max="20" value={quota} disabled={disabled} onChange={(event) => setQuota(event.target.value)} />
          <span />
          <button type="button" className="primary" disabled={disabled} onClick={() => onSave({ playground_max_devices: Number(quota) || 1 }, "Device quota saved.")}>Save quota</button>
        </div>
      </div>
    </section>
  );
}
