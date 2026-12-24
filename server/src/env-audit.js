import path from "node:path";

const MAX_ENV_BYTES = 128 * 1024;
const MAX_FINDINGS_PER_FILE = 40;

const EXAMPLE_SUFFIX = /\.(example|sample|template|dist)$/i;

const SECRET_NAME = /(?:^|_)(?:SECRET|SECRET_KEY|PASSWORD|PASSWD|PASSPHRASE|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIALS?|JWT_SECRET|SESSION_SECRET|COOKIE_SECRET|ENCRYPTION_KEY|SIGNING_KEY|SALT)(?:_|$)/i;

// Configuration suffixes that describe a token or secret rather than contain
// the secret itself. Avoids flagging values such as TOKEN_TTL=3600.
const CONFIG_SUFFIX = /_(?:TTL|TIMEOUT|LENGTH|ENABLED|DISABLED|SECURE|TYPE|URL|URI|NAME|COUNT|HEADER|PREFIX|EXPIRY|EXPIRES|EXPIRATION|ALGORITHM|ISSUER|AUDIENCE|COOKIE|DRIVER|MODE|PATH|DOMAIN|SAMESITE|MAXAGE|LEEWAY|FILE|ENDPOINT|PROVIDER|SOURCE|ID)$/i;

const WEAK_VALUES = new Set([
  "", "changeme", "change_me", "change-me", "changeit", "default", "secret",
  "password", "passwd", "pass", "admin", "administrator", "root", "toor",
  "test", "testing", "dev", "development", "prod", "production", "example",
  "sample", "placeholder", "none", "null", "nil", "todo", "fixme", "xxx",
  "xxxx", "1234", "12345", "123456", "12345678", "qwerty", "letmein",
  "welcome", "guest", "postgres", "mysql", "mariadb", "redis", "mongo",
  "minioadmin", "s3cr3t", "super secret", "super_secret",
]);

const PLACEHOLDER_VALUE = /^(?:<.*>|(?:your|my|change|replace|enter|insert|add)[-_ ].*)$/i;
const INTERPOLATION = /^\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}$/;

const DATABASE_URL = /^(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis):\/\//i;
const URL_CREDENTIALS = /^[a-z][a-z0-9+.-]*:\/\/([^/@:\s]*):([^/@\s]*)@/i;

const TRUTHY = new Set(["1", "true", "yes", "on", "enabled"]);
const FALSEY = new Set(["0", "false", "no", "off", "disabled"]);

export function isEnvFileName(relativePath) {
  const base = path.basename(String(relativePath || "")).toLowerCase();
  if (base !== ".env" && !base.startsWith(".env.")) return false;
  return !EXAMPLE_SUFFIX.test(base);
}

function unquote(value) {
  const trimmed = String(value || "").trim();
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

function weakValue(value) {
  const normalized = unquote(value).trim();
  const lower = normalized.toLowerCase();
  if (WEAK_VALUES.has(lower)) return true;
  if (PLACEHOLDER_VALUE.test(normalized)) return true;
  if (normalized.length > 0 && normalized.length <= 8 && !/[<>{}$]/.test(normalized)) return true;
  return false;
}

function databaseReason(value) {
  const normalized = unquote(value).trim();
  if (!DATABASE_URL.test(normalized)) return null;
  const match = normalized.match(URL_CREDENTIALS);
  if (!match) return null;
  const password = match[2].toLowerCase();
  if (!password) return "database connection string has no password";
  if (WEAK_VALUES.has(password) || weakValue(password)) {
    return "database connection string uses a default or weak credential";
  }
  return null;
}

function classify(name, value) {
  const upper = name.toUpperCase();
  const raw = unquote(value).trim();
  const lower = raw.toLowerCase();
  const secretName = SECRET_NAME.test(upper) && !CONFIG_SUFFIX.test(upper);

  if (secretName && !raw) {
    return { severity: "high", reason: "secret variable is empty" };
  }

  if (/^(DEBUG|FLASK_DEBUG|DJANGO_DEBUG)$/.test(upper) && TRUTHY.has(lower)) {
    return { severity: "medium", reason: "debug mode is enabled" };
  }

  if (/^(NODE_ENV|FLASK_ENV|DJANGO_ENV|ENVIRONMENT|APP_ENV)$/.test(upper) && ["dev", "development", "test", "testing"].includes(lower)) {
    return { severity: "low", reason: "development mode is configured" };
  }

  if (/(^|_)(CORS|ALLOWED_HOSTS|ORIGIN|TRUSTED_ORIGINS)($|_)/.test(upper) && raw === "*") {
    return { severity: "medium", reason: "wildcard origin or host is allowed" };
  }

  if (/^(AUTH_DISABLED|DISABLE_AUTH|SKIP_AUTH|BYPASS_AUTH)$/.test(upper) && TRUTHY.has(lower)) {
    return { severity: "high", reason: "authentication is disabled" };
  }
  if (/^(REQUIRE_AUTH|AUTH_ENABLED|ENABLE_AUTH)$/.test(upper) && FALSEY.has(lower)) {
    return { severity: "high", reason: "authentication is disabled" };
  }

  if (/^(NODE_TLS_REJECT_UNAUTHORIZED)$/.test(upper) && lower === "0") {
    return { severity: "high", reason: "TLS certificate verification is disabled" };
  }
  if (/(SSL|TLS)_VERIFY$/.test(upper) && FALSEY.has(lower)) {
    return { severity: "medium", reason: "TLS certificate verification is disabled" };
  }

  const interpolation = raw.match(INTERPOLATION);
  if (interpolation) {
    if (interpolation[2] == null) return null;
    const fallback = interpolation[2];
    const dbFallback = databaseReason(fallback);
    if (dbFallback) return { severity: "high", reason: `${dbFallback} (interpolation fallback)` };
    if (secretName && weakValue(fallback)) {
      return { severity: "high", reason: "secret variable falls back to a default, placeholder, or weak value" };
    }
    return null;
  }

  const dbReason = databaseReason(raw);
  if (dbReason) {
    return { severity: "high", reason: dbReason };
  }

  if (secretName && weakValue(raw)) {
    return { severity: "high", reason: "secret variable uses a default, placeholder, or weak value" };
  }

  return null;
}

export function scanEnvText(relativePath, content) {
  if (!isEnvFileName(relativePath)) return [];
  const text = Buffer.isBuffer(content) ? content.toString("utf8") : String(content || "");
  if (text.length > MAX_ENV_BYTES || text.includes("\0")) return [];
  const findings = [];
  const lines = text.split(/\r\n|\r|\n/);
  const seen = new Set();
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const match = trimmed.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!match) continue;
    const variable = match[1];
    const value = match[2].replace(/\s+#.*$/, "");
    const result = classify(variable, value);
    if (!result) continue;
    const key = `${variable}|${result.reason}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push({
      path: String(relativePath).replace(/\\/g, "/"),
      line: index + 1,
      variable,
      severity: result.severity,
      reason: result.reason,
      value_redacted: true,
    });
    if (findings.length >= MAX_FINDINGS_PER_FILE) break;
  }
  return findings;
}
