// Runtime probes often surface framework object dumps, version strings, and
// one-character UI fragments through broad key matching. These are not
// credentials and must not become Vault entries.
const PUNCTUATION_ONLY = /^[\s\\/:{}[\](),.;'"`~!@#$%^&*+=|<>?-]+$/;
const NULLISH = /^(?:null|none|true|false|undefined|n\/?a|0|1)$/i;
const VERSION = /^v?\d+(?:\.\d+){1,4}(?:[-+][0-9A-Za-z.-]+)?$/;
const FRAMEWORK_OBJECT = /(?:\$Stub\$Proxy@|RemoteToken\{|IWindowContainerToken|BpBinder|IWindowSession|android\.(?:os|window|view|app|content)\.)/i;
const BINDER_OBJECT = /^[A-Za-z_$][\w.$]*@[0-9a-f]{4,}$/i;
const TOKEN_WRAPPER = /^(?:WCT|RemoteToken|BinderProxy|Token)\{.*\}$/i;
// Test suites routinely use dictionary words and obvious placeholders as
// credentials. Those are useful findings but low-value Vault entries.
const COMMON_PLACEHOLDER = /^(?:test|testing|testpass|testpassword|password|passwd|pwd|pass|secret|token|admin|root|guest|example|sample|dummy|fake|mock|changeme|change-me|letmein|welcome|qwerty|foo|bar|baz|value|string|default|placeholder|redacted|none|null|true|false)(?:[0-9]{1,4})?$/i;
const SIGV4_SCOPE = /^\d{8}\/[A-Za-z0-9-]+\/[A-Za-z0-9-]+\/aws4_request$/i;
const CLOUDFORMATION_TYPE = /^(?:AWS|Custom)::[A-Za-z0-9]+::[A-Za-z0-9]+$/;
const PROPERTY_SELECTOR = /^:[A-Za-z_][A-Za-z0-9_]*$/;
const CODE_FRAGMENT = /^(?:credential|credentials|authorization|authentication|certificate|password|secret|token|apikey|api_key|isEnabled|enabled|disabled|selectors|attribute|attributes|connection|host-only|invalid token|local-emulator-secret|new-object)$/i;
const CONFIG_NAME = /^[A-Z][A-Za-z0-9]*(?:Configuration|Config|Setting|Settings|Option|Options|Policy|Status|State)$/;
const PLACEHOLDER_PAIR = /^(?:STACK_NAME|UUID|CLIENT_ID|CLIENT_SECRET|TENANT_ID|RESOURCE_ID)\/(?:[A-Z][A-Z0-9_]*|UUID)$/i;
const CODE_CONCATENATION = /^(?:["']|\s*\+|\+\s*)|(?:["']\s*\+|\+\s*["'])\s*$/;
const ALPHABET = /^[A-Z]{26}[a-z]{26}[0-9]{10}$/;
const PLACEHOLDER_VALUE = /^(?:sk-\.\.\.|local[-_]emulator[-_]secret|invalid token|host-only)$/i;
const DOC_PATH = /^com\/[A-Za-z0-9]+\/(?:latest|APIReference|UserGuide)\//i;
const SIGV4_TEMPLATE = /(?:^|\/)(?:accessKeyId|date|region|service)\//;
const CAMEL_IDENTIFIER = /^[a-z]+(?:[A-Z][a-z0-9]*){2,}$/;
const BOOLEAN_ASSIGNMENT = /^[A-Za-z0-9_]+=(?:true|false)$/;
const SLASH_IDENTIFIER = /^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+){2,}$/;
const POLICY_STORE_PREFIX = /^policy-store\//i;
const ERROR_CODE_PATH = /^[A-Z][A-Za-z0-9]+\/\d{3}$/;
const NAMESPACE_PATH = /^(?:com|org|io|net|java|javax|android|jakarta)\//i;
const ENV_ASSIGNMENT = /^[A-Za-z][A-Za-z0-9_]+=[A-Za-z0-9._-]+$/;
const ASSIGNMENT_FRAGMENT = /^[A-Za-z_][A-Za-z0-9_]*=$/;
const PREFIX_FRAGMENT = /^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*-$/;
const FIELD_LIST = /^[A-Za-z0-9_-]+(?::[A-Za-z0-9_-]+){2,}$/;
const PATH_PREFIX = /^[A-Za-z0-9!._-]+\/$/;
const GENERIC_SECRET_NAME = /^(?:[a-z0-9]+[_-])*(?:token|secret|password|passwd|pwd|key|apikey|api[_-]?key|auth|session|cookie|credential|credentials)s?$/i;
const GENERIC_UI_WORD = /^(?:reads?|writes?|imports?|exports?|updates?|deletes?|creates?|gets?|sets?|lists?|searches?|filters?|sorts?|settings?|configuration|config|credentials?|authentication|authorization|permissions?|access|session|login|logout|signin|signup|register|registration|enabled|disabled|valid|invalid|required|optional|default|example|sample|test|testing|staging|production|development|master|main|admin|root|guest|user|username|email|account|profile|webhook|oauth2?|openid|refresh|bearer|basic|header|cookie|content[_-]?type|same-origin|cross-origin|no-cors|include|omit|navigate|strict|lax|unsafe-inline|unsafe-eval)$/i;
// Local-storage dumps often contain JavaScript method names and environment
// labels as values ("_setLng", "_getUser", "IOS", "WEB"). They are code, not
// credentials.
const JS_METHOD_IDENTIFIER = /^_(?:set|get|do|is|has|to|on|handle|render|update|remove|add|delete|create|init|load|save|dispatch|use|enable|disable|make|build|parse|format|validate|check|find|fetch|send|read|write|open|close|start|stop|run|apply|reset|clear|copy|merge|split|join|map|filter|reduce|sort|trim|push|pop|shift|slice|replace|match|exec|call|bind|emit|trigger|watch|listen)[A-Z][A-Za-z0-9_]*$/i;
const STORAGE_ENV_LABEL = /^(?:IOS|WEB|ANDROID|NATIVE|DEFAULT|GLOBAL|LOCAL|PROD|DEV|TEST|STAGING)$/;
// AsyncStorage/SharedPreferences key names are commonly uppercase enums such
// as X_GALAXY_USER_AGENT and TYPE_DELETED. They are keys, not credential values.
const ENUM_IDENTIFIER = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/;
const NON_SECRET_DATABASE = /(?:google_app_measurement|metrica_|appmetrica|firebase_|crashlytics|sentry|admob|playcore|billing|onesignal|com\.google\.android\.gms)/i;
const GENERATED_RESOURCE_CLASS = /(?:^|\/)(?:C\d+)?R(?:\$[^/]*)?\.(?:java|kt)$/i;

export function isTelemetryDatabaseName(value) {
  return NON_SECRET_DATABASE.test(String(value || ""));
}
const CODE_OPERATOR = /(?:\|\||&&|=>|::|<\/|\/>|\b(?:function|const|let|var|return|import|export|class|public|private|static|new|append|String)\b)/;

const LOW_VALUE_SOURCE_DIR = /(^|\/)(?:test|tests|spec|specs|__tests__|fixtures?|mocks?|testdata|test-data|e2e|compatibility-tests|integration[-_]?tests?|unit[-_]?tests?)(\/|$)/i;
const LOW_VALUE_SOURCE_FILE = /(^|\/)[^/]*(?:[._-](?:test|tests|spec|specs)|_test|_spec)\.(?:js|mjs|cjs|jsx|ts|tsx|py|rb|php|java|kt|kts|go|cs|swift|rs|c|cc|cpp|h|hpp)$/i;
const LOW_VALUE_SOURCE_ROOT = /(^|\/)(?:docs?|documentation|examples?|samples?|vendor|third[_-]?party|node_modules|site-packages|dist-packages|bower_components|generated|gen|dist|build|coverage|\.github|\.gitlab|docker|charts|deploy|helm|manifests?|templates?|locale|locales|i18n|translations?|licenses?|licences?|gitignore|public|static|assets?|swagger|openapi|api-docs|seeds?|seeders?)(\/|$)/i;
const LOW_VALUE_ENV_TEMPLATE = /(^|\/)\.env\.(?:example|sample|template|dist|defaults?)$/i;
const LOW_VALUE_SOURCE_FILE_NAME = /(^|\/)(?:LICENSE|LICENCE|COPYING|NOTICE|AUTHORS|CONTRIBUTORS|README|CHANGELOG|SECURITY|CODEOWNERS|\.gitignore|\.dockerignore|\.npmignore|\.editorconfig)(?:\.[^/]*)?$/i;
const TEMPLATE_ASSET = /\.(?:tmpl|tpl|hbs|mustache|ejs|pug|jade|erb|html?|css|scss|sass|less|svg)$/i;
const LOCALE_FILE = /(^|\/)(?:[a-z]{2}(?:[-_][A-Z]{2})?|locale|locales|i18n|translations?)\.(?:json|ya?ml|po|pot|properties|resx|xml)$/i;

export function isLowValueSecretPath(value) {
  const text = String(value || "").replace(/\\/g, "/");
  if (!text) return false;
  return LOW_VALUE_SOURCE_DIR.test(text)
    || LOW_VALUE_SOURCE_FILE.test(text)
    || LOW_VALUE_SOURCE_ROOT.test(text)
    || LOW_VALUE_ENV_TEMPLATE.test(text)
    || LOW_VALUE_SOURCE_FILE_NAME.test(text)
    || TEMPLATE_ASSET.test(text)
    || LOCALE_FILE.test(text);
}

export function isJunkVaultValue(value, { encoding = "utf8" } = {}) {
  if (encoding === "base64") return false;
  const text = String(value ?? "").trim();
  if (!text) return true;
  if (text.length <= 3) return true;
  if (JS_METHOD_IDENTIFIER.test(text)) return true;
  if (/^_[A-Za-z][A-Za-z0-9_]*$/.test(text) && text.length <= 40 && !/[0-9]{2,}/.test(text)) return true;
  if (ENUM_IDENTIFIER.test(text)) return true;
  if (STORAGE_ENV_LABEL.test(text)) return true;
  if (PUNCTUATION_ONLY.test(text)) return true;
  // Source-code fragments between concatenated string literals such as
  // `, this.b, ` are not credential values.
  if (/^,\s*(?:this|self|super|[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)\s*,$/.test(text)) return true;
  if (/^(?:[A-Za-z_$][\w$]*\.[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\s*[=:]\s*[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*|[A-Za-z_$][\w$]*\s*[=:]\s*[A-Za-z_$][\w$]*\.[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)$/.test(text)) return true;
  if (/^0[xX][0-9a-fA-F]+$|^0[bB][01]+$/.test(text)) return true;
  if (NULLISH.test(text)) return true;
  if (VERSION.test(text)) return true;
  if (FRAMEWORK_OBJECT.test(text)) return true;
  if (BINDER_OBJECT.test(text)) return true;
  if (TOKEN_WRAPPER.test(text)) return true;
  if (COMMON_PLACEHOLDER.test(text)) return true;
  if (SIGV4_SCOPE.test(text)) return true;
  if (CLOUDFORMATION_TYPE.test(text)) return true;
  if (PROPERTY_SELECTOR.test(text)) return true;
  if (CODE_FRAGMENT.test(text)) return true;
  if (ASSIGNMENT_FRAGMENT.test(text)) return true;
  if (PREFIX_FRAGMENT.test(text) && text.length <= 48) return true;
  if (FIELD_LIST.test(text)) return true;
  if (PATH_PREFIX.test(text)) return true;
  if (CONFIG_NAME.test(text)) return true;
  if (PLACEHOLDER_PAIR.test(text)) return true;
  if (CODE_CONCATENATION.test(text)) return true;
  if (ALPHABET.test(text)) return true;
  if (PLACEHOLDER_VALUE.test(text)) return true;
  if (DOC_PATH.test(text)) return true;
  if (SIGV4_TEMPLATE.test(text)) return true;
  if (CAMEL_IDENTIFIER.test(text) && text.length >= 20) return true;
  if (BOOLEAN_ASSIGNMENT.test(text)) return true;
  if (SLASH_IDENTIFIER.test(text)) return true;
  if (POLICY_STORE_PREFIX.test(text)) return true;
  if (ERROR_CODE_PATH.test(text)) return true;
  if (NAMESPACE_PATH.test(text)) return true;
  if (ENV_ASSIGNMENT.test(text)) return true;
  if (/^(?:ELBSecurityPolicy|CloudFront-|AWSS3)[A-Za-z0-9._-]*$/i.test(text)) return true;
  if (/-----BEGIN [^-]*PRIVATE KEY-----/.test(text) && /[;"'()]|\\nfloci-|\b(?:append|for|String)\b/.test(text)) return true;
  if (/^(?:test|example|sample|dummy|fake|mock)[-_]?[A-Za-z0-9]{0,12}$/i.test(text) && text.length <= 20) return true;
  if (GENERIC_SECRET_NAME.test(text) && text.length <= 48) return true;
  if (GENERIC_UI_WORD.test(text)) return true;
  if (CODE_OPERATOR.test(text)) return true;
  // Ordinary words after "Basic" are not base64 credentials. Real Basic auth
  // values contain digits, mixed case, or base64 padding; plain dictionary
  // words are UI text/code labels.
  if (/^[A-Za-z]{4,32}$/.test(text)) return true;
  if (/[:=]$/.test(text) && text.length <= 40) return true;
  if (/^#|#[A-Za-z]/.test(text)) return true;
  if (text.includes("*")) return true;
  return false;
}

const URL_OR_HOST = /^(?:(?:https?|wss?):\/\/\S+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:\/\S*)?)$/i;
const UUID_VALUE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const FRAMEWORK_STATE = /^(?:Session|ActivityRecord|Intent|Bundle|ComponentInfo|ContentProviderRecord|ServiceRecord|ActivityClientRecord|WindowManagerService)\{/;
const CSV_FEATURE_LIST = /^(?:[A-Za-z0-9_.-]+,){2,}[A-Za-z0-9_.-]+$/;
const LOG_FRAGMENT = /(?:^|\n)\s*message:\s*\{|'sensitive':\s*(?:true|false)|'payload':\s*\{|\bdata:\s*None\b/;
// Analytics SDKs store session ids, advertising ids, and random device tokens
// under token-like names. They are identifiers, not authentication credentials.
const LOW_VALUE_VAULT_META = /(?:session[._-]?info|session[._-]?id|advertising[._-]?id|\bgaid\b|\bhoaid\b|applovin|compass[._-]?random|random[._-]?token|gads|doubleclick|appmetrica|public[._-]?(?:key|encryption)|encryptionkey|cache[._-]?key|etag|http[._-]?cache|remote[._-]?params|uninstall[._-]?token)/i;

// Metadata-aware Vault gate. `isJunkVaultValue` only sees the value; labels and
// kinds identify ad-SDK identifiers, analytics session ids, public keys, and
// framework dumps that should not be presented as credentials.
export function isLowValueVaultEntry(value, {
  kind = "",
  label = "",
  source = "",
  module = "",
  path = "",
  encoding = "utf8",
  trusted = false,
} = {}) {
  const text = String(value ?? "").trim();
  if (!text) return true;
  // A human explicitly entered this value as a test credential. Do not apply
  // discovered-secret heuristics: plain usernames such as "analyst" and
  // dictionary passwords are valid test accounts even though they look like
  // low-value strings in a repository scan.
  if (trusted) return false;
  if (isJunkVaultValue(text, { encoding })) return true;
  if (encoding === "base64" || encoding === "artifact") return false;
  const meta = `${kind} ${label} ${module} ${path}`;
  const sourcePath = String(path || "").replace(/\\/g, "/");
  if (GENERATED_RESOURCE_CLASS.test(sourcePath) && /^\d+$/.test(text)) return true;
  const jwt = /^eyJ[A-Za-z0-9_-]+\./.test(text);
  if (!jwt && LOW_VALUE_VAULT_META.test(meta)) return true;
  const normalized = text.replace(/\\\//g, "/");
  if (!jwt && URL_OR_HOST.test(normalized)) {
    // Keep URLs that actually carry a credential parameter.
    return !/[?&](?:access_token|token|api[_-]?key|key|secret|auth|session)=/i.test(normalized);
  }
  if (UUID_VALUE.test(text)) return true;
  if (FRAMEWORK_STATE.test(text)) return true;
  if (CSV_FEATURE_LIST.test(text)) return true;
  if (LOG_FRAGMENT.test(text)) return true;
  return false;
}

// A public certificate is an identifier, not a credential. Only key material
// belongs in the Vault.
function isPublicCertificate(text, filePath) {
  if (/-----BEGIN PGP PUBLIC KEY BLOCK-----/.test(text) && !/-----BEGIN PGP PRIVATE KEY BLOCK-----/.test(text)) return true;
  const pemPath = /\.(?:pem|crt|cer|cert|der)$/i.test(String(filePath || ""));
  if (!pemPath && !/-----BEGIN CERTIFICATE-----/.test(text)) return false;
  if (!/-----BEGIN CERTIFICATE-----/.test(text)) return false;
  return !/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/.test(text);
}

// Vaults are for usable credentials, not every string that looks vaguely
// secret-like. This is a positive gate: code references, placeholders,
// examples, test passwords, and public certificates are rejected.
export function isVaultWorthyValue(value, {
  path: sourcePath = "",
  kind = "",
  confidence = "",
  source = "",
  encoding = "utf8",
  trusted = false,
} = {}) {
  const path = String(sourcePath || "").replace(/\\/g, "/");
  const sourceName = String(source || "");
  const text = String(value ?? "").trim();
  if (!text) return false;
  // Explicitly entered test credentials are not discovered secrets. A plain
  // username such as "analyst" looks like junk to the heuristics below, but
  // dropping it makes the credentialed Android login unusable. Trust the
  // caller only where a human deliberately supplied the value.
  if (trusted) return true;
  if (GENERATED_RESOURCE_CLASS.test(String(sourcePath || "").replace(/\\/g, "/")) && /^\d+$/.test(text)) return false;
  const privateKey = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/.test(text);
  // Android resource strings whose key names contain secret words are usually
  // UI copy, content descriptions, vector paths, or names. Only keep values
  // that look like credentials.
  if (/(^|\/)res\/values[^/]*\/strings\.xml$/i.test(path) && !privateKey) {
    if (/^[Mm][-\d.,\sA-Za-z]+$/.test(text) && text.includes(",") && text.length >= 16) return false;
    if (/%\d*\$?[sd@]|\{\d+\}|<[^>]+>/.test(text)) return false;
    if (text.split(/\s+/).filter(Boolean).length > 1) return false;
  }
  // APK and runtime paths live inside a package, so repository heuristics such
  // as "assets/" or "public/" must not hide real embedded credentials. Only
  // repository-shaped sources get the low-value path filter.
  const repoSource = !sourceName || ["source", "file", "unknown"].includes(sourceName);
  // A test fixture can still contain a usable private key, so keep those.
  if (repoSource && path && !privateKey && String(kind) !== "private-key" && isLowValueSecretPath(path)) return false;
  if (isPublicCertificate(text, path)) return false;

  // Whole files kept as sensitive artifacts already passed the sensitive-path
  // checks. Their first line may be a comment, so value-shape heuristics do not
  // apply to the file body.
  if (["sensitive-file", "binary-file", "artifact"].includes(String(kind))) return true;

  if (isJunkVaultValue(value, { encoding })) return false;
  if (encoding === "base64") return true;

  // Ruby/Python/JS code references and method chains.
  if (/^[@$#]/.test(text)) return false;
  if (/&\.|::|->|=>|\b[A-Za-z_$][\w$]*\(/.test(text)) return false;
  if (/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+[!?]?\.?$/.test(text) && !/^eyJ/.test(text)) return false;

  // Documentation placeholders and prose.
  if (/^\[[^\]]+\]$/.test(text)) return false;
  if (/^[A-Za-z]{4,32}[.!?,;:]$/.test(text)) return false;

  // Seed/example/test passwords.
  if (/^(?:password|passwd|pwd|secret|token|admin|test|demo|sample|example)[0-9!@#$%^&*._-]{0,12}$/i.test(text)) return false;
  if (/random.?password/i.test(text)) return false;

  return true;
}
