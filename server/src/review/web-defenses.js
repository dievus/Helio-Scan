import fs from "node:fs";
import path from "node:path";
import { DEFAULT_EXCLUDES, walkFiles } from "../../../review-kit/scripts/lib.mjs";

// Static inventory of web-facing defenses.
//
// This is deliberately an inventory, not a vulnerability scanner. A WAF,
// CDN, or bot challenge changes how the rest of the review should be read:
// blocked probes are "not tested", not "not vulnerable". The same applies to
// rate limiting and security-header middleware declared in source.
//
// Signatures are product-specific. Avoid bare words such as "waf" or
// "firewall" because they appear in ordinary prose and dependency names.

const MAX_FILE_BYTES = 1024 * 1024;
const CATALOG_MARKER = "@helio-scan-defense-catalog";

const SIGNATURES = [
  { id: "waf.cloudflare", label: "Cloudflare", category: "waf", patterns: [/\bcloudflare\b/i, /cloudflare[_-]/i, /cf-mitigated/i, /__cf_bm/i] },
  { id: "waf.akamai", label: "Akamai", category: "waf", patterns: [/\bakamai\b/i, /akamai-grn/i, /ak_bmsc/i] },
  { id: "waf.aws", label: "AWS WAF", category: "waf", patterns: [/\baws.?waf\b/i, /x-amzn-waf-action/i, /aws-waf-token/i] },
  { id: "waf.imperva", label: "Imperva", category: "waf", patterns: [/\bimperva\b/i, /\bincapsula\b/i, /visid_incap/i] },
  { id: "waf.f5", label: "F5 BIG-IP", category: "waf", patterns: [/\bbig-?ip\b/i, /\bf5\b.*\basm\b/i, /\bTS01[0-9a-f]{8}\b/i] },
  { id: "waf.modsecurity", label: "ModSecurity", category: "waf", patterns: [/\bmodsecurity\b/i, /\bmod_security\b/i, /SecRuleEngine/i] },
  { id: "waf.sucuri", label: "Sucuri", category: "waf", patterns: [/\bsucuri\b/i, /x-sucuri-id/i] },
  { id: "waf.datadome", label: "DataDome", category: "waf", patterns: [/\bdatadome\b/i] },
  { id: "waf.crowdsec", label: "CrowdSec", category: "waf", patterns: [/\bcrowdsec\b/i] },
  { id: "waf.fortinet", label: "Fortinet FortiWeb", category: "waf", patterns: [/\bfortiweb\b/i, /\bfortigate\b/i] },
  { id: "waf.barracuda", label: "Barracuda", category: "waf", patterns: [/\bbarracuda\b/i] },
  { id: "cdn.cloudfront", label: "Amazon CloudFront", category: "cdn", patterns: [/\bcloudfront\b/i, /x-amz-cf-id/i, /x-amz-cf-pop/i] },
  { id: "cdn.fastly", label: "Fastly", category: "cdn", patterns: [/\bfastly\b/i, /x-fastly-request-id/i] },
  { id: "cdn.azure-front-door", label: "Azure Front Door", category: "cdn", patterns: [/azure.?front.?door/i, /x-azure-ref/i] },
  { id: "cdn.akamai", label: "Akamai CDN", category: "cdn", patterns: [/\bakamaighost\b/i, /akamai.*edge/i] },
  { id: "bot.recaptcha", label: "reCAPTCHA", category: "bot_management", patterns: [/\brecaptcha\b/i] },
  { id: "bot.hcaptcha", label: "hCaptcha", category: "bot_management", patterns: [/\bhcaptcha\b/i] },
  { id: "bot.turnstile", label: "Cloudflare Turnstile", category: "bot_management", patterns: [/\bturnstile\b/i] },
  { id: "bot.arkose", label: "Arkose Labs", category: "bot_management", patterns: [/\barkose\b/i, /funcaptcha/i] },
  { id: "rate.express", label: "express-rate-limit", category: "rate_limiting", patterns: [/express-rate-limit/i, /\brateLimit\s*\(/] },
  { id: "rate.express-slow-down", label: "express-slow-down", category: "rate_limiting", patterns: [/express-slow-down/i] },
  { id: "rate.nginx", label: "nginx limit_req", category: "rate_limiting", patterns: [/\blimit_req_zone\b/i, /\blimit_req\b/i] },
  { id: "rate.apache", label: "Apache mod_ratelimit", category: "rate_limiting", patterns: [/mod_ratelimit/i, /\bmod_qos\b/i] },
  { id: "rate.bucket4j", label: "Bucket4j", category: "rate_limiting", patterns: [/\bbucket4j\b/i] },
  { id: "headers.helmet", label: "Helmet", category: "hardening", patterns: [/\bhelmet\b/i] },
  { id: "headers.csp", label: "Content-Security-Policy", category: "hardening", patterns: [/(?:add_header|more_set_headers|setHeader|header)\b[^\n]*content-security-policy/i, /content-security-policy["']?\s*[:=]/i, /contentSecurityPolicy\s*\(/i] },
  { id: "headers.hsts", label: "Strict-Transport-Security", category: "hardening", patterns: [/(?:add_header|more_set_headers|setHeader|header)\b[^\n]*strict-transport-security/i, /strict-transport-security["']?\s*[:=]/i] },
  { id: "headers.frame", label: "frame-ancestors / X-Frame-Options", category: "hardening", patterns: [/(?:add_header|more_set_headers|setHeader|header)\b[^\n]*frame-ancestors/i, /(?:add_header|more_set_headers|setHeader|header)\b[^\n]*x-frame-options/i, /x-frame-options["']?\s*[:=]/i, /frameguard\s*\(/i] },
  { id: "headers.referrer", label: "Referrer-Policy", category: "hardening", patterns: [/(?:add_header|more_set_headers|setHeader|header)\b[^\n]*referrer-policy/i, /referrer-policy["']?\s*[:=]/i] },
  { id: "headers.permissions", label: "Permissions-Policy", category: "hardening", patterns: [/(?:add_header|more_set_headers|setHeader|header)\b[^\n]*permissions-policy/i, /permissions-policy["']?\s*[:=]/i] },
];

const SKIP_PATH = /(^|\/)(docs?|documentation|examples?|samples?|tests?|spec|specs|__tests__|__mocks__|fixtures?|vendor|third_party|node_modules)(\/|$)/i;
const SKIP_FILE = /(^|\/)(readme|changelog|license|notice|contributing)(\.[^.]+)?$/i;
const SKIP_LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|gemfile\.lock|poetry\.lock|cargo\.lock|go\.sum)$/i;
const SKIP_MINIFIED = /\.min\.(?:js|css)$/i;

const CODE_EXTENSIONS = [
  ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
  ".json", ".yml", ".yaml", ".toml", ".ini", ".conf", ".config",
  ".tf", ".hcl", ".env", ".properties", ".xml",
];

function candidateFiles(repo, maxFiles) {
  const discovered = walkFiles(repo, {
    maxFiles,
    excludes: new Set(DEFAULT_EXCLUDES),
    extensions: CODE_EXTENSIONS,
  });
  return discovered.filter((file) => {
    const relative = path.relative(repo, file).split(path.sep).join("/");
    return !SKIP_PATH.test(relative)
      && !SKIP_FILE.test(relative)
      && !SKIP_LOCKFILE.test(relative)
      && !SKIP_MINIFIED.test(relative);
  });
}

export function webDefenseInventory({ repo, maxFiles = 200000 } = {}) {
  const signals = new Map();
  const categories = {};
  if (!repo || !fs.existsSync(repo)) {
    return {
      summary: { files_scanned: 0, signals: 0, categories: {}, note: "Source workspace is unavailable." },
      signals: [],
    };
  }
  let filesScanned = 0;
  let truncated = false;
  for (const file of candidateFiles(repo, maxFiles)) {
    let stat;
    try { stat = fs.statSync(file); } catch { continue; }
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) continue;
    if (filesScanned >= maxFiles) { truncated = true; break; }
    let text;
    try { text = fs.readFileSync(file, "utf8"); } catch { continue; }
    // Signature catalogs name every product they detect. Treating those names
    // as deployment evidence produces a scanner that always finds itself.
    if (text.includes(CATALOG_MARKER)) continue;
    filesScanned += 1;
    const relative = path.relative(repo, file).split(path.sep).join("/");
    const lines = text.split(/\r?\n/);
    for (const signature of SIGNATURES) {
      if (signals.has(signature.id)) continue;
      for (let index = 0; index < lines.length; index += 1) {
        if (signature.patterns.some((pattern) => pattern.test(lines[index]))) {
          signals.set(signature.id, {
            id: signature.id,
            label: signature.label,
            category: signature.category,
            evidence: [{ path: relative, line: index + 1, excerpt: String(lines[index]).trim().slice(0, 240) }],
          });
          break;
        }
      }
    }
  }
  for (const signal of signals.values()) {
    if (!categories[signal.category]) categories[signal.category] = [];
    categories[signal.category].push({ id: signal.id, label: signal.label });
  }
  return {
    summary: {
      files_scanned: filesScanned,
      signals: signals.size,
      categories,
      truncated,
      note: "Static defense inventory. Presence is a positive signal; absence does not prove a control is missing at runtime.",
    },
    signals: [...signals.values()].sort((left, right) => left.category.localeCompare(right.category) || left.label.localeCompare(right.label)),
  };
}
