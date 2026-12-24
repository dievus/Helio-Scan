import assert from "node:assert/strict";
import test from "node:test";

const { renderReport } = await import("../../review-kit/templates/report.mjs");

test("renders APK application defenses and the static web defense inventory", () => {
  const html = renderReport({
    findings: { metadata: { repository: "demo" }, summary: {}, findings: [] },
    context: {
      project: "demo",
      generated_at: "2026-11-10",
      apk: {
        package: "com.example.app",
        format: "apk",
        components: {},
        flags: {},
        signing: {},
        permissions: [],
        dex: { api_hits: {} },
        defenses: {
          anti_debug: true,
          anti_vm: true,
          root_detection: false,
          certificate_pinning: true,
          obfuscator: "R8/ProGuard",
          packers: ["DexGuard"],
          compilers: ["R8"],
          obfuscators: ["R8/ProGuard"],
          signals: [],
        },
      },
      web_defenses: {
        summary: {
          files_scanned: 10,
          signals: 2,
          categories: { waf: [{ label: "Cloudflare" }], rate_limiting: [{ label: "express-rate-limit" }] },
          note: "Static defense inventory.",
        },
        signals: [
          { id: "waf.cloudflare", label: "Cloudflare", category: "waf", evidence: [{ path: "deploy/nginx.conf", line: 4, excerpt: "cloudflare" }] },
          { id: "rate.express", label: "express-rate-limit", category: "rate_limiting", evidence: [{ path: "server/index.js", line: 9, excerpt: "rateLimit()" }] },
        ],
      },
    },
  });
  assert.match(html, /Application defenses/);
  assert.match(html, /DexGuard/);
  assert.match(html, /anti-debug/i);
  assert.match(html, /Web application defenses/);
  assert.match(html, /Cloudflare/);
  assert.match(html, /express-rate-limit/);
  assert.match(html, /not prove runtime enforcement|not prove.*enforcement/i);
});

test("renders dynamic web defenses without turning them into findings", () => {
  const html = renderReport({
    findings: { metadata: {}, summary: {}, findings: [] },
    context: {
      web_scan: {
        target: "https://example.com",
        counts: {},
        wstg: [],
        owasp: [],
        modules: [{
          id: "defenses",
          label: "Application defenses",
          status: "not_reproduced",
          observations: [
            { type: "defenses.fingerprint", waf: ["Cloudflare"], cdn: ["Cloudflare"], server: "cloudflare" },
            { type: "defenses.probe", probe: "xss", status: 403, signal: "HTTP 403: just a moment" },
            { type: "defenses.rate_limit", sampled: 0, limited: false, skipped: "A WAF or challenge was already observed; the rate-limit burst was skipped." },
            { type: "defenses.summary", note: "Control observed.", security_headers_present: ["content-security-policy"], security_headers_missing: ["strict-transport-security"] },
          ],
        }],
      },
    },
  });
  assert.match(html, /Application defenses observed/);
  assert.match(html, /WAF \/ bot management/);
  assert.match(html, /Cloudflare/);
  assert.match(html, /rate-limit burst was skipped/i);
  assert.match(html, /Missing: strict-transport-security/);
});

test("states that defense inventory was not collected for older APK reviews", () => {
  const html = renderReport({
    findings: { metadata: {}, summary: {}, findings: [] },
    context: {
      apk: { package: "com.example.old", format: "apk", components: {}, flags: {}, signing: {}, permissions: [], dex: { api_hits: {} } },
    },
  });
  assert.match(html, /not collected for this review/i);
});

test("renders engagement notes in the methodology section", () => {
  const html = renderReport({
    findings: { metadata: { repository: "demo" }, summary: {}, findings: [] },
    context: {
      project: "demo",
      generated_at: "2026-12-10",
      engagement_notes: "Authorized test window: 09:00-17:00. Scope excludes production data.",
    },
  });
  assert.match(html, /Scope and engagement notes/);
  assert.match(html, /Authorized test window/);
  assert.match(html, /Scope excludes production data/);
});

test("falls back to the combined review context when notes are absent", () => {
  const html = renderReport({
    findings: { metadata: { repository: "demo" }, summary: {}, findings: [] },
    context: {
      project: "demo",
      review_context: "Rules of engagement supplied at upload.",
    },
  });
  assert.match(html, /Rules of engagement supplied at upload/);
});
