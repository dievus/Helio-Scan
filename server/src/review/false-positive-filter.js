// Known non-production and scanner-rule locations. These paths contain
// detector patterns, payload strings, demo fixtures, or test helpers; a match
// there is not a vulnerability in the reviewed application.
const DROP_ALL_PATHS = [
  /(^|\/)demo\//i,
  /(^|\/)server\/test\//i,
  /(^|\/)android-runner\/helper\//i,
  /(^|\/)web-runner\/payloads\.mjs$/i,
  /(^|\/)server\/src\/review\/(?:api-surface|dependency-confusion|supply-chain|finding-quality)\.js$/i,
];

const DROP_UNLESS = [
  {
    title: /SQL injection through string-built query/i,
    unless: /(?:\bquery\s*\(|execSQL|rawQuery|db\.(?:all|run|get|exec|prepare)|sequelize|knex|prisma|\.exec\s*\()/i,
  },
];

const DROP_RULE_PATHS = [
  {
    path: /(^|\/)web-runner\/suite\.mjs$/i,
    rules: new Set(["det.app.sql_concat", "det.app.raw_sql", "det.app.html_sink", "det.app.eval", "det.app.tls_verify_off", "det.app.command"]),
  },
  {
    path: /(^|\/)web-runner\/suite\.mjs$/i,
    title: /Failed authentication is logged but not audited/i,
  },
  {
    path: /(^|\/)web-runner\/suite\.mjs$/i,
    title: /SQL injection through string-built query/i,
  },
  {
    path: /(^|\/)web-runner\/suite\.mjs$/i,
    title: /TLS certificate verification is disabled|Unsafe HTML injection sink|Dynamic code evaluation API reference/i,
  },
  {
    path: /(^|\/)android-runner\/server\.mjs$/i,
    title: /Insecure WebSocket/i,
  },
  {
    path: /(^|\/)web\/package\.json$/i,
    title: /Possible typosquat of highlight\.js: highlight\.js/i,
  },
  {
    path: /(^|\/)server\/src\/dynamic\/android-suite\.js$/i,
    title: /Insecure WebSocket/i,
  },
  {
    path: /(^|\/)web\/src\/SourceViewer\.jsx$/i,
    title: /Unsafe HTML injection sink/i,
  },
  {
    path: /(^|\/)server\/src\/routes\/reviews\.js$/i,
    title: /Bracket object notation with user input/i,
    excerpt: /runModules\[index\]/i,
  },
  {
    path: /(^|\/)android-runner\/server\.mjs$/i,
    title: /RegExp\(\) called with/i,
    excerpt: /writeAvdConfig|packagePattern|new RegExp\(`\^/i,
  },
  {
    path: /(^|\/)server\/src\/dynamic\/android-runner\.js$/i,
    title: /Object\.assign/i,
    excerpt: /new Error\(/i,
  },
  {
    path: /(^|\/)server\/src\/playground\/manager\.js$/i,
    title: /Object\.assign/i,
    excerpt: /new Error\(/i,
  },
  {
    path: /(^|\/)server\/src\/dynamic\/http-runner\.js$/i,
    title: /prototype polluting/i,
    excerpt: /value = value\[index\]/i,
  },
];

export function suppressKnownFalsePositives(findings) {
  const kept = [];
  let dropped = 0;
  for (const finding of Array.isArray(findings) ? findings : []) {
    const evidence = Array.isArray(finding?.evidence) ? finding.evidence[0] : null;
    const file = String(evidence?.path || "").replace(/\\/g, "/");
    const title = String(finding?.title || "");
    const excerpt = String(evidence?.excerpt || "");
    const rule = String(finding?.rule_id || "");
    let drop = DROP_ALL_PATHS.some((pattern) => pattern.test(file));
    if (!drop) {
      drop = DROP_UNLESS.some((item) => item.title.test(title) && !item.unless.test(excerpt));
    }
    if (!drop) {
      drop = DROP_RULE_PATHS.some((item) => (
        item.path.test(file)
        && (!item.rules || item.rules.has(rule))
        && (!item.title || item.title.test(title))
        && (!item.excerpt || item.excerpt.test(excerpt))
      ));
    }
    if (drop) { dropped += 1; continue; }
    kept.push(finding);
  }
  return { findings: kept, dropped };
}
