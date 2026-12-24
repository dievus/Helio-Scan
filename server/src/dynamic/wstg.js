export const WSTG_CATEGORIES = [
  { id: "WSTG-INFO", title: "Information Gathering", tests: ["WSTG-INFO-01", "WSTG-INFO-02", "WSTG-INFO-05", "WSTG-INFO-06", "WSTG-INFO-07"] },
  { id: "WSTG-CONF", title: "Configuration and Deployment", tests: ["WSTG-CONF-01", "WSTG-CONF-02", "WSTG-CONF-04", "WSTG-CONF-07"] },
  { id: "WSTG-IDNT", title: "Identity Management", tests: ["WSTG-IDNT-01", "WSTG-IDNT-02", "WSTG-IDNT-04"] },
  { id: "WSTG-ATHN", title: "Authentication", tests: ["WSTG-ATHN-01", "WSTG-ATHN-02", "WSTG-ATHN-03", "WSTG-ATHN-04", "WSTG-ATHN-07"] },
  { id: "WSTG-ATHZ", title: "Authorization", tests: ["WSTG-ATHZ-01", "WSTG-ATHZ-02", "WSTG-ATHZ-03", "WSTG-ATHZ-04"] },
  { id: "WSTG-SESS", title: "Session Management", tests: ["WSTG-SESS-02", "WSTG-SESS-05", "WSTG-SESS-06", "WSTG-SESS-07"] },
  { id: "WSTG-INPV", title: "Input Validation", tests: ["WSTG-INPV-01", "WSTG-INPV-02", "WSTG-INPV-04", "WSTG-INPV-05", "WSTG-INPV-19"] },
  { id: "WSTG-ERRH", title: "Error Handling", tests: ["WSTG-ERRH-01", "WSTG-ERRH-02"] },
  { id: "WSTG-CRYP", title: "Cryptography", tests: ["WSTG-CRYP-01", "WSTG-CRYP-02", "WSTG-CRYP-03", "WSTG-CRYP-04"] },
  { id: "WSTG-BUSL", title: "Business Logic", tests: ["WSTG-BUSL-01", "WSTG-BUSL-02", "WSTG-BUSL-03", "WSTG-BUSL-04"] },
  { id: "WSTG-CLNT", title: "Client-side Testing", tests: ["WSTG-CLNT-01", "WSTG-CLNT-09", "WSTG-CLNT-11", "WSTG-CLNT-12"] },
  { id: "WSTG-APIT", title: "API Testing", tests: ["WSTG-APIT-01", "WSTG-APIT-02", "WSTG-APIT-03"] },
];

export const OWASP_TOP_10 = [
  { id: "A01", title: "Broken Access Control" },
  { id: "A02", title: "Cryptographic Failures" },
  { id: "A03", title: "Injection" },
  { id: "A04", title: "Insecure Design" },
  { id: "A05", title: "Security Misconfiguration" },
  { id: "A06", title: "Vulnerable and Outdated Components" },
  { id: "A07", title: "Identification and Authentication Failures" },
  { id: "A08", title: "Software and Data Integrity Failures" },
  { id: "A09", title: "Security Logging and Monitoring Failures" },
  { id: "A10", title: "Server-Side Request Forgery" },
];

function moduleTests(modules, id) {
  return (Array.isArray(modules) ? modules : []).flatMap((module) => {
    if (module.id !== id) return [];
    return Array.isArray(module.wstg) ? module.wstg : [];
  });
}

export function wstgCoverage(modules = []) {
  return WSTG_CATEGORIES.map((category) => {
    const tested = new Set();
    for (const module of Array.isArray(modules) ? modules : []) {
      for (const id of Array.isArray(module.wstg) ? module.wstg : []) {
        if (id.startsWith(category.id)) tested.add(id);
      }
    }
    const moduleRows = (Array.isArray(modules) ? modules : []).filter((module) => (module.wstg || []).some((id) => id.startsWith(category.id)));
    return {
      id: category.id,
      title: category.title,
      total: category.tests.length,
      tested: [...tested],
      modules: moduleRows.map((module) => ({ id: module.id, label: module.label, status: module.status })),
      confirmed: moduleRows.filter((module) => module.status === "confirmed").length,
    };
  });
}

export function owaspCoverage(modules = []) {
  return OWASP_TOP_10.map((category) => {
    const moduleRows = (Array.isArray(modules) ? modules : []).filter((module) => (module.owasp || []).includes(category.id));
    return {
      id: category.id,
      title: category.title,
      modules: moduleRows.map((module) => ({ id: module.id, label: module.label, status: module.status })),
      tested: moduleRows.length > 0,
      confirmed: moduleRows.some((module) => module.status === "confirmed"),
    };
  });
}
