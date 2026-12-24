import { useEffect, useMemo, useState } from "react";
import { getLibraryClass, getLibraryEntries, getLibrarySummary } from "./api.js";

const OWASP_MOBILE = [
  { id: "M1", title: "Improper Credential Usage", description: "Hardcoded, leaked, or improperly used credentials and keys." },
  { id: "M2", title: "Inadequate Supply Chain Security", description: "Vulnerable or untrusted dependencies, SDKs, and build artifacts." },
  { id: "M3", title: "Insecure Authentication/Authorization", description: "Missing or weak authentication and authorization checks." },
  { id: "M4", title: "Insufficient Input/Output Validation", description: "Unvalidated input reaching SQL, commands, WebViews, or files." },
  { id: "M5", title: "Insecure Communication", description: "Cleartext traffic, weak TLS, or missing certificate validation." },
  { id: "M6", title: "Inadequate Privacy Controls", description: "Excessive collection, logging, or sharing of personal data." },
  { id: "M7", title: "Insufficient Binary Protections", description: "Missing tamper resistance, debugging protections, or code integrity." },
  { id: "M8", title: "Security Misconfigurations", description: "Insecure platform or application configuration." },
  { id: "M9", title: "Insecure Data Storage", description: "Sensitive data stored unprotected on the device." },
  { id: "M10", title: "Insufficient Cryptography", description: "Weak algorithms, modes, keys, or randomness." },
];

const OWASP_WEB = [
  { id: "A01", title: "Broken Access Control", description: "Authorization, ownership, CSRF, and tenant-isolation failures." },
  { id: "A02", title: "Cryptographic Failures", description: "Weak cryptography, exposed secrets, and insecure transport." },
  { id: "A03", title: "Injection", description: "Unvalidated input reaching SQL, commands, templates, or interpreters." },
  { id: "A04", title: "Insecure Design", description: "Missing business-logic controls, rate limits, and threat modeling." },
  { id: "A05", title: "Security Misconfiguration", description: "Insecure defaults, debug settings, headers, and infrastructure config." },
  { id: "A06", title: "Vulnerable and Outdated Components", description: "Known-vulnerable or unsupported dependencies and platforms." },
  { id: "A07", title: "Identification and Authentication Failures", description: "Session, credential, MFA, and login weaknesses." },
  { id: "A08", title: "Software and Data Integrity Failures", description: "CI/CD, supply-chain, deserialization, and update integrity." },
  { id: "A09", title: "Security Logging and Monitoring Failures", description: "Missing audit, logging, and detection controls." },
  { id: "A10", title: "Server-Side Request Forgery", description: "Server-side requests to attacker-controlled destinations." },
];

const PROVENANCE_LABEL = {
  deterministic: "Deterministic",
  library: "Library rule",
  both: "Both",
  ai: "AI only",
};

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

function pct(value) {
  const number = Number(value) || 0;
  return `${number.toFixed(1)}%`;
}

function buildWeeks(rows) {
  const map = new Map();
  for (const row of Array.isArray(rows) ? rows : []) {
    const key = row.week;
    if (!map.has(key)) map.set(key, { week: key, deterministic: 0, ai: 0, both: 0, library: 0 });
    map.get(key)[row.provenance] = Number(row.count) || 0;
  }
  return [...map.values()].slice(-10);
}

function Card({ label, value, hint, tone = "" }) {
  return (
    <div className={`library-card ${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {hint ? <small>{hint}</small> : null}
    </div>
  );
}

function Collapse({ title, hint, children, defaultOpen = true, nested = false }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <section className={`library-section ${nested ? "nested" : ""} ${open ? "open" : ""}`}>
      <button
        type="button"
        className="library-section-head"
        onClick={() => setOpen((current) => !current)}
        aria-expanded={open}
      >
        <span className="library-section-title">{title}</span>
        {hint ? <span className="library-section-hint">{hint}</span> : null}
        <span className="library-chevron" aria-hidden="true">{open ? "▾" : "▸"}</span>
      </button>
      {open && <div className="library-section-body">{children}</div>}
    </section>
  );
}

export default function LibraryPage() {
  const [summary, setSummary] = useState(null);
  const [entries, setEntries] = useState([]);
  const [total, setTotal] = useState(0);
  const [query, setQuery] = useState("");
  const [family, setFamily] = useState("");
  const [status, setStatus] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [expanded, setExpanded] = useState(null);
  const [detail, setDetail] = useState(null);
  const [sort, setSort] = useState({ key: "last_seen", dir: "desc" });

  const weeks = useMemo(() => buildWeeks(summary?.weekly), [summary]);
  const categoryCounts = useMemo(() => Object.fromEntries(
    (summary?.families || []).map((row) => [row.id, row.classes]),
  ), [summary]);
  const webOccurrences = useMemo(() => (summary?.families || [])
    .filter((row) => String(row.id || "").startsWith("A"))
    .reduce((total, row) => total + Number(row.occurrences || 0), 0), [summary]);

  const load = () => {
    setLoading(true);
    Promise.all([
      getLibrarySummary(),
      getLibraryEntries({ q: query, family, status, sort: sort.key, dir: sort.dir, limit: 150 }),
    ])
      .then(([nextSummary, page]) => {
        setSummary(nextSummary);
        setEntries(Array.isArray(page?.entries) ? page.entries : []);
        setTotal(Number(page?.total) || 0);
        setError("");
      })
      .catch((loadError) => setError(loadError.message || "Could not load the findings library."))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    const timer = setTimeout(load, 220);
    return () => clearTimeout(timer);
  }, [query, family, status, sort.key, sort.dir]);

  const toggleSort = (key) => {
    setSort((current) => current.key === key
      ? { key, dir: current.dir === "asc" ? "desc" : "asc" }
      : { key, dir: key === "title" || key === "family" ? "asc" : "desc" });
  };

  const openEntry = (entry) => {
    if (expanded === entry.id) {
      setExpanded(null);
      setDetail(null);
      return;
    }
    setExpanded(entry.id);
    setDetail(null);
    getLibraryClass(entry.id)
      .then((result) => setDetail(result))
      .catch((loadError) => setError(loadError.message || "Could not load library entry."));
  };

  if (loading && !summary) {
    return <div className="panel">Loading the findings library…</div>;
  }

  if (summary && summary.enabled === false) {
    return <div className="panel">The findings library needs the PostgreSQL database to be enabled.</div>;
  }

  return (
    <section className="library-page">
      <header className="library-head">
        <div>
          <h1>Findings library</h1>
          <p className="note">Learned automatically from completed scans, whether AI review was used or not.</p>
        </div>
        <div className="library-head-actions">
          <button type="button" className="secondary" onClick={load} disabled={loading}>Refresh</button>
        </div>
      </header>

      {error && <div className="alert error">{error}</div>}

      <Collapse title="Summary" hint={`${summary?.classes ?? 0} classes · ${pct(summary?.deterministic_share)} deterministic`}>
        <div className="library-cards">
          <Card label="Issue classes" value={summary?.classes ?? 0} hint={`${summary?.reviews ?? 0} reviews`} />
          <Card label="Validated classes" value={summary?.validated_classes ?? 0} hint={`${summary?.validated_occurrences ?? 0} occurrences`} />
          <Card label="AI-only classes" value={summary?.ai_only_classes ?? 0} hint="No deterministic match" tone="warn" />
          <Card
            label="Deterministic share"
            value={pct(summary?.deterministic_share)}
            hint="Deterministic, library, or both"
            tone="good"
          />
          <Card
            label="False positives"
            value={summary?.false_positives ?? 0}
            hint={`${summary?.false_positive_classes ?? 0} classes · ${summary?.false_positive_rate ?? 0}%`}
          />
          <Card
            label="Automatic checks"
            value={summary?.active_detectors ?? 0}
            hint="Learned automatically from validated findings"
            tone="good"
          />
        </div>
      </Collapse>

      {weeks.length > 0 && (
        <Collapse title="Findings caught per week" hint="Deterministic vs AI-only">
          <div className="library-trend">
            <div className="library-bars">
              {weeks.map((week) => {
                const deterministic = week.deterministic + week.both + week.library;
                const ai = week.ai;
                const max = Math.max(...weeks.map((item) => item.deterministic + item.both + item.library + item.ai), 1);
                const width = (value) => `${Math.round((value / max) * 100)}%`;
                return (
                  <div className="library-bar-row" key={week.week}>
                    <span className="library-bar-label">{week.week?.slice(5)}</span>
                    <div className="library-bar" title={`${deterministic} deterministic · ${ai} AI-only`}>
                      {deterministic > 0 && <i className="det" style={{ width: width(deterministic) }} />}
                      {ai > 0 && <i className="ai" style={{ width: width(ai) }} />}
                    </div>
                    <span className="library-bar-value">{deterministic + ai}</span>
                  </div>
                );
              })}
            </div>
            <div className="library-legend">
              <span><i className="det" /> Deterministic / library</span>
              <span><i className="ai" /> AI only</span>
            </div>
          </div>
        </Collapse>
      )}

      <Collapse title="OWASP Mobile Top 10" hint="M1–M10">
        <div className="library-owasp">
          <div className="library-owasp-row head">
            <span>ID</span>
            <span>Category</span>
            <span>Description</span>
            <span>Classes</span>
          </div>
          {OWASP_MOBILE.map((row) => (
            <div className="library-owasp-row" key={row.id}>
              <span className="mono">{row.id}</span>
              <span>{row.title}</span>
              <span className="muted">{row.description}</span>
              <span>{categoryCounts[row.id] ?? 0}</span>
            </div>
          ))}
        </div>
      </Collapse>

      {webOccurrences > 0 && (
        <Collapse title="OWASP Web Top 10" hint="A01–A10">
          <div className="library-owasp">
            <div className="library-owasp-row head">
              <span>ID</span>
              <span>Category</span>
              <span>Description</span>
              <span>Classes</span>
            </div>
            {OWASP_WEB.map((row) => (
              <div className="library-owasp-row" key={row.id}>
                <span className="mono">{row.id}</span>
                <span>{row.title}</span>
                <span className="muted">{row.description}</span>
                <span>{categoryCounts[row.id] ?? 0}</span>
              </div>
            ))}
          </div>
        </Collapse>
      )}

      <Collapse title="Issue classes" hint={`${total} class${total === 1 ? "" : "es"}`}>
        <div className="library-table-wrap">
          <div className="library-toolbar">
            <input
              type="search"
              value={query}
              placeholder="Search classes…"
              onChange={(event) => setQuery(event.target.value)}
              aria-label="Search library classes"
            />
            <select value={family} onChange={(event) => setFamily(event.target.value)} aria-label="Filter by family">
              <option value="">All categories</option>
              {(summary?.families || []).map((row) => (
                <option value={row.id} key={row.id}>{row.id} · {row.title} ({row.classes})</option>
              ))}
            </select>
            <select value={status} onChange={(event) => setStatus(event.target.value)} aria-label="Filter by status">
              <option value="">Any status</option>
              <option value="validated">Validated</option>
              <option value="observed">Observed</option>
              <option value="catalog">Catalog</option>
            </select>
          </div>

          <div className="library-table" role="table" aria-label="Findings library">
            <div className="library-row head" role="row">
              {[
                ["title", "Class"],
                ["family", "OWASP"],
                ["severity", "Severity"],
                ["occurrences", "Seen"],
                ["reviews", "Reviews"],
                ["status", "Status"],
                ["ai_only", "AI only"],
                ["last_seen", "Last seen"],
              ].map(([key, label]) => (
                <button
                  type="button"
                  className={`library-sort ${sort.key === key ? "active" : ""}`}
                  key={key}
                  onClick={() => toggleSort(key)}
                  aria-sort={sort.key === key ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}
                  title={`Sort by ${label.toLowerCase()}`}
                >
                  {label}
                  <span aria-hidden="true">{sort.key === key ? (sort.dir === "asc" ? " ▲" : " ▼") : ""}</span>
                </button>
              ))}
            </div>
            {entries.map((entry) => {
              const isOpen = expanded === entry.id;
              const occurrences = detail?.occurrences || [];
              return (
                <div className={`library-entry ${isOpen ? "open" : ""}`} key={entry.id}>
                  <button type="button" className="library-row" role="row" onClick={() => openEntry(entry)}>
                    <span className="library-title">{entry.title}</span>
                    <span className="muted mono" title={entry.owasp_title || ""}>{entry.family}</span>
                    <span className={`severity-chip ${entry.severity}`}><i />{entry.severity}</span>
                    <span>{entry.occurrences_count}</span>
                    <span>{entry.reviews_count}</span>
                    <span className={`badge ${entry.status === "validated" ? "success" : "neutral"}`}>{entry.status}</span>
                    <span>{entry.ai_only ? <span className="badge warn">AI</span> : <span className="muted">No</span>}</span>
                    <span className="muted">{entry.reviews_count ? formatDate(entry.last_seen) : "—"}</span>
                  </button>
                  {isOpen && (
                    <div className="library-detail">
                      <Collapse title="Issue details" defaultOpen nested>
                        <div className="library-knowledge">
                          <div>
                            <h4>What it is</h4>
                            <p>{detail?.entry?.description || entry.description || "No description recorded yet."}</p>
                          </div>
                          <div>
                            <h4>Why it matters</h4>
                            <p>{detail?.entry?.impact || entry.impact || "No impact summary recorded yet."}</p>
                          </div>
                          <div>
                            <h4>How to fix it</h4>
                            <p>{detail?.entry?.recommendation || entry.recommendation || "No remediation guidance recorded yet."}</p>
                          </div>
                        </div>
                      </Collapse>

                      <Collapse
                        title="Occurrences"
                        hint={`${detail?.occurrences?.length ?? entry.occurrences_count} linked finding(s)`}
                        defaultOpen={false}
                        nested
                      >
                        {!detail && <p className="muted">Loading occurrences…</p>}
                        {detail && occurrences.length > 0 && (
                          <div className="library-occ">
                            <div className="library-occ-row head">
                              <span>Review</span>
                              <span>Source</span>
                              <span>Validation</span>
                              <span>Severity</span>
                              <span>Evidence</span>
                              <span>Date</span>
                            </div>
                            {occurrences.map((row) => {
                              const gone = Boolean(row.source_gone || row.source_gone_at);
                              const label = row.project || row.app_name || (gone ? "Deleted project" : null);
                              const reviewId = String(row.review_id || "");
                              const reviewAlive = row.review_alive === true && !gone && reviewId;
                              return (
                              <div className={`library-occ-row${gone ? " gone" : ""}`} key={row.id}>
                                <span className="library-occ-review">
                                  {reviewAlive ? (
                                    <a className="mono" href={`#review/${reviewId}`}>{reviewId.slice(0, 8)}</a>
                                  ) : (
                                    <span className="mono" title={gone ? "Source review was deleted" : undefined}>{reviewId.slice(0, 8) || "—"}</span>
                                  )}
                                  {label && <small>{label}</small>}
                                  {gone && <span className="badge neutral">Deleted</span>}
                                </span>
                                <span className={`badge ${row.provenance === "ai" ? "warn" : row.provenance === "library" ? "info" : "success"}`}>
                                  {PROVENANCE_LABEL[row.provenance] || row.provenance}
                                </span>
                                <span className={`badge ${row.validation === "false_positive" ? "danger" : row.validation === "needs_validation" ? "warn" : "success"}`}>
                                  {String(row.validation || "").replace(/_/g, " ")}
                                </span>
                                <span className={`severity-chip ${row.severity}`}><i />{row.severity}</span>
                                <span className="mono muted library-evidence">
                                  {row.path ? `${row.path}${row.line_start ? `:${row.line_start}` : ""}` : "—"}
                                </span>
                                <span className="muted">{formatDate(row.created_at)}</span>
                              </div>
                              );
                            })}
                          </div>
                        )}
                        {detail && !occurrences.length && <p className="muted">No occurrences recorded.</p>}
                      </Collapse>
                    </div>
                  )}
                </div>
              );
            })}
            {!entries.length && <p className="muted library-empty">No classes match.</p>}
          </div>
        </div>
      </Collapse>
    </section>
  );
}
