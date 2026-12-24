import React, { useEffect, useMemo, useRef, useState } from "react";
import hljs from "highlight.js/lib/core";
import javascript from "highlight.js/lib/languages/javascript";
import typescript from "highlight.js/lib/languages/typescript";
import json from "highlight.js/lib/languages/json";
import java from "highlight.js/lib/languages/java";
import kotlin from "highlight.js/lib/languages/kotlin";
import xml from "highlight.js/lib/languages/xml";
import css from "highlight.js/lib/languages/css";
import python from "highlight.js/lib/languages/python";
import ruby from "highlight.js/lib/languages/ruby";
import go from "highlight.js/lib/languages/go";
import php from "highlight.js/lib/languages/php";
import bash from "highlight.js/lib/languages/bash";
import yaml from "highlight.js/lib/languages/yaml";
import sql from "highlight.js/lib/languages/sql";
import markdown from "highlight.js/lib/languages/markdown";
import swift from "highlight.js/lib/languages/swift";
import c from "highlight.js/lib/languages/c";
import cpp from "highlight.js/lib/languages/cpp";
import csharp from "highlight.js/lib/languages/csharp";
import {
  getFindings,
  getSourceFile,
  getSourceRoots,
  getSourceTree,
  resolveSourcePath,
} from "./api.js";
import highlightDarkUrl from "highlight.js/styles/github-dark.css?url";
import highlightLightUrl from "highlight.js/styles/github.css?url";
import "./styles.css";

for (const [name, language] of Object.entries({
  javascript, typescript, json, java, kotlin, xml, css, python, ruby, go, php,
  bash, yaml, sql, markdown, swift, c, cpp, csharp,
})) hljs.registerLanguage(name, language);

const SETTINGS_KEY = "helioscan.settings.v1";

function resolveStoredTheme() {
  let preference = "system";
  try {
    const stored = JSON.parse(localStorage.getItem(SETTINGS_KEY) || "{}");
    if (["system", "light", "dark"].includes(stored.theme)) preference = stored.theme;
  } catch { /* use system */ }
  if (preference === "system") {
    return window.matchMedia?.("(prefers-color-scheme: dark)")?.matches ? "dark" : "light";
  }
  return preference;
}

let highlightThemeLink = null;

function ensureHighlightTheme(theme) {
  const href = theme === "dark" ? highlightDarkUrl : highlightLightUrl;
  if (!highlightThemeLink) {
    highlightThemeLink = document.createElement("link");
    highlightThemeLink.rel = "stylesheet";
    highlightThemeLink.dataset.hljsTheme = "1";
    document.head.appendChild(highlightThemeLink);
  }
  if (highlightThemeLink.getAttribute("href") !== href) {
    highlightThemeLink.setAttribute("href", href);
  }
}

function applyStoredTheme() {
  const theme = resolveStoredTheme();
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
  ensureHighlightTheme(theme);
}

function highlightLine(line, language) {
  const text = String(line ?? "");
  if (!text.trim()) return "&nbsp;";
  const escape = () => text.replace(/[&<>]/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[char]));
  try {
    if (!hljs.getLanguage(language)) return escape();
    return hljs.highlight(text, { language, ignoreIllegals: true }).value;
  } catch {
    return escape();
  }
}

function parseDiffRows(diff) {
  const rows = [];
  let oldLine = 1;
  let newLine = 1;
  for (const raw of String(diff || "").split(/\r?\n/)) {
    const header = raw.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (header) {
      oldLine = Number(header[1]);
      newLine = Number(header[2]);
      rows.push({ type: "header", text: raw });
      continue;
    }
    if (raw.startsWith("+++") || raw.startsWith("---") || raw.startsWith("diff ") || raw.startsWith("index ")) {
      rows.push({ type: "meta", text: raw });
      continue;
    }
    if (raw.startsWith("+")) {
      rows.push({ type: "add", text: raw.slice(1), newLine });
      newLine += 1;
      continue;
    }
    if (raw.startsWith("-")) {
      rows.push({ type: "del", text: raw.slice(1), oldLine });
      oldLine += 1;
      continue;
    }
    if (raw.startsWith(" ")) {
      rows.push({ type: "context", text: raw.slice(1), oldLine, newLine });
      oldLine += 1;
      newLine += 1;
      continue;
    }
    if (raw.trim()) rows.push({ type: "meta", text: raw });
  }
  return rows;
}

function splitRows(rows) {
  const output = [];
  let deletions = [];
  let additions = [];
  const flush = () => {
    const count = Math.max(deletions.length, additions.length);
    for (let index = 0; index < count; index += 1) {
      output.push({ left: deletions[index] || null, right: additions[index] || null });
    }
    deletions = [];
    additions = [];
  };
  for (const row of rows) {
    if (row.type === "del") { deletions.push(row); continue; }
    if (row.type === "add") { additions.push(row); continue; }
    flush();
    if (row.type === "context") output.push({ left: row, right: row });
    else output.push({ meta: row });
  }
  flush();
  return output;
}

function SourceTreeNode({ node, root, reviewId, openFile, level = 0 }) {
  const [open, setOpen] = useState(false);
  const [children, setChildren] = useState(null);
  const [loading, setLoading] = useState(false);

  async function toggle() {
    if (node.type !== "directory") {
      openFile(node.path, 1);
      return;
    }
    const next = !open;
    setOpen(next);
    if (next && children === null) {
      setLoading(true);
      try {
        const result = await getSourceTree(reviewId, root, node.path);
        setChildren(result.entries || []);
      } catch {
        setChildren([]);
      } finally {
        setLoading(false);
      }
    }
  }

  return (
    <div className="source-tree-node">
      <button type="button" className={`source-tree-row ${node.type === "directory" ? "is-dir" : ""}`} style={{ paddingLeft: 8 + level * 14 }} onClick={toggle}>
        <span className="source-tree-icon">{node.type === "directory" ? (open ? "▾" : "▸") : "·"}</span>
        <span>{node.name}</span>
      </button>
      {open && (
        <div>
          {loading && <div className="source-tree-loading" style={{ paddingLeft: 22 + level * 14 }}>Loading…</div>}
          {(children || []).map((child) => (
            <SourceTreeNode key={`${root}:${child.path}`} node={child} root={root} reviewId={reviewId} openFile={openFile} level={level + 1} />
          ))}
        </div>
      )}
    </div>
  );
}

export default function SourceViewer() {
  const params = new URLSearchParams(window.location.search);
  const reviewId = params.get("review") || "";
  const initialPath = params.get("path") || "";
  const initialLine = Number(params.get("line")) || 1;
  const findingId = params.get("finding") || "";
  const [roots, setRoots] = useState([]);
  const [root, setRoot] = useState("auto");
  const [tree, setTree] = useState([]);
  const [file, setFile] = useState(null);
  const [findings, setFindings] = useState([]);
  const [error, setError] = useState("");
  const [mode, setMode] = useState("code");
  const [referencedOnly, setReferencedOnly] = useState(false);
  const lineRefs = useRef(new Map());

  useEffect(() => {
    applyStoredTheme();
    const media = window.matchMedia?.("(prefers-color-scheme: dark)");
    const onChange = () => applyStoredTheme();
    media?.addEventListener?.("change", onChange);
    const onStorage = (event) => { if (event.key === SETTINGS_KEY) applyStoredTheme(); };
    window.addEventListener("storage", onStorage);
    return () => {
      media?.removeEventListener?.("change", onChange);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const finding = useMemo(() => findings.find((item) => item.id === findingId) || null, [findings, findingId]);
  const diffRows = useMemo(() => splitRows(parseDiffRows(finding?.remediation?.diff || "")), [finding]);
  const referenced = useMemo(() => {
    const map = new Map();
    for (const item of findings) {
      for (const evidence of item.evidence || []) {
        if (!evidence.path || /^(?:https?:|android-scan\/|runtime:)/i.test(evidence.path)) continue;
        const key = `${evidence.path}:${evidence.line_start || 1}`;
        if (!map.has(key)) map.set(key, { path: evidence.path, line: evidence.line_start || 1, finding: item.id, title: item.title });
      }
    }
    return [...map.values()].slice(0, 300);
  }, [findings]);

  async function loadFile(filePath, line = 1, rootHint = root) {
    setError("");
    try {
      const data = await getSourceFile(reviewId, filePath, rootHint === "auto" ? undefined : rootHint, { line });
      const target = data.windowed
        ? Math.min(Math.max(Number(line) || 1, data.line_start || 1), data.line_end || data.line_start || 1)
        : line;
      setFile({ ...data, target_line: target });
      if (data.root && data.root !== root) {
        setRoot(data.root);
        const treeResult = await getSourceTree(reviewId, data.root, "");
        setTree(treeResult.entries || []);
      }
      const url = new URL(window.location.href);
      url.searchParams.set("path", data.path);
      url.searchParams.set("line", String(line));
      window.history.replaceState(null, "", url.toString());
    } catch (loadError) {
      setError(loadError.message || "Could not open the source file.");
    }
  }

  useEffect(() => {
    if (!reviewId) return;
    (async () => {
      try {
        const [rootList, findingData] = await Promise.all([
          getSourceRoots(reviewId),
          getFindings(reviewId).catch(() => null),
        ]);
        setRoots(rootList);
        setFindings(findingData?.document?.findings || []);
        let selectedRoot = rootList[0]?.id || "auto";
        let selectedPath = initialPath;
        if (initialPath) {
          const resolved = await resolveSourcePath(reviewId, initialPath);
          selectedRoot = resolved.root;
          selectedPath = resolved.path;
        }
        setRoot(selectedRoot);
        const treeResult = await getSourceTree(reviewId, selectedRoot, "");
        setTree(treeResult.entries || []);
        if (selectedPath) await loadFile(selectedPath, initialLine, selectedRoot);
      } catch (loadError) {
        setError(loadError.message || "Could not load the source viewer.");
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reviewId]);

  useEffect(() => {
    if (!file?.target_line) return;
    const node = lineRefs.current.get(Number(file.target_line));
    if (node) node.scrollIntoView({ block: "center", behavior: "smooth" });
  }, [file]);

  async function switchRoot(nextRoot) {
    setRoot(nextRoot);
    setFile(null);
    try {
      const result = await getSourceTree(reviewId, nextRoot, "");
      setTree(result.entries || []);
    } catch (treeError) {
      setError(treeError.message || "Could not load this source root.");
    }
  }

  const codeLines = file ? String(file.text || "").split(/\r?\n/) : [];

  return (
    <div className="source-viewer">
      <header className="source-viewer-head">
        <div>
          <div className="eyebrow">Source viewer</div>
          <h1>{file?.path || "Choose a source file"}</h1>
          <p className="note">{file ? `${file.line_count} lines · ${file.size} bytes · ${file.root_label}` : "Open a file from the tree or a referenced finding."}</p>
        </div>
        <div className="source-viewer-actions">
          <select value={root} onChange={(event) => switchRoot(event.target.value)}>
            {roots.map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
          </select>
          {finding?.remediation?.diff && (
            <div className="source-view-toggle">
              <button type="button" className={mode === "code" ? "active" : ""} onClick={() => setMode("code")}>Code</button>
              <button type="button" className={mode === "diff" ? "active" : ""} onClick={() => setMode("diff")}>Split diff</button>
            </div>
          )}
          <a className="secondary compact source-close" href="/">Back to review</a>
        </div>
      </header>
      {error && <div className="alert error">{error}</div>}

      <div className="source-viewer-layout">
        <aside className="source-sidebar">
          <label className="source-filter">
            <input type="checkbox" checked={referencedOnly} onChange={(event) => setReferencedOnly(event.target.checked)} />
            Referenced files only
          </label>
          {referencedOnly ? (
            <div className="source-referenced-list">
              {referenced.length === 0 && <p className="note">No referenced source files.</p>}
              {referenced.map((item) => (
                <button type="button" key={`${item.finding}-${item.path}-${item.line}`} className="source-referenced-row" onClick={() => loadFile(item.path, item.line, "auto")}>
                  <strong>{item.path}</strong>
                  <span>{item.finding} · line {item.line}</span>
                </button>
              ))}
            </div>
          ) : (
            <div className="source-tree">
              {tree.map((node) => <SourceTreeNode key={`${root}:${node.path}`} node={node} root={root} reviewId={reviewId} openFile={(path, line) => loadFile(path, line, root)} />)}
            </div>
          )}
        </aside>

        <main className="source-main">
          {!file && <div className="source-placeholder"><h2>No file selected</h2><p>Choose a file from the tree, or click a source path in a finding.</p></div>}
          {file?.windowed && (
            <div className="source-window-notice">
              <span>Showing lines {file.line_start}–{file.line_end} of {file.line_count} (large file preview).</span>
              <div className="source-window-actions">
                {file.line_start > 1 && (
                  <button type="button" onClick={() => loadFile(file.path, Math.max(1, file.line_start - (file.window_context || 400)), file.root)}>Earlier lines</button>
                )}
                {file.line_end < file.line_count && (
                  <button type="button" onClick={() => loadFile(file.path, Math.min(file.line_count, file.line_end + (file.window_context || 400)), file.root)}>Later lines</button>
                )}
              </div>
            </div>
          )}
          {file && mode === "code" && (
            <div className="source-code-wrap">
              <div className="source-code-header"><span>{file.path}</span><span>{file.language}</span></div>
              <pre className="source-code"><code>
                {codeLines.map((line, index) => {
                  const number = index + (file.line_start || 1);
                  const target = number === Number(file.target_line);
                  return (
                    <div key={number} ref={(node) => { if (node) lineRefs.current.set(number, node); }} className={`source-line${target ? " is-target" : ""}`}>
                      <span className="source-line-number">{number}</span>
                      <span className="source-line-text" dangerouslySetInnerHTML={{ __html: highlightLine(line, file.language) }} />
                    </div>
                  );
                })}
              </code></pre>
            </div>
          )}
          {file && mode === "diff" && finding?.remediation?.diff && (
            <div className="source-diff-wrap">
              <div className="source-code-header"><span>Vulnerable code</span><span>Proposed change</span></div>
              <div className="source-diff">
                {diffRows.map((row, index) => row.meta ? (
                  <div className="source-diff-meta" key={index}>{row.meta.text}</div>
                ) : (
                  <div className="source-diff-row" key={index}>
                    <div className={`source-diff-cell ${row.left?.type === "del" ? "is-del" : row.left ? "is-context" : "is-empty"}`}>
                      <span className="source-line-number">{row.left?.oldLine || ""}</span>
                      <span className="source-line-text" dangerouslySetInnerHTML={{ __html: highlightLine(row.left?.text || "", file.language) }} />
                    </div>
                    <div className={`source-diff-cell ${row.right?.type === "add" ? "is-add" : row.right ? "is-context" : "is-empty"}`}>
                      <span className="source-line-number">{row.right?.newLine || ""}</span>
                      <span className="source-line-text" dangerouslySetInnerHTML={{ __html: highlightLine(row.right?.text || "", file.language) }} />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
