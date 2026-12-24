import { useEffect, useMemo, useRef, useState } from "react";
import { HELP_SECTIONS } from "./helpContent.js";
import "./help.css";

function blockText(block) {
  if (!block) return "";
  if (block.type === "table") {
    return [block.headers, ...(block.rows || [])].flat().join(" ");
  }
  if (Array.isArray(block.items)) return block.items.join(" ");
  return block.text || "";
}

function sectionText(section) {
  return [section.title, section.keywords, ...(section.blocks || []).map(blockText)].join(" ").toLowerCase();
}

function Block({ block }) {
  if (!block) return null;
  if (block.type === "h") return <h4>{block.text}</h4>;
  if (block.type === "p") return <p>{block.text}</p>;
  if (block.type === "note") return <p className="help-note">{block.text}</p>;
  if (block.type === "ul") {
    return (
      <ul>
        {block.items.map((item, index) => <li key={index}>{item}</li>)}
      </ul>
    );
  }
  if (block.type === "steps") {
    return (
      <ol>
        {block.items.map((item, index) => <li key={index}>{item}</li>)}
      </ol>
    );
  }
  if (block.type === "code") return <pre>{block.text}</pre>;
  if (block.type === "table") {
    return (
      <div className="help-table-wrap">
        <table className="help-table">
          <thead><tr>{block.headers.map((header) => <th key={header}>{header}</th>)}</tr></thead>
          <tbody>
            {block.rows.map((row, index) => (
              <tr key={index}>{row.map((cell, cellIndex) => <td key={cellIndex}>{cell}</td>)}</tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }
  return null;
}

export default function HelpPage({ onClose }) {
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(HELP_SECTIONS[0]?.id || "");
  const contentRef = useRef(null);
  const searchRef = useRef(null);

  useEffect(() => {
    const onKey = (event) => {
      if (event.key === "Escape") onClose();
      if (event.key === "/" && document.activeElement?.tagName !== "INPUT") {
        event.preventDefault();
        searchRef.current?.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);

  const sections = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return HELP_SECTIONS;
    return HELP_SECTIONS.filter((section) => sectionText(section).includes(needle));
  }, [query]);

  function goTo(section) {
    setActive(section.id);
    const node = document.getElementById(`help-${section.id}`);
    node?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  return (
    <div className="help-overlay" role="dialog" aria-modal="true" aria-labelledby="help-title">
      <div className="help-shell">
        <header className="help-head">
          <div>
            <div className="eyebrow">HelioScan</div>
            <h2 id="help-title">Help</h2>
          </div>
          <div className="help-search">
            <input
              ref={searchRef}
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search help…"
              aria-label="Search help"
            />
          </div>
          <button type="button" className="ghost compact" onClick={onClose}>Close</button>
        </header>
        <div className="help-body">
          <nav className="help-toc" aria-label="Help sections">
            {HELP_SECTIONS.map((section) => (
              <button
                key={section.id}
                type="button"
                className={active === section.id ? "active" : ""}
                onClick={() => goTo(section)}
              >
                {section.title}
              </button>
            ))}
          </nav>
          <div className="help-content" ref={contentRef}>
            {!sections.length && <p className="help-empty">No help matches “{query}”.</p>}
            {sections.map((section) => (
              <section key={section.id} id={`help-${section.id}`} className="help-section">
                <h3>{section.title}</h3>
                {(section.blocks || []).map((block, index) => <Block key={index} block={block} />)}
              </section>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
