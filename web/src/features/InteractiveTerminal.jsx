import React, { useEffect, useRef, useState } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";

const BANNER_LINES = [
  "  ██╗  ██╗███████╗██╗     ██╗ ██████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗",
  "  ██║  ██║██╔════╝██║     ██║██╔═══██╗   ██╔════╝██╔════╝██╔══██╗████╗  ██║",
  "  ███████║█████╗  ██║     ██║██║   ██║   ███████╗██║     ███████║██╔██╗ ██║",
  "  ██╔══██║██╔══╝  ██║     ██║██║   ██║   ╚════██║██║     ██╔══██║██║╚██╗██║",
  "  ██║  ██║███████╗███████╗██║╚██████╔╝   ███████║╚██████╗██║  ██║██║ ╚████║",
  "  ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝ ╚═════╝    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝",
];

// Narrow terminals (phones) get a compact banner that fits without wrapping.
const COMPACT_BANNER_LINES = [
  "  +--------------------------------+",
  "  |    H E L I O   S C A N         |",
  "  +--------------------------------+",
];

function writeWelcomeBanner(term) {
  const narrow = Number(term.cols) > 0 && Number(term.cols) < 72;
  const lines = narrow ? COMPACT_BANNER_LINES : BANNER_LINES;
  term.writeln("");
  for (const line of lines) {
    term.writeln(`\x1b[1;38;2;103;232;249m${line}\x1b[0m`);
  }
  const tagline = narrow
    ? "  Interactive Security Terminal · Scoped"
    : "       Interactive Security Terminal  ·  Scope-locked workspace";
  const ruleLength = narrow ? Math.max(12, Math.min(56, Number(term.cols) - 4)) : 65;
  term.writeln(`\x1b[38;2;96;165;250m${tagline}\x1b[0m`);
  term.writeln(`\x1b[38;2;100;116;139m${narrow ? "  " : "       "}${"─".repeat(ruleLength)}\x1b[0m`);
  term.writeln("");
}

function decodeBase64(base64) {
  const binary = atob(String(base64 || ""));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

function TerminalSurface({ scope, scopeId }) {
  const hostRef = useRef(null);
  const termRef = useRef(null);
  const fitRef = useRef(null);
  const wsRef = useRef(null);
  const reconnectRef = useRef(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return undefined;
    mountedRef.current = true;
    const term = new Terminal({
      cursorBlink: true,
      cursorStyle: "block",
      convertEol: false,
      scrollback: 5000,
      fontSize: 13,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace",
      theme: {
        background: "#0b0f17",
        foreground: "#dbe4f0",
        cursor: "#7dd3fc",
        cursorAccent: "#0b0f17",
        selectionBackground: "rgba(96, 165, 250, 0.35)",
        black: "#0b0f17",
        red: "#fb7185",
        green: "#4ade80",
        yellow: "#facc15",
        blue: "#60a5fa",
        magenta: "#c084fc",
        cyan: "#22d3ee",
        white: "#dbe4f0",
        brightBlack: "#64748b",
        brightRed: "#fda4af",
        brightGreen: "#86efac",
        brightYellow: "#fde047",
        brightBlue: "#93c5fd",
        brightMagenta: "#d8b4fe",
        brightCyan: "#67e8f9",
        brightWhite: "#f8fafc",
      },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(host);
    termRef.current = term;
    fitRef.current = fit;

    const resize = () => {
      try {
        fit.fit();
        if (wsRef.current?.readyState === WebSocket.OPEN) {
          wsRef.current.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
        }
      } catch { /* hidden or zero-size host */ }
    };
    const observer = new ResizeObserver(resize);
    observer.observe(host);
    window.addEventListener("resize", resize);
    window.visualViewport?.addEventListener("resize", resize);
    setTimeout(resize, 40);
    term.onData((data) => {
      if (wsRef.current?.readyState === WebSocket.OPEN) {
        wsRef.current.send(JSON.stringify({ type: "input", data }));
      }
    });

    let closedByServer = false;
    const connect = (attempt = 0) => {
      if (!mountedRef.current) return;
      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const url = `${protocol}//${window.location.host}/api/terminal/ws?scope=${encodeURIComponent(scope)}&id=${encodeURIComponent(scopeId)}`;
      let ws;
      try { ws = new WebSocket(url); } catch (error) {
        term.writeln(`\r\n\x1b[31mTerminal connection failed: ${String(error?.message || error)}\x1b[0m`);
        return;
      }
      wsRef.current = ws;
      ws.onopen = () => {
        if (!mountedRef.current) return;
        resize();
      };
      ws.onmessage = (event) => {
        let payload;
        try { payload = JSON.parse(String(event.data || "")); } catch { return; }
        if (payload?.type === "ready") {
          term.reset();
          writeWelcomeBanner(term);
          // Avoid forcing the on-screen keyboard open on touch devices; the
          // user can tap the terminal to focus it when they want to type.
          if (!window.matchMedia?.("(pointer: coarse)")?.matches) {
            setTimeout(() => { try { term.focus(); } catch { /* ignore */ } }, 0);
          }
        } else if (payload?.type === "output" && payload.data) {
          try { term.write(decodeBase64(payload.data)); } catch { /* ignore malformed chunk */ }
        } else if (payload?.type === "exit") {
          closedByServer = true;
          term.writeln(`\r\n\x1b[90m[terminal exited${Number.isFinite(Number(payload.code)) ? ` with code ${payload.code}` : ""}]\x1b[0m`);
        } else if (payload?.type === "closed") {
          closedByServer = true;
          term.writeln("\r\n\x1b[90m[terminal session ended]\x1b[0m");
        } else if (payload?.type === "error") {
          term.writeln(`\r\n\x1b[31m${String(payload.message || "Terminal error")}\x1b[0m`);
        }
      };
      ws.onerror = () => {
        if (!mountedRef.current || closedByServer) return;
      };
      ws.onclose = () => {
        if (wsRef.current === ws) wsRef.current = null;
        if (!mountedRef.current || closedByServer) return;
        const nextAttempt = Math.min(attempt + 1, 8);
        clearTimeout(reconnectRef.current);
        reconnectRef.current = setTimeout(() => connect(nextAttempt), Math.min(5000, 600 * nextAttempt));
      };
    };
    connect();

    return () => {
      mountedRef.current = false;
      clearTimeout(reconnectRef.current);
      observer.disconnect();
      window.removeEventListener("resize", resize);
      window.visualViewport?.removeEventListener("resize", resize);
      try { wsRef.current?.close(1000, "unmount"); } catch { /* ignore */ }
      wsRef.current = null;
      try { term.dispose(); } catch { /* ignore */ }
      termRef.current = null;
      fitRef.current = null;
    };
  }, [scope, scopeId]);

  return <div ref={hostRef} className="interactive-terminal-surface" />;
}

export default function InteractiveTerminal({
  scope,
  scopeId,
  defaultMinimized = true,
}) {
  const [minimized, setMinimized] = useState(Boolean(defaultMinimized));

  return (
    <section className={`project-terminal${minimized ? " minimized" : " open"}`}>
      {!minimized && (
        <div className="project-terminal-body">
          <TerminalSurface scope={scope} scopeId={scopeId} />
        </div>
      )}
      <button
        type="button"
        className={`project-terminal-toggle${minimized ? "" : " is-open"}`}
        aria-label={minimized ? "Open terminal" : "Collapse terminal"}
        aria-expanded={!minimized}
        title={minimized ? "Open terminal" : "Collapse terminal"}
        onClick={() => setMinimized((value) => !value)}
      >
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M5 15l7-7 7 7" />
        </svg>
      </button>
    </section>
  );
}
