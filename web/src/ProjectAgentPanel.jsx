import { useEffect, useRef, useState } from "react";
import { getProjectAgent, resetProjectAgent, sendProjectAgentMessage } from "./api.js";

function actionLabel(action) {
  if (!action || typeof action !== "object") return "Change";
  if (action.type === "update_finding") return `Update ${action.finding_id || "finding"}`;
  if (action.type === "set_finding_false_positive") return `${action.false_positive ? "Mark" : "Restore"} ${action.finding_id || "finding"}`;
  if (action.type === "add_finding_evidence") return `Add evidence to ${action.finding_id || "finding"}`;
  if (action.type === "update_project") return "Update project settings";
  if (action.type === "update_review_context") return "Update review context";
  if (action.type === "run_verification") return action.finding_ids?.length ? `Verify ${action.finding_ids.join(", ")}` : "Run full dynamic verification";
  if (action.type === "run_android_scan") return action.modules?.length ? `Run Android check${action.modules.length === 1 ? "" : "s"}: ${action.modules.join(", ")}` : "Run full Android scan";
  if (action.type === "run_web_scan") return action.modules?.length ? `Run web check${action.modules.length === 1 ? "" : "s"}: ${action.modules.join(", ")}` : "Run full web scan";
  if (action.type === "restart_review") return `Restart review ${String(action.review_id || "").slice(0, 8)}`;
  return String(action.type || "change").replace(/_/g, " ");
}

function actionDetail(action) {
  if (!action || typeof action !== "object") return "";
  if (action.fields) return JSON.stringify(action.fields);
  if (action.false_positive !== undefined) return action.reason || "";
  if (action.notes) return action.notes.join("; ");
  if (action.context_note) return action.context_note;
  if (action.type === "run_verification") return `${action.target || "Review target"} · ${action.finding_ids?.length ? `${action.finding_ids.length} selected finding(s)` : "all runnable PoCs"}${action.allow_state_changing ? " · state-changing probes" : ""}`;
  if (action.type === "run_android_scan") return `${action.modules?.length ? `${action.modules.length} selected module(s)` : "all modules"} · ${action.device_mode || "emulator"}${action.api_level ? ` API ${action.api_level}` : ""}${action.allow_state_changing ? " · state-changing probes" : ""}`;
  if (action.type === "run_web_scan") return `${action.target || "Target URL"} · ${action.modules?.length ? `${action.modules.length} selected module(s)` : "all modules"}${action.allow_state_changing ? " · state-changing probes" : ""}`;
  if (action.type === "restart_review") return "Queues a new scan from the retained upload and replaces the current derived results.";
  return "";
}

function titleCase(value) {
  return String(value || "").replace(/_/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function PromptButton({ children, onClick }) {
  return (
    <button type="button" className="agent-prompt" onClick={onClick}>
      <span>{children}</span>
      <span className="agent-prompt-arrow" aria-hidden="true">→</span>
    </button>
  );
}

export default function ProjectAgentPanel({ review, onRefresh, onNotify }) {
  const projectId = review?.project_id || null;
  const [state, setState] = useState(null);
  const [message, setMessage] = useState("");
  const [allowChanges, setAllowChanges] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const endRef = useRef(null);

  useEffect(() => {
    let active = true;
    if (!projectId) {
      setState(null);
      return () => { active = false; };
    }
    setError("");
    getProjectAgent(projectId, review.id)
      .then((next) => { if (active) setState(next); })
      .catch((loadError) => { if (active) setError(loadError.message || "Could not load the project agent."); });
    return () => { active = false; };
  }, [projectId, review.id]);

  useEffect(() => {
    endRef.current?.scrollIntoView?.({ block: "nearest" });
  }, [state?.conversation?.messages?.length, busy]);

  async function submit(event) {
    event.preventDefault();
    const text = message.trim();
    if (!text || !projectId || busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    const pendingAt = new Date().toISOString();
    setState((current) => {
      const conversation = current?.conversation || { messages: [] };
      return {
        ...(current || {}),
        conversation: {
          ...conversation,
          messages: [
            ...(Array.isArray(conversation.messages) ? conversation.messages : []),
            { role: "user", content: text, at: pendingAt, focus_review_id: review.id, pending: true },
          ],
        },
      };
    });
    setMessage("");
    try {
      const result = await sendProjectAgentMessage(projectId, {
        message: text,
        apply: allowChanges && Boolean(state?.can_apply),
        review_id: review.id,
      });
      setState((current) => ({
        ...(current || {}),
        conversation: result.conversation,
        can_apply: result.can_apply,
        project: current?.project || state?.project,
        reviews: current?.reviews || state?.reviews,
      }));
      if (result.applied?.length) {
        setNotice(`${result.applied.length} change${result.applied.length === 1 ? "" : "s"} applied.`);
        onRefresh?.();
      } else if (result.actions?.length) {
        setNotice("Changes proposed. Enable “Allow changes” to apply them.");
      }
      if (result.errors?.length) setError(result.errors.join(" "));
    } catch (sendError) {
      setError(sendError.message || "The project agent could not answer.");
    } finally {
      setBusy(false);
    }
  }

  async function reset() {
    if (!projectId || busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const next = await resetProjectAgent(projectId);
      setState(next);
    } catch (resetError) {
      setError(resetError.message || "Could not reset the conversation.");
    } finally {
      setBusy(false);
    }
  }

  if (!projectId) {
    return (
      <section className="panel project-agent">
        <div className="agent-empty-panel">
          <span className="agent-mark large">PA</span>
          <h3>Project agent</h3>
          <p className="note">This review is not attached to a project, so the project agent is unavailable.</p>
        </div>
      </section>
    );
  }

  const messages = state?.conversation?.messages || [];
  const canApply = Boolean(state?.can_apply);
  const provider = state?.project?.ai_provider || "Platform default";
  const model = state?.project?.ai_model || "Platform default";
  const hasMessages = messages.length > 0;

  return (
    <section className="panel project-agent">
      <header className="agent-header">
        <div className="agent-identity">
          <span className="agent-mark">PA</span>
          <div>
            <h3>Project agent</h3>
            <div className="agent-meta">
              <span className={`agent-chip${provider === "Platform default" ? " muted" : ""}`}>{provider}</span>
              <span className="agent-chip muted">{model}</span>
              <span className="agent-chip muted">Project scoped</span>
            </div>
          </div>
        </div>
        <button type="button" className="secondary compact agent-reset" onClick={reset} disabled={busy || !hasMessages}>
          Reset conversation
        </button>
      </header>

      <div className="agent-intro">
        <span className="agent-intro-icon" aria-hidden="true">i</span>
        <p>
          Ask about findings, checks, proof-of-concept status, scans, remediation, or next steps.
          The agent only sees this project. {canApply
            ? "Enable “Allow changes” when you want it to apply a proposed change."
            : "Your role can review proposed changes, but cannot apply them."}
        </p>
      </div>

      {(error || notice) && (
        <div className={`agent-alert ${error ? "error" : "info"}`} role={error ? "alert" : "status"}>
          {error || notice}
        </div>
      )}

      <div className="agent-thread">
        {!hasMessages && !busy && (
          <div className="agent-empty">
            <div className="agent-empty-head">
              <span className="agent-mark large">PA</span>
              <div>
                <h4>What should we look at?</h4>
                <p>Start with a finding, a check, a proof of concept, or the next decision for this project.</p>
              </div>
            </div>
            <div className="agent-prompts">
              <PromptButton onClick={() => setMessage("Summarize the highest-risk findings and what I should do next.")}>
                Summarize the highest-risk findings
              </PromptButton>
              <PromptButton onClick={() => setMessage("Which findings have weak evidence or need validation?")}>
                Find the findings that need validation
              </PromptButton>
              <PromptButton onClick={() => setMessage("Are the proofs of concept ready to run, and what do they need?")}>
                Review proof-of-concept status
              </PromptButton>
              <PromptButton onClick={() => setMessage("List the dynamic verification and dynamic scan checks you can run, including finding and module IDs.")}>
                List runnable checks
              </PromptButton>
              <PromptButton onClick={() => setMessage("What are the next steps for this project?")}>
                Recommend the next steps
              </PromptButton>
            </div>
          </div>
        )}

        {messages.map((entry, index) => {
          const role = entry.role === "user" ? "user" : "assistant";
          return (
            <article className={`agent-bubble ${role}`} key={`${entry.at || index}-${index}`}>
              <span className="agent-avatar" aria-hidden="true">{role === "user" ? "You" : "PA"}</span>
              <div className="agent-bubble-body">
                <header className="agent-bubble-head">
                  <strong>{role === "user" ? "You" : "Project agent"}</strong>
                  {entry.at && <time dateTime={entry.at}>{new Date(entry.at).toLocaleString()}</time>}
                </header>
                <div className="agent-copy">{entry.content}</div>

                {Array.isArray(entry.investigations) && entry.investigations.length > 0 && (
                  <div className="agent-subsection">
                    <h5>Checks run</h5>
                    <div className="agent-checks">
                      {entry.investigations.map((item, investigationIndex) => (
                        <div className={`agent-check${item.applied ? " applied" : ""}${item.error ? " error" : ""}`} key={`${index}-investigation-${investigationIndex}`}>
                          <span className="agent-check-title">
                            {titleCase(item.type)}{item.finding_id ? ` · ${item.finding_id}` : ""}
                          </span>
                          <span className="agent-check-note">{item.summary}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {Array.isArray(entry.actions) && entry.actions.length > 0 && (
                  <div className="agent-subsection">
                    <h5>{entry.applied_on_request ? "Requested changes" : "Proposed changes"}</h5>
                    <div className="agent-actions">
                      {entry.actions.map((action, actionIndex) => (
                        <div className="agent-action-card" key={`${index}-${actionIndex}`}>
                          <strong>{actionLabel(action)}</strong>
                          {actionDetail(action) && <code>{actionDetail(action).slice(0, 600)}</code>}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {Array.isArray(entry.applied) && entry.applied.length > 0 && (
                  <div className="agent-subsection applied">
                    <h5>Applied</h5>
                    <ul className="agent-plain-list">
                      {entry.applied.map((item, appliedIndex) => <li key={`${index}-applied-${appliedIndex}`}>{item.summary || actionLabel(item)}</li>)}
                    </ul>
                  </div>
                )}

                {Array.isArray(entry.errors) && entry.errors.length > 0 && (
                  <div className="agent-subsection error">
                    <h5>Needs attention</h5>
                    <ul className="agent-plain-list">
                      {entry.errors.map((item, errorIndex) => <li key={`${index}-error-${errorIndex}`}>{item}</li>)}
                    </ul>
                  </div>
                )}
              </div>
            </article>
          );
        })}

        {busy && (
          <article className="agent-bubble assistant thinking">
            <span className="agent-avatar" aria-hidden="true">PA</span>
            <div className="agent-bubble-body">
              <header className="agent-bubble-head"><strong>Project agent</strong><span>Working</span></header>
              <div className="agent-typing" aria-label="Thinking"><i /><i /><i /></div>
            </div>
          </article>
        )}
        <div ref={endRef} />
      </div>

      <form className="agent-composer" onSubmit={submit}>
        <div className="agent-input-wrap">
          <textarea
            value={message}
            maxLength={4000}
            disabled={busy}
            rows={3}
            placeholder="Ask about a finding, scan, proof of concept, remediation, or request a change…"
            onChange={(event) => setMessage(event.target.value)}
          />
          <div className="agent-input-footer">
            <label className={`agent-permission${canApply ? "" : " disabled"}`}>
              <input
                type="checkbox"
                checked={allowChanges}
                disabled={busy || !canApply}
                onChange={(event) => setAllowChanges(event.target.checked)}
              />
              <span>
                <strong>Allow changes</strong>
                <small>{canApply ? "Apply proposed changes to this project." : "Requires project owner or admin access."}</small>
              </span>
            </label>
            <div className="agent-send">
              <span className="note">{message.length}/4000</span>
              <button type="submit" className="primary" disabled={busy || !message.trim()}>
                {busy ? "Working…" : "Send"}
              </button>
            </div>
          </div>
        </div>
      </form>
    </section>
  );
}
