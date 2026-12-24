import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { config, reviewDir } from "../../config.js";
import { recordAudit } from "../../accounts.js";
import { store } from "../../store.js";
import { renderHtmlReport } from "../../review/report.js";
import { archiveRun } from "../../review/run-history.js";
import { buildWebSuite, applyWebScanResults, webScanSummary, webScanReport, WEB_SUITE_CATALOG, webCoverageSummary } from "../../dynamic/web-suite.js";
import { runWebSuite, cancelWebSuite, webRunnerConfigured, webRunnerStatus, startWebProxy, stopWebProxy, webProxyStatus, webProxyFlows, clearWebProxyFlows, replayWebProxy, webProxyCa } from "../../dynamic/web-runner.js";
import { webStaticHints, iosStaticHints } from "../../review/dynamic-hints.js";
import { webScanQueue } from "../../dynamic/web-scan-controller.js";
import { ingestReviewFindings } from "../../library.js";
import {
  sanitizeRuntimeValue, readFindingsDocument, readReviewContext, rewriteFindings, activeCounts,
} from "./route-helpers.js";

export function registerWebScanDeleteRoute(router, api) {
  const { accessibleReview, reviewPayload, canManageReview } = api;
  router.delete("/:id/web-scan", (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can remove web scan results." });
    }
    if (["queued", "running", "paused"].includes(review.web_scan?.status) || webScanQueue.has(review.id)) {
      return res.status(409).json({ error: "Stop the web scan before removing its results." });
    }
    if (!review.web_scan) {
      return res.status(404).json({ error: "No web scan results were found." });
    }
    rewriteFindings(review, (document) => {
      let changed = false;
      const kept = [];
      for (const finding of Array.isArray(document.findings) ? document.findings : []) {
        if (finding.source === "web_scan") {
          changed = true;
          continue;
        }
        if (finding.dynamic_validation?.kind === "web_scan") {
          delete finding.dynamic_validation;
          changed = true;
        }
        kept.push(finding);
      }
      document.findings = kept;
      return changed;
    });
    store.update(review.id, { web_scan: null });
    store.log(review.id, "info", "Web scan results removed.");
    recordAudit({
      orgId: review.org_id || req.user.org_id || null,
      actorId: req.user.id,
      action: "web_scan.clear",
      targetType: "review",
      targetId: review.id,
      ip: req.ip || req.socket?.remoteAddress || null,
    });
    return res.json({ review: reviewPayload(store.get(review.id)) });
  });
}

export function registerWebScanRoutes(router, api) {
  const { accessibleReview, reviewPayload, canManageReview, webScanAborts } = api;
  function publicProxy(proxy, req) {
    if (!proxy) return { running: false };
    const host = String(req.hostname || "").replace(/^\[|\]$/g, "") || (() => {
      try { return new URL(config.publicBaseUrl).hostname; } catch { return "127.0.0.1"; }
    })();
    return {
      ...proxy,
      host,
      proxy_url: proxy.port ? `${host}:${proxy.port}` : null,
      ca_url: proxy.running ? `/api/reviews/${encodeURIComponent(req.params.id)}/web-proxy/ca` : null,
    };
  }
  
  router.get("/:id/web-proxy", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    try {
      const data = await webProxyStatus(review.id);
      return res.json({ proxy: publicProxy(data.proxy, req) });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/web-proxy/start", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can start the web proxy." });
    try {
      const data = await startWebProxy(review.id);
      recordAudit({ orgId: review.org_id || req.user.org_id || null, actorId: req.user.id, action: "web_proxy.start", targetType: "review", targetId: review.id, metadata: { port: data.proxy?.port || null }, ip: req.ip || req.socket?.remoteAddress || null });
      return res.json({ proxy: publicProxy(data.proxy, req) });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/web-proxy/stop", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can stop the web proxy." });
    try {
      const data = await stopWebProxy(review.id);
      recordAudit({ orgId: review.org_id || req.user.org_id || null, actorId: req.user.id, action: "web_proxy.stop", targetType: "review", targetId: review.id, metadata: {}, ip: req.ip || req.socket?.remoteAddress || null });
      return res.json({ proxy: publicProxy(data.proxy, req) });
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.get("/:id/web-proxy/flows", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    try {
      const data = await webProxyFlows(review.id, req.query.limit);
      return res.json(data);
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.delete("/:id/web-proxy/flows", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can clear web proxy flows." });
    try {
      return res.json(await clearWebProxyFlows(review.id));
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/web-proxy/replay", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    try {
      return res.json(await replayWebProxy(review.id, req.body || {}));
    } catch (error) {
      return res.status(error.status || 502).json({ error: String(error?.message || error) });
    }
  });
  
  router.get("/:id/web-proxy/ca", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    try {
      const pem = await webProxyCa(review.id);
      res.setHeader("Content-Type", "application/x-pem-file");
      res.setHeader("Content-Disposition", 'attachment; filename="helio-scan-web-proxy-ca.pem"');
      res.setHeader("Cache-Control", "no-store");
      return res.send(pem);
    } catch (error) {
      return res.status(error.status || 404).json({ error: String(error?.message || error) });
    }
  });
  router.get("/:id/web-scan", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    try {
      return res.json({
        web_scan: review.web_scan || null,
        runner: await webRunnerStatus(),
        catalog: WEB_SUITE_CATALOG,
        coverage: webCoverageSummary(WEB_SUITE_CATALOG),
      });
    } catch (error) {
      return res.status(500).json({ error: String(error?.message || error) });
    }
  });
  
  router.post("/:id/web-scan", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) {
      return res.status(403).json({ error: "Only the project owner or an administrator can start a web scan." });
    }
    if (review.status !== "completed") {
      return res.status(409).json({ error: "Web scanning requires a completed review." });
    }
    const activeWebScan = ["queued", "running", "paused"].includes(review.web_scan?.status);
    if (webScanQueue.has(review.id) || (activeWebScan && !review.web_scan?.cancel_requested)) {
      return res.status(409).json({ error: "A web scan is already running for this review." });
    }
    if (req.body?.authorization !== true) {
      return res.status(400).json({ error: "Confirm that you are authorized to test the target." });
    }
    if (!webRunnerConfigured()) {
      return res.status(503).json({ error: "The web scanning runner is not configured. Start the web-runner service." });
    }
    const auth = req.body?.auth && typeof req.body.auth === "object" ? req.body.auth : {};
    const clientAllowedHosts = config.webScanAllowClientHosts && Array.isArray(req.body?.allowed_hosts)
      ? req.body.allowed_hosts.map((item) => String(item || "").trim()).filter(Boolean)
      : [];
    const allowedHosts = [
      ...(config.webScanAllowedHosts ? config.webScanAllowedHosts.split(",") : []),
      ...clientAllowedHosts,
    ].map((item) => String(item || "").trim()).filter(Boolean);
    let plan;
    try {
      const reviewContext = readReviewContext(review) || {};
      const reviewDocument = readFindingsDocument(review)?.document || null;
      const staticHints = review.partial?.ios
        ? iosStaticHints({ context: reviewContext, document: reviewDocument }).web
        : webStaticHints({ context: reviewContext, document: reviewDocument });
      plan = buildWebSuite({
        target: req.body?.target,
        requested: req.body?.modules,
        auth,
        allowStateChanging: req.body?.allow_state_changing !== false,
        allowedHosts,
        maxRequests: req.body?.max_requests || config.webScanMaxRequests,
        staticHints,
      });
    } catch (error) {
      return res.status(error?.status || 400).json({ error: String(error?.message || error) });
    }
    if (clientAllowedHosts.length) {
      store.log(review.id, "warn", `Web scan allowlist includes ${clientAllowedHosts.length} client-supplied host(s).`);
      recordAudit({
        orgId: review.org_id || req.user.org_id || null,
        actorId: req.user.id,
        action: "web_scan.allowed_hosts",
        targetType: "review",
        targetId: review.id,
        metadata: { hosts: clientAllowedHosts.slice(0, 20), client_supplied: true },
        ip: req.ip || req.socket?.remoteAddress || null,
      });
    }
    if (config.webScanInsecureTls) {
      store.log(review.id, "warn", "Web scan TLS certificate validation is disabled (WEB_SCAN_INSECURE_TLS=true).");
    }
    const startedAt = new Date().toISOString();
    let runnerRunId = crypto.randomUUID();
    const authLogin = auth.login && typeof auth.login === "object" ? auth.login : {};
    let runModules = plan.modules.map((module) => ({ ...module, status: "queued", reason: null, observations: [], findings: [] }));
    const state = {
      status: "queued",
      runner_run_id: runnerRunId,
      target: plan.target.href,
      auth_mode: auth.mode || (auth.headers && Object.keys(auth.headers).length ? "headers" : "none"),
      auth_login_url: authLogin.url || null,
      auth_username: authLogin.username || null,
      auth_username_field: authLogin.usernameField || null,
      auth_password_field: authLogin.passwordField || null,
      auth_content_type: authLogin.contentType || null,
      allow_state_changing: plan.allowStateChanging,
      allowed_hosts: plan.allowedHosts,
      static_hints: plan.staticHints,
      max_requests: plan.maxRequests,
      started_at: startedAt,
      completed_at: null,
      counts: webScanSummary(runModules),
      progress: { total: runModules.length, completed: 0, current: null },
      modules: runModules,
      coverage: webScanReport(runModules, plan.target.href).wstg,
      owasp_coverage: webScanReport(runModules, plan.target.href).owasp,
      error: null,
      cancel_requested: false,
      pause_requested: false,
      restart_requested: false,
    };
    const archivedWeb = archiveRun({ store, review, type: "web_scan" });
    if (archivedWeb) store.log(review.id, "info", "Previous web scan moved to run history.");
    store.update(review.id, { web_scan: state });
    webScanQueue.add(review.id);
    const controller = new AbortController();
    webScanAborts.set(review.id, controller);
    res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  
    void (async () => {
      const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
      let index = 0;
      try {
        while (index < runModules.length) {
          let live = store.get(review.id)?.web_scan;
          if (!live) return;
          if (live.cancel_requested) {
            const completedAt = new Date().toISOString();
            store.update(review.id, {
              web_scan: {
                ...live,
                status: "cancelled",
                completed_at: completedAt,
                progress: { ...(live.progress || {}), current: null },
                error: "Web scan cancelled.",
                cancel_requested: false,
              },
            });
            store.log(review.id, "warn", "Web scan cancelled.");
            return;
          }
          if (live.restart_requested) {
            const currentReview = store.get(review.id) || review;
            const archivedWebRestart = archiveRun({ store, review: currentReview, type: "web_scan" });
            if (archivedWebRestart) store.log(review.id, "info", "Previous web scan moved to run history.");
            runnerRunId = crypto.randomUUID();
            runModules = plan.modules.map((module) => ({ ...module, status: "queued", reason: null, observations: [], findings: [] }));
            index = 0;
            store.update(review.id, {
              web_scan: {
                ...live,
                status: "running",
                runner_run_id: runnerRunId,
                modules: runModules,
                counts: webScanSummary(runModules),
                progress: { total: runModules.length, completed: 0, current: null },
                restart_requested: false,
                error: null,
              },
            });
            continue;
          }
          if (live.pause_requested) {
            if (live.status !== "paused") {
              store.update(review.id, { web_scan: { ...live, status: "paused" } });
              store.log(review.id, "info", "Web scan paused.");
            }
            await sleep(1000);
            continue;
          }
          const module = runModules[index];
          live = store.get(review.id)?.web_scan || live;
          store.update(review.id, {
            web_scan: {
              ...live,
              status: "running",
              progress: { total: runModules.length, completed: index, current: { id: module.id, label: module.label } },
            },
          });
          store.log(review.id, "info", `Web scan module starting: ${module.label}.`);
          const result = await runWebSuite({
            target: plan.target.href,
            modules: [module.id],
            auth: plan.auth,
            allow_state_changing: plan.allowStateChanging,
            allowed_hosts: plan.allowedHosts,
            max_requests: plan.maxRequests,
            static_hints: plan.staticHints,
          }, { signal: controller.signal, timeoutMs: config.webScanTimeoutMs, runId: runnerRunId });
          const moduleResult = (result.modules || [])[0] || {
            id: module.id,
            label: module.label,
            status: "failed",
            reason: result.reason || "The web runner returned no module result.",
            observations: [],
            findings: [],
          };
          sanitizeRuntimeValue(moduleResult);
          moduleResult.id = module.id;
          moduleResult.label = module.label;
          moduleResult.wstg = module.wstg || moduleResult.wstg || [];
          moduleResult.owasp = module.owasp || moduleResult.owasp || [];
          moduleResult.safety = module.safety;
          runModules[index] = moduleResult;
          const counts = webScanSummary(runModules);
          const coverage = webScanReport(runModules, plan.target.href);
          const liveAfter = store.get(review.id)?.web_scan || live;
          store.update(review.id, {
            web_scan: {
              ...liveAfter,
              status: "running",
              modules: [...runModules],
              counts,
              progress: { total: runModules.length, completed: index + 1, current: null },
              coverage: coverage.wstg,
              owasp_coverage: coverage.owasp,
            },
          });
          store.log(review.id, moduleResult.status === "failed" ? "warn" : "info", `Web scan module ${moduleResult.label}: ${moduleResult.status} — ${moduleResult.reason || "no reason"}`);
          index += 1;
        }
        const completedAt = new Date().toISOString();
        const counts = webScanSummary(runModules);
        const reportData = webScanReport(runModules, plan.target.href);
        const current = store.get(review.id) || review;
        const loaded = readFindingsDocument(review);
        if (loaded) {
          const applied = applyWebScanResults({ document: loaded.document, modules: runModules, target: plan.target.href, review: current });
          // Persist the merged findings and the web scan coverage even when
          // this run added no new findings. The report must show the target,
          // module results, and WSTG/OWASP coverage for every completed run.
          fs.writeFileSync(loaded.file, `${JSON.stringify(loaded.document, null, 2)}\n`, "utf8");
          const context = readReviewContext(review) || {};
          context.web_scan = reportData;
          const contextFile = path.join(reviewDir(review.id), "context.json");
          fs.writeFileSync(contextFile, `${JSON.stringify(context, null, 2)}\n`, "utf8");
          const updatedCounts = activeCounts(loaded.document.findings);
          const preview = loaded.document.findings.slice(0, 12).map((finding) => ({
            id: finding.id,
            severity: finding.severity,
            title: finding.title,
            status: finding.status,
          }));
          try {
            ingestReviewFindings({ review: store.get(review.id) || review, document: loaded.document });
          } catch {
            // Automatic library learning must not fail the web scan.
          }
          const rendered = renderHtmlReport({ reviewDir: reviewDir(review.id), document: loaded.document, context });
          store.update(review.id, {
            counts: updatedCounts,
            findings_preview: preview,
            report_path: path.relative(config.dataDir, rendered.reportPath),
            report_updated_at: new Date().toISOString(),
          });
          store.log(review.id, "info", `Web scan findings merged: ${applied.added} added, ${applied.updated} updated, ${applied.removed} removed.`);
        }
        const finalStatus = runModules.some((module) => module.status === "failed") && !runModules.some((module) => module.status === "confirmed") ? "failed" : "completed";
        const latest = store.get(review.id)?.web_scan || {};
        store.update(review.id, {
          web_scan: {
            ...latest,
            status: finalStatus,
            completed_at: completedAt,
            counts,
            modules: [...runModules],
            progress: { total: runModules.length, completed: runModules.length, current: null },
            coverage: reportData.wstg,
            owasp_coverage: reportData.owasp,
            error: finalStatus === "failed" ? "All web scan modules failed. Check the web-runner logs." : null,
            cancel_requested: false,
            pause_requested: false,
            restart_requested: false,
          },
        });
        store.log(review.id, finalStatus === "failed" ? "error" : "success", `Web scan ${finalStatus}: ${counts.confirmed} confirmed, ${counts.inconclusive} inconclusive, ${counts.skipped} skipped, ${counts.failed} failed.`);
      } catch (error) {
        if (controller.signal.aborted) {
          const latest = store.get(review.id)?.web_scan || {};
          store.update(review.id, {
            web_scan: { ...latest, status: "cancelled", completed_at: new Date().toISOString(), error: "Web scan cancelled.", cancel_requested: false },
          });
          store.log(review.id, "warn", "Web scan cancelled.");
        } else {
          const latest = store.get(review.id)?.web_scan || {};
          store.update(review.id, {
            web_scan: { ...latest, status: "failed", completed_at: new Date().toISOString(), error: String(error?.message || error).slice(0, 2000), cancel_requested: false },
          });
          store.log(review.id, "error", `Web scan failed: ${String(error?.message || error).slice(0, 500)}`);
        }
      } finally {
        webScanQueue.delete(review.id);
        webScanAborts.delete(review.id);
      }
    })();
  });
  
  router.post("/:id/web-scan/cancel", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can cancel the web scan." });
    const latest = review.web_scan || {};
    store.update(review.id, { web_scan: { ...latest, cancel_requested: true } });
    try { webScanAborts.get(review.id)?.abort(); } catch { /* ignore */ }
    await cancelWebSuite(latest.runner_run_id).catch(() => null);
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });
  
  router.post("/:id/web-scan/pause", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can pause the web scan." });
    const latest = review.web_scan || {};
    store.update(review.id, { web_scan: { ...latest, pause_requested: true, status: "paused" } });
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });
  
  router.post("/:id/web-scan/resume", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can resume the web scan." });
    const latest = review.web_scan || {};
    store.update(review.id, { web_scan: { ...latest, pause_requested: false, status: "running" } });
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });
  
  router.post("/:id/web-scan/restart", async (req, res) => {
    const review = accessibleReview(req, res);
    if (!review) return;
    if (!canManageReview(req.user, review)) return res.status(403).json({ error: "Only the project owner or an administrator can restart the web scan." });
    const latest = review.web_scan || {};
    store.update(review.id, { web_scan: { ...latest, restart_requested: true, pause_requested: false, cancel_requested: false } });
    return res.status(202).json({ review: reviewPayload(store.get(review.id)) });
  });
}
